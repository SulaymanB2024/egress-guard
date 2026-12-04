import CoreGraphics
import Foundation

/// Marks events this process posts, so the tap lets them straight through. ASCII "EGSHAP".
let shaperTag: Int64 = 0x4547_5348_4150

/// The emergency off switch: Control-Option-Command-Period.
let panicKeycode: Int64 = 47
let panicFlags: CGEventFlags = [.maskControl, .maskAlternate, .maskCommand]

private let modifierKeycodes: Set<Int64> = [54, 55, 58, 59, 61, 62]       // command, option and control, both sides

private let tapTypes: [CGEventType] = [.mouseMoved, .leftMouseDragged, .rightMouseDragged, .otherMouseDragged,
                                       .leftMouseDown, .leftMouseUp, .rightMouseDown, .rightMouseUp, .otherMouseDown, .otherMouseUp,
                                       .scrollWheel, .keyDown, .keyUp, .flagsChanged]

private let tapCallback: CGEventTapCallBack = { _, type, event, refcon in
    guard let refcon else { return Unmanaged.passUnretained(event) }
    return Unmanaged<Driver>.fromOpaque(refcon).takeUnretainedValue().handle(type, event)
}

/// One active event tap at the annotated-session level, where each event already names the app it is going to.
/// The callback never blocks: it copies the event, queues it and returns nil. A real-time thread posts the queue on
/// the schedule ShaperCore sets. Events bound for anything but Chrome pass untouched (behind at most the few events
/// already waiting, so nothing is reordered).
final class Driver {
    enum Health { case shaping, passThrough(String) }

    private let lock = UnsafeMutablePointer<os_unfair_lock>.allocate(capacity: 1)
    private let core: ShaperCore<CGEvent>
    private let wake = DispatchSemaphore(value: 0)
    private let postSource: CGEventSource
    private var tap: CFMachPort?
    private var tapLoop: CFRunLoop?
    // Guarded by lock.
    private var chromePids: Set<pid_t> = []
    private var chromeFront = false
    private var shaping = true
    private var swallowKeyUp: Int64? = nil
    private var disabledAt: [UInt64] = []
    private var machTimestamps: Bool? = nil

    var onPanic: () -> Void = {}
    var onHealth: (Health) -> Void = { _ in }

    init?() {
        lock.initialize(to: os_unfair_lock())
        guard let source = CGEventSource(stateID: .privateState) else { return nil }
        source.localEventsSuppressionInterval = 0                // never hold back the owner's own hardware input
        source.setLocalEventsFilterDuringSuppressionState([.permitLocalMouseEvents, .permitLocalKeyboardEvents, .permitSystemDefinedEvents],
                                                           state: .eventSuppressionStateSuppressionInterval)
        source.setLocalEventsFilterDuringSuppressionState([.permitLocalMouseEvents, .permitLocalKeyboardEvents, .permitSystemDefinedEvents],
                                                           state: .eventSuppressionStateRemoteMouseDrag)
        source.userData = shaperTag
        postSource = source
        var generator = SystemRandomNumberGenerator()
        core = ShaperCore<CGEvent>(uniform: { Double(generator.next() >> 11) / Double(UInt64(1) << 53) })
    }

    private func locked<T>(_ body: () -> T) -> T {
        os_unfair_lock_lock(lock); defer { os_unfair_lock_unlock(lock) }
        return body()
    }

    func setChrome(pids: Set<pid_t>, front: Bool) { locked { chromePids = pids; chromeFront = front } }

    /// Creates the tap on its own thread and starts the poster. False if macOS refused the tap.
    func start() -> Bool {
        let ready = DispatchSemaphore(value: 0)
        var created = false
        let tapThread = Thread { [self] in
            let mask = tapTypes.reduce(CGEventMask(0)) { $0 | (CGEventMask(1) << $1.rawValue) }
            if let port = CGEvent.tapCreate(tap: .cgAnnotatedSessionEventTap, place: .headInsertEventTap, options: .defaultTap,
                                            eventsOfInterest: mask, callback: tapCallback,
                                            userInfo: Unmanaged.passUnretained(self).toOpaque()),
               let source = CFMachPortCreateRunLoopSource(nil, port, 0) {
                tap = port
                tapLoop = CFRunLoopGetCurrent()
                CFRunLoopAddSource(tapLoop, source, .commonModes)
                CGEvent.tapEnable(tap: port, enable: true)
                created = true
                ready.signal()
                CFRunLoopRun()
            } else {
                ready.signal()
            }
        }
        tapThread.qualityOfService = .userInteractive
        tapThread.name = "input-shaper.tap"
        tapThread.start()
        ready.wait()
        guard created else { return false }
        let poster = Thread { [self] in postLoop() }
        poster.qualityOfService = .userInteractive
        poster.name = "input-shaper.post"
        poster.start()
        return true
    }

    /// Stop shaping: post everything still waiting, in order, then take the tap out of the event stream.
    func stop() {
        locked { shaping = false }
        wake.signal()
        let deadline = DispatchTime.now().uptimeNanoseconds + 300_000_000
        while locked({ !core.isEmpty }) && DispatchTime.now().uptimeNanoseconds < deadline { usleep(2000) }
        if let tap { CGEvent.tapEnable(tap: tap, enable: false) }
        if let tapLoop { CFRunLoopStop(tapLoop) }
    }

    // MARK: tap thread

    fileprivate func handle(_ type: CGEventType, _ event: CGEvent) -> Unmanaged<CGEvent>? {
        let pass = Unmanaged.passUnretained(event)
        if type == .tapDisabledByTimeout || type == .tapDisabledByUserInput { tapDisabled(); return pass }
        if event.getIntegerValueField(.eventSourceUserData) == shaperTag { return pass }
        if type == .keyDown || type == .keyUp {
            let code = event.getIntegerValueField(.keyboardEventKeycode)
            if type == .keyDown && code == panicKeycode && event.flags.intersection([.maskControl, .maskAlternate, .maskCommand, .maskShift]) == panicFlags {
                locked { shaping = false; swallowKeyUp = code }
                wake.signal()
                DispatchQueue.main.async { self.onPanic() }
                return nil
            }
            if type == .keyUp && locked({ swallowKeyUp == code }) { locked { swallowKeyUp = nil }; return nil }
        }
        guard let input = classify(type, event) else { return pass }
        let now = DispatchTime.now().uptimeNanoseconds
        os_unfair_lock_lock(lock)
        if machTimestamps == nil && event.timestamp != 0 { learnTimestampUnits(event.timestamp) }
        let target = event.getIntegerValueField(.eventTargetUnixProcessID)
        let shape = shaping && (target != 0 ? chromePids.contains(pid_t(target)) : chromeFront)
        // Anything not shaped still waits behind what is already queued, so nothing overtakes an earlier event.
        guard shape || !core.isEmpty, let copy = event.copy() else {
            os_unfair_lock_unlock(lock)
            return pass
        }
        _ = core.ingest(shape ? input : .other, payload: copy, at: now)
        os_unfair_lock_unlock(lock)
        wake.signal()
        return nil
    }

    private func classify(_ type: CGEventType, _ e: CGEvent) -> Input? {
        switch type {
        case .mouseMoved, .leftMouseDragged, .rightMouseDragged, .otherMouseDragged:
            return .move(dx: e.getDoubleValueField(.mouseEventDeltaX), dy: e.getDoubleValueField(.mouseEventDeltaY))
        case .leftMouseDown: return .buttonDown(.left)
        case .leftMouseUp: return .buttonUp(.left)
        case .rightMouseDown: return .buttonDown(.right)
        case .rightMouseUp: return .buttonUp(.right)
        case .otherMouseDown: return .buttonDown(.other)
        case .otherMouseUp: return .buttonUp(.other)
        case .scrollWheel:
            let continuous = e.getIntegerValueField(.scrollWheelEventIsContinuous) != 0
            let dy = continuous ? e.getDoubleValueField(.scrollWheelEventPointDeltaAxis1) : e.getDoubleValueField(.scrollWheelEventFixedPtDeltaAxis1) * 40
            let dx = continuous ? e.getDoubleValueField(.scrollWheelEventPointDeltaAxis2) : e.getDoubleValueField(.scrollWheelEventFixedPtDeltaAxis2) * 40
            return .scroll(Scroll(continuous: continuous, phase: Int(e.getIntegerValueField(.scrollWheelEventScrollPhase)),
                                  momentum: Int(e.getIntegerValueField(.scrollWheelEventMomentumPhase)), dx: dx, dy: dy))
        case .keyDown, .keyUp:
            let code = Int(e.getIntegerValueField(.keyboardEventKeycode))
            let shortcut = !e.flags.intersection([.maskCommand, .maskControl, .maskAlternate]).isEmpty
            return type == .keyDown ? .keyDown(code: code, shortcut: shortcut) : .keyUp(code: code, shortcut: shortcut)
        case .flagsChanged:
            let shortcut = modifierKeycodes.contains(e.getIntegerValueField(.keyboardEventKeycode))
                || !e.flags.intersection([.maskCommand, .maskControl, .maskAlternate]).isEmpty
            return .flags(shortcut: shortcut)
        default:
            return nil
        }
    }

    /// macOS has stamped events in nanoseconds on some machines and in mach ticks on others; read which from the
    /// first real event, so posted events carry a timestamp in the same clock.
    private func learnTimestampUnits(_ stamp: UInt64) {
        let ticks = mach_absolute_time(), ns = clock_gettime_nsec_np(CLOCK_UPTIME_RAW)
        machTimestamps = (stamp > ticks ? stamp - ticks : ticks - stamp) < (stamp > ns ? stamp - ns : ns - stamp)
    }

    private func tapDisabled() {
        // macOS turns a tap off if a callback is slow. Turn it back on, but three times in a minute means something
        // is wrong: go back to plain pass-through and say so.
        let now = DispatchTime.now().uptimeNanoseconds
        let giveUp: Bool = locked {
            disabledAt = disabledAt.filter { now - $0 < 60_000_000_000 } + [now]
            if disabledAt.count >= 3 { shaping = false }
            return disabledAt.count >= 3
        }
        wake.signal()
        if giveUp {
            DispatchQueue.main.async { self.onHealth(.passThrough("macOS switched the event tap off three times in a minute.")) }
        } else if let tap {
            CGEvent.tapEnable(tap: tap, enable: true)
        }
    }

    // MARK: poster thread

    private func postLoop() {
        makeThreadRealtime()
        while true {
            var batch: [Output<CGEvent>] = []
            var next: UInt64? = nil
            locked {
                if !shaping { batch = core.drain(); return }
                batch = core.take(dueBy: DispatchTime.now().uptimeNanoseconds)
                if core.pending > 4096 { batch += core.drain() }        // never let a backlog build
                next = core.nextDue
            }
            for item in batch { post(item) }
            if !batch.isEmpty { continue }
            guard let next else { wake.wait(); continue }
            sleep(until: next, wake: wake)
        }
    }

    private func post(_ item: Output<CGEvent>) {
        let event: CGEvent
        switch item.kind {
        case .event:
            event = item.payload
        case .move(let dx, let dy):
            event = item.payload
            event.setDoubleValueField(.mouseEventDeltaX, value: dx)
            event.setDoubleValueField(.mouseEventDeltaY, value: dy)
        case .notch(let axis, let lines):
            guard let notch = CGEvent(scrollWheelEvent2Source: postSource, units: .line, wheelCount: 2,
                                      wheel1: axis == .vertical ? Int32(lines) : 0, wheel2: axis == .horizontal ? Int32(lines) : 0, wheel3: 0)
            else { return }
            notch.location = CGEvent(source: nil)?.location ?? item.payload.location   // where the cursor is now
            notch.flags = item.payload.flags
            event = notch
        }
        event.setSource(postSource)
        event.setIntegerValueField(.eventSourceUserData, value: shaperTag)
        event.timestamp = locked { machTimestamps } == true ? mach_absolute_time() : clock_gettime_nsec_np(CLOCK_UPTIME_RAW)
        event.post(tap: .cgSessionEventTap)
    }
}
