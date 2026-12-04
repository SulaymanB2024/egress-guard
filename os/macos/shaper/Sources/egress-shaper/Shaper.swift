import AppKit
import ApplicationServices
import Foundation
import ShaperCore

/// Written into `eventSourceUserData` of every event the shaper holds and hands back ("EGSH"), so the tap can
/// recognise its own events if the system ever routes one through it again.
let shaperMarker: Int64 = 0x4547_5348

/// A real event the shaper is holding until its grid slot.
struct Held {
    let event: CGEvent
    /// Mouse delta, summed over every move folded into this one, so relative movement (pointer lock) is kept.
    var dx: Double = 0
    var dy: Double = 0
    var wheel: WheelSample?
    var shaped: Bool
}

enum Clock {
    /// Uptime nanoseconds, the clock DispatchTime and the grids use.
    static func now() -> UInt64 { DispatchTime.now().uptimeNanoseconds }
}

/// The event tap. Holds real input events and hands the same event objects back to the system on fixed grids.
///
/// Nothing here creates an event: every delivered event is one the hardware produced, with at most its
/// timestamp, its summed mouse delta or its quantized scroll delta changed. Pages therefore still see trusted
/// input. Events are only held while a configured app (Chrome) is frontmost; otherwise they pass untouched, unless
/// earlier events are still waiting, in which case they queue behind them so order is never broken.
final class Shaper {
    private(set) var config: ShaperConfig
    private var tap: CFMachPort?
    private var runLoopSource: CFRunLoopSource?
    private var proxy: CGEventTapProxy?

    private var keys: KeyFIFO<CGEvent>
    private var pointer: PointerScheduler<Held>
    private var quantizer: WheelQuantizer

    private let releaseTimer: DispatchSourceTimer
    private var armedFor: UInt64?
    private var unit: EventTimestampUnit?
    private var frontmost = false
    private var workspaceObserver: NSObjectProtocol?
    private var stateTimer: DispatchSourceTimer?

    private(set) var stats = ShaperStats()
    private let startedAt = ISO8601DateFormatter().string(from: Date())

    /// How held events go back into the stream, and whether that has been seen to work.
    ///
    /// Held events are posted from a timer with the proxy saved from the callback. If macOS ever dropped those
    /// posts, Chrome would stop getting input, so a listen-only tap further down the stream watches for our
    /// marker. Until it has seen one, only mouse moves are held (losing a few moves is harmless); clicks,
    /// scrolls and keys pass straight through. If posts vanish, the shaper switches to posting at the session
    /// level, and if those vanish too it hands everything back and exits.
    enum Delivery: String { case tapPost, sessionPost, failed }
    private(set) var delivery = Delivery.tapPost
    private(set) var deliveryConfirmed = false
    private var downstreamTap: CFMachPort?
    private var downstreamSource: CFRunLoopSource?
    private var probePosted = 0
    private var probeSeen = 0
    private var probeStartedAt: UInt64 = 0
    private var downstreamSawAny = false
    /// Called once if delivery fails for good; main.swift exits.
    var onDeliveryFailed: (() -> Void)?

    init(config: ShaperConfig) {
        self.config = config
        (keys, pointer, quantizer) = Shaper.makeSchedulers(config)
        releaseTimer = DispatchSource.makeTimerSource(flags: .strict, queue: .main)
        releaseTimer.setEventHandler { [weak self] in self?.releaseDue() }
        releaseTimer.resume()
    }

    private static func makeSchedulers(_ c: ShaperConfig)
        -> (KeyFIFO<CGEvent>, PointerScheduler<Held>, WheelQuantizer)
    {
        let keys = KeyFIFO<CGEvent>(grid: Grid(milliseconds: c.keys.gridMs),
                                    maxLatencyNs: UInt64(c.keys.maxLatencyMs * 1_000_000))
        let pointer = PointerScheduler<Held>(
            frame: Grid(hz: c.pointer.hz),
            foldMotion: { older, newer in
                var merged = newer
                merged.dx += older.dx
                merged.dy += older.dy
                return merged
            },
            foldWheel: { older, newer in
                guard older.shaped, newer.shaped, let a = older.wheel, let b = newer.wheel,
                      let merged = WheelSample.fold(older: a, newer: b) else { return nil }
                return Held(event: a.startsGesture ? older.event : newer.event, wheel: merged, shaped: true)
            }
        )
        let quantizer = WheelQuantizer(stepPoints: c.wheel.continuousStepPoints,
                                       stepLines: c.wheel.discreteStepLines,
                                       momentumFloorPoints: c.wheel.momentumFloorPoints)
        return (keys, pointer, quantizer)
    }

    // MARK: - Lifecycle

    /// Installs the tap. Returns false when macOS refuses it (no Accessibility grant).
    func start() -> Bool {
        let types: [CGEventType] = [
            .keyDown, .keyUp, .flagsChanged,
            .mouseMoved, .leftMouseDragged, .rightMouseDragged, .otherMouseDragged,
            .leftMouseDown, .leftMouseUp, .rightMouseDown, .rightMouseUp, .otherMouseDown, .otherMouseUp,
            .scrollWheel,
        ]
        let mask = types.reduce(CGEventMask(0)) { $0 | (CGEventMask(1) << CGEventMask($1.rawValue)) }
        guard let tap = CGEvent.tapCreate(
            tap: .cgSessionEventTap,
            place: .headInsertEventTap,
            options: .defaultTap,
            eventsOfInterest: mask,
            callback: shaperTapCallback,
            userInfo: Unmanaged.passUnretained(self).toOpaque()
        ) else { return false }
        self.tap = tap
        let source = CFMachPortCreateRunLoopSource(kCFAllocatorDefault, tap, 0)
        runLoopSource = source
        CFRunLoopAddSource(CFRunLoopGetMain(), source, .commonModes)
        CGEvent.tapEnable(tap: tap, enable: true)
        startDeliveryWatch()

        refreshFrontmost()
        workspaceObserver = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.didActivateApplicationNotification, object: nil, queue: .main
        ) { [weak self] note in
            guard let self else { return }
            let app = note.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication
            self.frontmost = app?.bundleIdentifier.map { self.config.apps.contains($0) } ?? false
        }

        // Backstop for a missed activation notice, and the heartbeat that publishes counters.
        let timer = DispatchSource.makeTimerSource(queue: .main)
        timer.schedule(deadline: .now() + 1, repeating: 1)
        var ticks = 0
        timer.setEventHandler { [weak self] in
            guard let self else { return }
            self.refreshFrontmost()
            ticks += 1
            if ticks % 5 == 0 { self.publish(phase: "running") }
        }
        timer.resume()
        stateTimer = timer
        publish(phase: "running")
        return true
    }

    /// Hands back everything still held, then removes the taps. Called on SIGTERM and SIGINT.
    func stop(phase: String = "stopped", message: String? = nil) {
        flushAll()
        if let tap {
            CGEvent.tapEnable(tap: tap, enable: false)
            if let runLoopSource { CFRunLoopRemoveSource(CFRunLoopGetMain(), runLoopSource, .commonModes) }
            CFMachPortInvalidate(tap)
        }
        tap = nil
        if let downstreamTap {
            if let downstreamSource { CFRunLoopRemoveSource(CFRunLoopGetMain(), downstreamSource, .commonModes) }
            CFMachPortInvalidate(downstreamTap)
        }
        downstreamTap = nil
        publish(phase: phase, message: message)
    }

    // MARK: - Delivery watch

    private func startDeliveryWatch() {
        let types: [CGEventType] = [.mouseMoved, .leftMouseDragged, .rightMouseDragged, .otherMouseDragged,
                                    .leftMouseDown, .leftMouseUp, .scrollWheel]
        let mask = types.reduce(CGEventMask(0)) { $0 | (CGEventMask(1) << CGEventMask($1.rawValue)) }
        guard let watch = CGEvent.tapCreate(
            tap: .cgAnnotatedSessionEventTap,
            place: .tailAppendEventTap,
            options: .listenOnly,
            eventsOfInterest: mask,
            callback: downstreamTapCallback,
            userInfo: Unmanaged.passUnretained(self).toOpaque()
        ) else {
            // Cannot watch, so use the posting route that always re-enters the stream.
            delivery = .sessionPost
            deliveryConfirmed = true
            log("delivery watch unavailable; posting held events at the session level")
            return
        }
        downstreamTap = watch
        let source = CFMachPortCreateRunLoopSource(kCFAllocatorDefault, watch, 0)
        downstreamSource = source
        CFRunLoopAddSource(CFRunLoopGetMain(), source, .commonModes)
        CGEvent.tapEnable(tap: watch, enable: true)
    }

    func sawDownstream(type: CGEventType, event: CGEvent) {
        if type == .tapDisabledByTimeout || type == .tapDisabledByUserInput {
            if let downstreamTap { CGEvent.tapEnable(tap: downstreamTap, enable: true) }
            return
        }
        downstreamSawAny = true
        guard event.getIntegerValueField(.eventSourceUserData) == shaperMarker else { return }
        probeSeen += 1
        if !deliveryConfirmed {
            deliveryConfirmed = true
            log("delivery confirmed (\(delivery.rawValue)); shaping clicks, scrolls and keys too")
        }
    }

    /// Called after each posted pointer event while delivery is unconfirmed.
    private func checkDelivery(now: UInt64) {
        guard !deliveryConfirmed, delivery != .failed else { return }
        if probePosted == 1 { probeStartedAt = now }
        guard probePosted >= 10, probeSeen == 0, now - probeStartedAt >= 150_000_000 else { return }
        probePosted = 0
        if !downstreamSawAny {
            // The watch has seen nothing at all, so it may be blind rather than our posts lost. Session-level
            // posting re-enters the stream by construction, so use it without waiting for proof.
            delivery = .sessionPost
            deliveryConfirmed = true
            log("delivery watch saw no events; posting held events at the session level")
        } else if delivery == .tapPost {
            delivery = .sessionPost
            log("posted moves did not arrive; switching to session-level posting")
        } else {
            delivery = .failed
            log("posted moves did not arrive either way; handing everything back and exiting")
            DispatchQueue.main.async { [weak self] in self?.onDeliveryFailed?() }
        }
    }

    /// Applies a new config after handing back everything held under the old one.
    func reload(_ newConfig: ShaperConfig) {
        flushAll()
        config = newConfig
        (keys, pointer, quantizer) = Shaper.makeSchedulers(newConfig)
        refreshFrontmost()
        publish(phase: "running")
        log("config reloaded")
    }

    private func refreshFrontmost() {
        let id = NSWorkspace.shared.frontmostApplication?.bundleIdentifier
        frontmost = id.map { config.apps.contains($0) } ?? false
    }

    // MARK: - Tap callback

    func handle(proxy: CGEventTapProxy, type: CGEventType, event: CGEvent) -> Unmanaged<CGEvent>? {
        if type == .tapDisabledByTimeout || type == .tapDisabledByUserInput {
            if let tap { CGEvent.tapEnable(tap: tap, enable: true) }
            stats.tapReenabled += 1
            return Unmanaged.passUnretained(event)
        }
        self.proxy = proxy

        let userData = event.getIntegerValueField(.eventSourceUserData)
        if userData == shaperMarker {
            stats.reentered += 1
            return Unmanaged.passUnretained(event)
        }
        if userData != 0 {
            stats.foreign += 1
            return Unmanaged.passUnretained(event)
        }

        let now = Clock.now()
        if unit == nil { learnTimestampUnit(event, now: now) }
        let active = config.enabled && frontmost && delivery != .failed
        // Until delivery is confirmed only moves are held; everything else passes at once (see Delivery).
        let confirmed = deliveryConfirmed

        switch type {
        case .keyDown, .keyUp, .flagsChanged:
            let shaped = active && confirmed && config.keys.enabled
            if !shaped && keys.isEmpty {
                stats.passedThrough += 1
                return Unmanaged.passUnretained(event)
            }
            event.setIntegerValueField(.eventSourceUserData, value: shaperMarker)
            keys.enqueue(event, arrival: now, shaped: shaped)

        case .mouseMoved, .leftMouseDragged, .rightMouseDragged, .otherMouseDragged:
            let held = Held(event: event,
                            dx: event.getDoubleValueField(.mouseEventDeltaX),
                            dy: event.getDoubleValueField(.mouseEventDeltaY),
                            shaped: active && config.pointer.enabled)
            if !enqueuePointer(held, kind: .motion, now: now, bypass: false) {
                return Unmanaged.passUnretained(event)
            }

        case .leftMouseDown, .leftMouseUp, .rightMouseDown, .rightMouseUp, .otherMouseDown, .otherMouseUp:
            let held = Held(event: event,
                            shaped: active && confirmed && config.pointer.enabled && config.pointer.buttons)
            if !enqueuePointer(held, kind: .button, now: now, bypass: !confirmed) {
                return Unmanaged.passUnretained(event)
            }

        case .scrollWheel:
            let sample = Shaper.wheelSample(event)
            let shaped = active && confirmed && config.wheel.enabled && sample != nil
            if shaped, let sample, quantizer.isMomentumMicroDelta(sample) {
                stats.wheelDroppedMomentum += 1
                return nil
            }
            let held = Held(event: event, wheel: sample, shaped: shaped)
            if !enqueuePointer(held, kind: .wheel, now: now, bypass: !confirmed) {
                return Unmanaged.passUnretained(event)
            }

        default:
            return Unmanaged.passUnretained(event)
        }
        arm()
        return nil
    }

    /// Queues a pointer event, or returns false when it should pass straight through. `bypass` lets an unshaped
    /// event pass even with moves waiting; used only before delivery is confirmed.
    private func enqueuePointer(_ held: Held, kind: PointerKind, now: UInt64, bypass: Bool) -> Bool {
        if !held.shaped && (pointer.isEmpty || bypass) {
            stats.passedThrough += 1
            return false
        }
        held.event.setIntegerValueField(.eventSourceUserData, value: shaperMarker)
        pointer.enqueue(held, kind: kind, arrival: now, shaped: held.shaped)
        return true
    }

    private func learnTimestampUnit(_ event: CGEvent, now: UInt64) {
        var tb = mach_timebase_info_data_t()
        mach_timebase_info(&tb)
        unit = EventTimestampUnit.infer(eventTimestamp: event.timestamp, nowNanoseconds: now,
                                        nowMachTicks: mach_absolute_time(), numer: tb.numer, denom: tb.denom)
        if let unit { log("event timestamps are in \(unit.label)") }
    }

    static func wheelSample(_ e: CGEvent) -> WheelSample? {
        guard let phase = ScrollPhase(rawValue: e.getIntegerValueField(.scrollWheelEventScrollPhase)),
              let momentum = MomentumPhase(rawValue: e.getIntegerValueField(.scrollWheelEventMomentumPhase))
        else { return nil } // an unfamiliar phase passes unshaped rather than risk breaking a gesture
        if e.getIntegerValueField(.scrollWheelEventIsContinuous) != 0 {
            let delta = WheelDelta(x: e.getDoubleValueField(.scrollWheelEventPointDeltaAxis2),
                                   y: e.getDoubleValueField(.scrollWheelEventPointDeltaAxis1))
            return WheelSample(continuous: true, phase: phase, momentum: momentum, delta: delta)
        }
        func notch(_ fixed: CGEventField, _ whole: CGEventField) -> Double {
            let v = e.getDoubleValueField(fixed)
            let w = v != 0 ? v : Double(e.getIntegerValueField(whole))
            return w > 0 ? 1 : (w < 0 ? -1 : 0)
        }
        let delta = WheelDelta(x: notch(.scrollWheelEventFixedPtDeltaAxis2, .scrollWheelEventDeltaAxis2),
                               y: notch(.scrollWheelEventFixedPtDeltaAxis1, .scrollWheelEventDeltaAxis1))
        return WheelSample(continuous: false, phase: phase, momentum: momentum, delta: delta)
    }

    // MARK: - Release

    private func arm() {
        let next = [keys.nextRelease, pointer.nextRelease].compactMap { $0 }.min()
        guard let next, next != armedFor else { return }
        armedFor = next
        releaseTimer.schedule(deadline: DispatchTime(uptimeNanoseconds: next), repeating: .never,
                              leeway: .nanoseconds(0))
    }

    private func releaseDue() {
        armedFor = nil
        let now = Clock.now()
        deliver(keys: keys.popDue(now: now), pointer: pointer.popDue(now: now), now: nil)
        arm()
    }

    /// Hands back everything held right away, in order. Nothing is dropped except scroll updates that round
    /// to zero, exactly as on a normal release.
    func flushAll() {
        deliver(keys: keys.drainAll(), pointer: pointer.drainAll(), now: Clock.now())
    }

    /// Posts both streams merged by release time. With `now` set (a flush), timestamps never pass `now`.
    private func deliver(keys due: [Scheduled<CGEvent>], pointer items: [PointerItem<Held>], now: UInt64?) {
        var k = 0, p = 0
        while k < due.count || p < items.count {
            let takeKey = p >= items.count || (k < due.count && due[k].release <= items[p].release)
            if takeKey {
                let item = due[k]
                k += 1
                post(item.payload, at: item.release, cap: now, pointer: false)
                stats.keysDelivered += 1
            } else {
                let item = items[p]
                p += 1
                if let event = prepare(item) { post(event, at: item.release, cap: now, pointer: true) }
            }
        }
        stats.keyMaxLatencyMs = Double(keys.maxObservedLatencyNs) / 1e6
        stats.pointerMaxLagMs = Double(pointer.maxLagNs) / 1e6
        stats.motionFolded = pointer.foldedMotion
        stats.wheelFolded = pointer.foldedWheel
    }

    /// Writes folded deltas or quantized scroll steps into the held event, or returns nil to drop it.
    private func prepare(_ item: PointerItem<Held>) -> CGEvent? {
        let held = item.payload
        switch item.kind {
        case .motion:
            if item.folded > 0 {
                held.event.setDoubleValueField(.mouseEventDeltaX, value: held.dx)
                held.event.setDoubleValueField(.mouseEventDeltaY, value: held.dy)
            }
            stats.motionDelivered += 1
        case .button:
            stats.buttonsDelivered += 1
        case .wheel:
            if held.shaped, let sample = held.wheel {
                guard let q = quantizer.quantize(sample) else {
                    stats.wheelDroppedBelowStep += 1
                    return nil
                }
                Shaper.writeWheel(held.event, q, continuous: sample.continuous)
            }
            stats.wheelDelivered += 1
        }
        return held.event
    }

    /// Sets every delta field macOS readers use, so they all agree with the quantized value.
    static func writeWheel(_ e: CGEvent, _ q: WheelDelta, continuous: Bool) {
        // Continuous output is in points (~10 points to a line); notched output is in lines.
        let lines = continuous ? WheelDelta(x: q.x / 10, y: q.y / 10) : q
        let points = continuous ? q : WheelDelta(x: q.x * 10, y: q.y * 10)
        e.setIntegerValueField(.scrollWheelEventPointDeltaAxis1, value: Int64(points.y.rounded()))
        e.setIntegerValueField(.scrollWheelEventPointDeltaAxis2, value: Int64(points.x.rounded()))
        e.setDoubleValueField(.scrollWheelEventFixedPtDeltaAxis1, value: lines.y)
        e.setDoubleValueField(.scrollWheelEventFixedPtDeltaAxis2, value: lines.x)
        e.setIntegerValueField(.scrollWheelEventDeltaAxis1, value: Int64(lines.y.rounded(.towardZero)))
        e.setIntegerValueField(.scrollWheelEventDeltaAxis2, value: Int64(lines.x.rounded(.towardZero)))
    }

    private func post(_ event: CGEvent, at release: UInt64, cap: UInt64?, pointer isPointer: Bool) {
        let stamp = cap.map { min($0, release) } ?? release
        if let unit { event.timestamp = unit.eventTimestamp(fromNanoseconds: stamp) }
        switch delivery {
        case .tapPost:
            // Enters the stream right after this tap. Every held event came through the callback, which stored
            // the proxy first.
            guard let proxy else { return }
            event.tapPostEvent(proxy)
        case .sessionPost, .failed:
            // Re-enters at the top of the session stream; the marker makes this tap pass it through.
            event.post(tap: .cgSessionEventTap)
        }
        if isPointer && !deliveryConfirmed {
            probePosted += 1
            checkDelivery(now: Clock.now())
        }
    }

    // MARK: - State

    func publish(phase: String, message: String? = nil) {
        ShaperState(phase: phase, message: message, startedAt: startedAt, timestampUnit: unit?.label,
                    shapingNow: config.enabled && frontmost && delivery != .failed,
                    delivery: "\(delivery.rawValue)\(deliveryConfirmed ? "" : " (not yet confirmed)")",
                    stats: stats).write()
    }
}

private func downstreamTapCallback(
    proxy: CGEventTapProxy, type: CGEventType, event: CGEvent, refcon: UnsafeMutableRawPointer?
) -> Unmanaged<CGEvent>? {
    if let refcon {
        Unmanaged<Shaper>.fromOpaque(refcon).takeUnretainedValue().sawDownstream(type: type, event: event)
    }
    return Unmanaged.passUnretained(event)
}

/// C callback for the tap; forwards to the Shaper passed as `refcon`.
private func shaperTapCallback(
    proxy: CGEventTapProxy, type: CGEventType, event: CGEvent, refcon: UnsafeMutableRawPointer?
) -> Unmanaged<CGEvent>? {
    guard let refcon else { return Unmanaged.passUnretained(event) }
    return Unmanaged<Shaper>.fromOpaque(refcon).takeUnretainedValue().handle(proxy: proxy, type: type, event: event)
}
