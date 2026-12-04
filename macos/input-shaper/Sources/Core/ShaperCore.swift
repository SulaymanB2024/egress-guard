#if canImport(Darwin)
import Darwin
#endif

// The shaping schedule, with no CoreGraphics in it: the daemon feeds it copies of real events and posts what it
// returns; `simulate` and the tests feed it plain records on a virtual clock. Times are nanoseconds on one
// monotonic clock. Nothing here keeps or reports what a key is: a key code is used only to pair a key's release
// with its press, and is forgotten once the release is scheduled.
//
// Three lanes keep their own order: pointer (moves and buttons), keys (keys and modifier changes) and wheel notches.
// A button never overtakes an earlier key (a modifier-click stays a modifier-click) and a key never overtakes an
// earlier button (click a field, then type), but pointer samples and notches do not wait for typing. Every rule
// bounds its own wait, so no event waits more than 60 ms for anything (a pointer sample: 60 ms plus one tick).

public enum Button: Int { case left = 0, right = 1, other = 2 }
public enum Axis { case vertical, horizontal }

/// One real scroll event. Deltas are in Chrome pixels and use CoreGraphics' sign (positive scrolls toward the top or
/// left); a discrete wheel's line delta arrives already multiplied by Chrome's 40 px per line.
public struct Scroll {
    public var continuous: Bool
    public var phase: Int       // 0 none, 1 began, 2 changed, 4 ended, 8 cancelled, 128 may begin
    public var momentum: Int    // 0 none, otherwise the inertial tail after the fingers lift
    public var dx: Double
    public var dy: Double
    public init(continuous: Bool, phase: Int = 0, momentum: Int = 0, dx: Double = 0, dy: Double = 0) {
        self.continuous = continuous; self.phase = phase; self.momentum = momentum; self.dx = dx; self.dy = dy
    }
}

public enum Input {
    case move(dx: Double, dy: Double)               // mouse moved or dragged; the payload carries the real position
    case buttonDown(Button)
    case buttonUp(Button)
    case scroll(Scroll)
    case keyDown(code: Int, shortcut: Bool)
    case keyUp(code: Int, shortcut: Bool)
    case flags(shortcut: Bool)                      // a modifier key changed
    case other                                      // keep its place in line, add nothing
}

public enum OutputKind: Equatable {
    case event                                      // post the payload as it is
    case move(dx: Double, dy: Double)               // post the payload with these summed deltas
    case notch(axis: Axis, lines: Int)              // post a new line-unit wheel event; the payload is its template
}

public struct Output<P> {
    public var due: UInt64
    public var seq: UInt64
    public var kind: OutputKind
    public var payload: P
}

public enum Disposition { case queued, dropped }

public struct ShaperConfig {
    public var tick: UInt64 = 16_666_667             // one pointer sample and at most one wheel notch per 60 Hz tick
    public var tickJitter: UInt64 = 400_000          // ± sub-millisecond jitter on every tick
    public var keyJitter: UInt64 = 35_000_000        // each key waits a uniform 0 to 35 ms, strictly first in, first out
    public var minKeyDwell: UInt64 = 25_000_000      // a key is never released sooner than this after its press
    public var maxKeyAdded: UInt64 = 60_000_000      // the dwell floor never holds a release longer than this
    public var clickDwellMedian: Double = 105_000_000 // log-normal click dwell that short clicks are stretched toward
    public var clickDwellSigma: Double = 0.30
    public var clickDwellMaxAdd: UInt64 = 45_000_000
    public var notchPx: Double = 40                   // one wheel line, as Chrome counts it on a Mac
    public var notchBacklog: Int = 3                  // notches waiting at once; more speed becomes 2 or 3 line notches
    public var maxNotchLines: Int = 3
    public var axisLockPx: Double = 6                 // trackpad movement before a scroll gesture picks its axis
    public var wheelIdle: UInt64 = 300_000_000        // a pause this long starts a new scroll gesture
    public init() {}
}

struct Lane<P> {
    var items: [Output<P>] = []
    var head = 0
    var lastDue: UInt64 = 0
    var pending: Int { items.count - head }
    var next: Output<P>? { head < items.count ? items[head] : nil }
    var lastIndex: Int? { items.count > head ? items.count - 1 : nil }
    mutating func pop() -> Output<P> {
        let item = items[head]
        head += 1
        if head == items.count { items.removeAll(keepingCapacity: true); head = 0 }
        else if head > 256 && head * 2 > items.count { items.removeFirst(head); head = 0 }
        return item
    }
    mutating func clear() { items.removeAll(keepingCapacity: true); head = 0 }
}

public final class ShaperCore<P> {
    public let config: ShaperConfig
    private let uniform: () -> Double                 // [0, 1)
    private var pointer = Lane<P>()
    private var keys = Lane<P>()
    private var wheel = Lane<P>()
    private var seq: UInt64 = 0
    private var buttonLastDue: UInt64 = 0
    private var lastMoveTick: UInt64 = 0
    private var lastNotchTick: UInt64 = 0
    private var buttonDue: [Button: UInt64] = [:]
    private var keyDue: [Int: UInt64] = [:]
    // Scroll gesture state.
    private var axis: Axis? = nil
    private var preX = 0.0, preY = 0.0, acc = 0.0
    private var lastScroll: UInt64 = 0
    private var notchTemplate: P? = nil

    public init(config: ShaperConfig = ShaperConfig(), uniform: @escaping () -> Double) {
        self.config = config
        self.uniform = uniform
    }

    public var pending: Int { pointer.pending + keys.pending + wheel.pending }
    public var isEmpty: Bool { pending == 0 }
    public var nextDue: UInt64? { earliest()?.due }

    /// Everything due by `now`, both lanes merged by due time, then arrival.
    public func take(dueBy now: UInt64) -> [Output<P>] {
        var out: [Output<P>] = []
        while let n = earliest(), n.due <= now { out.append(pop(n)) }
        return out
    }

    /// Everything still waiting, in the same order, at once: for the off switch, a disabled tap or shutdown.
    public func drain() -> [Output<P>] {
        var out: [Output<P>] = []
        while let n = earliest() { out.append(pop(n)) }
        keyDue.removeAll(); buttonDue.removeAll(); resetGesture()
        return out
    }

    public func ingest(_ input: Input, payload: P, at t: UInt64) -> Disposition {
        switch input {
        case .move(let dx, let dy):
            if let last = pointer.lastIndex, case .move(let sx, let sy) = pointer.items[last].kind {
                pointer.items[last].payload = payload                    // newest real position, summed deltas
                pointer.items[last].kind = .move(dx: sx + dx, dy: sy + dy)
                return .queued
            }
            let due = nextTick(after: &lastMoveTick, notBefore: max(t, pointer.lastDue))
            append(&pointer, due, .move(dx: dx, dy: dy), payload)
        case .buttonDown(let button):
            // Pass at once, after the waiting pointer sample, so the press lands where the pointer was last
            // reported, which is where the cursor really is.
            flushSample(at: t)
            let due = max(t, pointer.lastDue, keys.lastDue)
            buttonDue[button] = due
            append(&pointer, due, .event, payload)
            buttonLastDue = due
        case .buttonUp(let button):
            flushSample(at: t)
            var due = max(t, pointer.lastDue, keys.lastDue)
            if let down = buttonDue.removeValue(forKey: button) {
                let target = down &+ UInt64(clickDwell())
                due = max(due, min(target, t &+ config.clickDwellMaxAdd))
            }
            append(&pointer, due, .event, payload)
            buttonLastDue = due
        case .keyDown(let code, let shortcut):
            let due = max(shortcut ? t : t &+ jitter(config.keyJitter), keys.lastDue, buttonLastDue)
            if shortcut { keyDue.removeValue(forKey: code) } else { keyDue[code] = due }
            append(&keys, due, .event, payload)
        case .keyUp(let code, let shortcut):
            var due = shortcut ? t : t &+ jitter(config.keyJitter)
            if let down = keyDue.removeValue(forKey: code) {
                due = max(due, min(down &+ config.minKeyDwell, t &+ config.maxKeyAdded))
            }
            append(&keys, max(due, keys.lastDue, buttonLastDue), .event, payload)
        case .flags(let shortcut):
            append(&keys, max(shortcut ? t : t &+ jitter(config.keyJitter), keys.lastDue, buttonLastDue), .event, payload)
        case .other:
            flushSample(at: t)
            append(&pointer, max(t, pointer.lastDue, keys.lastDue, wheel.lastDue), .event, payload)
            buttonLastDue = pointer.lastDue
        case .scroll(let s):
            return scroll(s, payload: payload, at: t)
        }
        return .queued
    }

    // MARK: lanes

    /// A pointer sample waiting for its tick goes out now instead, ahead of the event that arrived at `t`.
    private func flushSample(at t: UInt64) {
        guard let last = pointer.lastIndex, case .move = pointer.items[last].kind, pointer.items[last].due > t else { return }
        let before = last > pointer.head ? pointer.items[last - 1].due : 0
        pointer.items[last].due = max(t, before)
        pointer.lastDue = pointer.items[last].due
    }

    private func earliest() -> Output<P>? {
        var best: Output<P>? = nil
        for item in [pointer.next, keys.next, wheel.next] {
            if let item, best == nil || (item.due, item.seq) < (best!.due, best!.seq) { best = item }
        }
        return best
    }

    private func pop(_ item: Output<P>) -> Output<P> {
        if let p = pointer.next, p.seq == item.seq { return pointer.pop() }
        if let k = keys.next, k.seq == item.seq { return keys.pop() }
        return wheel.pop()
    }

    private func append(_ lane: inout Lane<P>, _ due: UInt64, _ kind: OutputKind, _ payload: P) {
        seq += 1
        lane.items.append(Output(due: due, seq: seq, kind: kind, payload: payload))
        lane.lastDue = max(lane.lastDue, due)
    }

    // MARK: scroll

    private func scroll(_ s: Scroll, payload: P, at t: UInt64) -> Disposition {
        if s.momentum != 0 { return .dropped }                       // the inertial tail never reaches the page
        notchTemplate = payload
        if (s.continuous && (s.phase == 1 || s.phase == 128)) || t &- lastScroll > config.wheelIdle { resetGesture() }
        lastScroll = t
        let lifted = s.continuous && (s.phase == 4 || s.phase == 8)
        if axis == nil {
            preX += s.dx; preY += s.dy
            if preX == 0 && preY == 0 { return .dropped }
            if s.continuous && abs(preX) + abs(preY) < config.axisLockPx && !lifted { return .dropped }
            axis = abs(preY) >= abs(preX) ? .vertical : .horizontal
            acc = axis == .vertical ? preY : preX                    // drift on the other axis is zeroed
        } else {
            acc += axis == .vertical ? s.dy : s.dx
        }
        var queued = false
        while abs(acc) >= config.notchPx {
            let sign = acc > 0 ? 1 : -1
            acc -= Double(sign) * config.notchPx
            queued = notch(sign, at: t) || queued
        }
        if lifted {                                                  // fingers lifted: round the remainder
            if abs(acc) >= config.notchPx / 2 { queued = notch(acc > 0 ? 1 : -1, at: t) || queued }
            resetGesture()
        }
        return queued ? .queued : .dropped
    }

    private func resetGesture() { axis = nil; preX = 0; preY = 0; acc = 0 }

    private func notch(_ sign: Int, at t: UInt64) -> Bool {
        guard let template = notchTemplate, let axis else { return false }
        if wheel.pending >= config.notchBacklog {
            // Faster than one line a tick: widen the newest waiting notch rather than fall further behind.
            if let last = wheel.lastIndex, case .notch(let a, let lines) = wheel.items[last].kind,
               a == axis, lines.signum() == sign, abs(lines) < config.maxNotchLines {
                wheel.items[last].kind = .notch(axis: a, lines: lines + sign)
                return true
            }
            return false
        }
        let due = nextTick(after: &lastNotchTick, notBefore: max(t, wheel.lastDue))
        append(&wheel, due, .notch(axis: axis, lines: sign), template)
        return true
    }

    // MARK: timing

    /// The first tick of the shared 60 Hz grid after `last` that is not earlier than `notBefore`, with sub-millisecond
    /// jitter. Each stream (pointer samples, wheel notches) uses a tick at most once.
    private func nextTick(after last: inout UInt64, notBefore: UInt64) -> UInt64 {
        let period = config.tick, j = config.tickJitter
        var k = (notBefore &+ j &+ period &- 1) / period
        if k <= last { k = last + 1 }
        last = k
        let offset = Int64(jitter(2 * j)) - Int64(j)
        return max(notBefore, UInt64(Int64(k * period) + offset))
    }

    private func jitter(_ range: UInt64) -> UInt64 { UInt64(uniform() * Double(range)) }

    /// A dwell drawn from the log-normal, in nanoseconds (Box-Muller).
    private func clickDwell() -> Double {
        let u1 = max(uniform(), 1e-12), u2 = uniform()
        let z = (-2 * log(u1)).squareRoot() * cos(2 * Double.pi * u2)
        return config.clickDwellMedian * exp(config.clickDwellSigma * z)
    }
}

/// SplitMix64, for reproducible simulations and tests. The daemon uses the system's random source instead.
public struct SeededRandom {
    private var state: UInt64
    public init(seed: UInt64) { state = seed }
    public mutating func next() -> Double {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        z ^= z >> 31
        return Double(z >> 11) / Double(1 << 53)
    }
}
