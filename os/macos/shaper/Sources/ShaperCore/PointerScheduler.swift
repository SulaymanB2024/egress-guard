/// What a pointer event is, for scheduling.
public enum PointerKind: Equatable, Sendable {
    /// Mouse moved or dragged. Moves are coalesced: at most one leaves per frame, carrying the latest position.
    case motion
    /// Button down or up. Never dropped, never reordered.
    case button
    /// Scroll wheel or trackpad scroll. Consecutive scroll events in one frame are folded together.
    case wheel
}

/// A pointer event waiting for its frame.
public struct PointerItem<P> {
    public var payload: P
    public let kind: PointerKind
    /// Arrival of the newest event folded into this item.
    public let arrival: UInt64
    /// Arrival of the oldest event folded into this item.
    public let firstArrival: UInt64
    public let release: UInt64
    public let shaped: Bool
    /// How many earlier events were folded into this one.
    public let folded: Int
}

/// Resamples pointer input onto a fixed frame grid (60 Hz by default).
///
/// - Every shaped pointer event leaves on a frame boundary, at `frame.ceil(arrival)`, so the delivered stream
///   lags the real one by less than one frame. The on-screen cursor is drawn by the window server and does not
///   lag at all.
/// - At most one motion event leaves per frame. A newer move in the same frame absorbs the pending one (the
///   payload's fold function sums the deltas), so the latest position wins and relative movement is kept.
/// - Buttons and scroll events keep their order relative to everything else. When a click falls between two
///   moves in one frame, the earlier move is folded into the later one; the click carries its own location.
public final class PointerScheduler<P> {
    public let frame: Grid

    private var items: [PointerItem<P>] = []
    private var lastRelease: UInt64 = 0
    private let foldMotion: (_ older: P, _ newer: P) -> P
    private let foldWheel: (_ older: P, _ newer: P) -> P?

    public private(set) var foldedMotion = 0
    public private(set) var foldedWheel = 0
    public private(set) var maxLagNs: UInt64 = 0

    /// - Parameters:
    ///   - foldMotion: combines a pending move with a newer one; the newer event carries the result.
    ///   - foldWheel: combines a pending scroll event with a newer one, or returns nil when they must stay
    ///     separate (a gesture starting or ending).
    public init(
        frame: Grid,
        foldMotion: @escaping (_ older: P, _ newer: P) -> P,
        foldWheel: @escaping (_ older: P, _ newer: P) -> P?
    ) {
        self.frame = frame
        self.foldMotion = foldMotion
        self.foldWheel = foldWheel
    }

    public var isEmpty: Bool { items.isEmpty }
    public var count: Int { items.count }
    public var nextRelease: UInt64? { items.first?.release }

    /// Queues an event and returns its release time. `shaped: false` keeps it in order without a grid or folding.
    @discardableResult
    public func enqueue(_ payload: P, kind: PointerKind, arrival: UInt64, shaped: Bool) -> UInt64 {
        let floor = max(arrival, lastRelease)
        guard shaped else {
            items.append(PointerItem(payload: payload, kind: kind, arrival: arrival, firstArrival: arrival,
                                     release: floor, shaped: false, folded: 0))
            lastRelease = floor
            return floor
        }

        let release = frame.ceil(floor)
        switch kind {
        case .motion:
            var merged = payload
            var folded = 0
            var first = arrival
            // Items are in release order, so everything in this frame sits at the tail.
            var i = items.count - 1
            while i >= 0, items[i].release == release {
                if items[i].kind == .motion, items[i].shaped {
                    let old = items.remove(at: i)
                    merged = foldMotion(old.payload, merged)
                    folded = old.folded + 1
                    first = min(first, old.firstArrival)
                    foldedMotion += 1
                    break // there is never more than one motion item per frame
                }
                i -= 1
            }
            items.append(PointerItem(payload: merged, kind: .motion, arrival: arrival, firstArrival: first,
                                     release: release, shaped: true, folded: folded))
        case .wheel:
            if let last = items.last, last.kind == .wheel, last.shaped, last.release == release,
               let merged = foldWheel(last.payload, payload) {
                items[items.count - 1] = PointerItem(payload: merged, kind: .wheel, arrival: arrival,
                                                     firstArrival: last.firstArrival, release: release,
                                                     shaped: true, folded: last.folded + 1)
                foldedWheel += 1
            } else {
                items.append(PointerItem(payload: payload, kind: .wheel, arrival: arrival, firstArrival: arrival,
                                         release: release, shaped: true, folded: 0))
            }
        case .button:
            items.append(PointerItem(payload: payload, kind: .button, arrival: arrival, firstArrival: arrival,
                                     release: release, shaped: true, folded: 0))
        }
        lastRelease = release
        maxLagNs = max(maxLagNs, release - arrival)
        return release
    }

    /// Everything whose frame has come, oldest first.
    public func popDue(now: UInt64) -> [PointerItem<P>] {
        var n = 0
        while n < items.count, items[n].release <= now { n += 1 }
        guard n > 0 else { return [] }
        let out = Array(items[..<n])
        items.removeFirst(n)
        return out
    }

    /// Everything still waiting, oldest first. Used on shutdown.
    public func drainAll() -> [PointerItem<P>] {
        let out = items
        items.removeAll()
        return out
    }
}
