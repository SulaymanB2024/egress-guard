/// One held event and when it leaves the queue.
public struct Scheduled<P> {
    public var payload: P
    /// When the event reached the shaper.
    public let arrival: UInt64
    /// When the event is handed back to the system. Also the timestamp the event is delivered with.
    public let release: UInt64
    /// False when the event only waited for order (shaping was off for it), so `release` is not on a grid.
    public let shaped: Bool

    public var latency: UInt64 { release - arrival }
}

/// Key-timing FIFO.
///
/// Key-down, key-up and modifier events leave in exactly the order they arrived, never dropped or merged, and
/// only on grid points (15 ms by default). Several events that fall into the same grid slot leave together with
/// the same timestamp, so the page sees dwell and flight times in whole grid steps.
///
/// Latency bound: a shaped event leaves at `grid.ceil(arrival)` (proof in the README), so it waits less than one
/// grid period. The initializer refuses a grid wider than `maxLatencyNs`, and the config caps that at 60 ms.
public final class KeyFIFO<P> {
    public let grid: Grid
    public let maxLatencyNs: UInt64

    private var items: [Scheduled<P>] = []
    private var head = 0
    private var lastRelease: UInt64 = 0

    public private(set) var released = 0
    public private(set) var maxObservedLatencyNs: UInt64 = 0

    public init(grid: Grid, maxLatencyNs: UInt64) {
        precondition(grid.periodNs <= maxLatencyNs, "the key grid must not be wider than the latency cap")
        self.grid = grid
        self.maxLatencyNs = maxLatencyNs
    }

    public var isEmpty: Bool { head >= items.count }
    public var count: Int { items.count - head }
    public var nextRelease: UInt64? { isEmpty ? nil : items[head].release }

    /// Queues an event. `shaped: false` keeps the event in order behind earlier ones without quantizing it; the
    /// shaper uses that when Chrome is no longer frontmost but earlier key events are still waiting.
    @discardableResult
    public func enqueue(_ payload: P, arrival: UInt64, shaped: Bool = true) -> UInt64 {
        let floor = max(arrival, lastRelease)
        let release = shaped ? grid.ceil(floor) : floor
        lastRelease = release
        items.append(Scheduled(payload: payload, arrival: arrival, release: release, shaped: shaped))
        if shaped { maxObservedLatencyNs = max(maxObservedLatencyNs, release - arrival) }
        return release
    }

    /// Everything whose release time has come, oldest first.
    public func popDue(now: UInt64) -> [Scheduled<P>] {
        var out: [Scheduled<P>] = []
        while head < items.count, items[head].release <= now {
            out.append(items[head])
            head += 1
        }
        released += out.count
        compact()
        return out
    }

    /// Everything still waiting, oldest first. Used on shutdown so no key is lost.
    public func drainAll() -> [Scheduled<P>] {
        let out = Array(items[head...])
        items.removeAll()
        head = 0
        released += out.count
        return out
    }

    private func compact() {
        if head == items.count {
            items.removeAll(keepingCapacity: true)
            head = 0
        } else if head > 64, head * 2 > items.count {
            items.removeFirst(head)
            head = 0
        }
    }
}
