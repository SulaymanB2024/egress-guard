/// A fixed time grid on the uptime clock, in nanoseconds.
///
/// Grid points are whole multiples of `periodNs` counted from zero, so the grid's phase is the same in every
/// session and carries nothing about when the shaper started.
public struct Grid: Equatable, Sendable {
    public let periodNs: UInt64

    public init(periodNs: UInt64) {
        precondition(periodNs > 0, "grid period must be positive")
        self.periodNs = periodNs
    }

    public init(hz: Double) {
        self.init(periodNs: UInt64((1_000_000_000.0 / hz).rounded()))
    }

    public init(milliseconds: Double) {
        self.init(periodNs: UInt64((milliseconds * 1_000_000.0).rounded()))
    }

    /// The first grid point at or after `t`.
    public func ceil(_ t: UInt64) -> UInt64 {
        let r = t % periodNs
        return r == 0 ? t : t + (periodNs - r)
    }

    public func isOnGrid(_ t: UInt64) -> Bool { t % periodNs == 0 }
}
