/// The unit of a CGEvent timestamp.
///
/// Apple documents CGEvent timestamps as nanoseconds since boot, but on Apple silicon they are mach ticks
/// (24 MHz, timebase 125/3). The shaper schedules in uptime nanoseconds and works out the event unit from the
/// first real event it sees, so delivered timestamps land exactly on the grid either way.
public enum EventTimestampUnit: Equatable, Sendable {
    case nanoseconds
    case machTicks(numer: UInt32, denom: UInt32)

    /// Picks whichever clock reading is closer to a real event's timestamp. Returns nil for a zero timestamp.
    public static func infer(
        eventTimestamp: UInt64,
        nowNanoseconds: UInt64,
        nowMachTicks: UInt64,
        numer: UInt32,
        denom: UInt32
    ) -> EventTimestampUnit? {
        guard eventTimestamp != 0 else { return nil }
        if numer == denom { return .nanoseconds }
        let toNs = absDiff(eventTimestamp, nowNanoseconds)
        let toTicks = absDiff(eventTimestamp, nowMachTicks)
        return toTicks < toNs ? .machTicks(numer: numer, denom: denom) : .nanoseconds
    }

    /// Converts uptime nanoseconds to this unit.
    public func eventTimestamp(fromNanoseconds ns: UInt64) -> UInt64 {
        switch self {
        case .nanoseconds:
            return ns
        case let .machTicks(numer, denom):
            let n = UInt64(numer), d = UInt64(denom)
            return (ns / n) * d + ((ns % n) * d) / n
        }
    }

    public var label: String {
        switch self {
        case .nanoseconds: return "nanoseconds"
        case let .machTicks(n, d): return "mach ticks (\(n)/\(d))"
        }
    }
}

@inline(__always) func absDiff(_ a: UInt64, _ b: UInt64) -> UInt64 { a > b ? a - b : b - a }
