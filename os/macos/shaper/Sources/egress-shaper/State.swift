import Foundation

/// Counters only. The shaper never records which keys were pressed, where the pointer went or what was scrolled.
struct ShaperStats: Codable, Equatable {
    var keysDelivered = 0
    var keyMaxLatencyMs = 0.0
    var motionDelivered = 0
    var motionFolded = 0
    var pointerMaxLagMs = 0.0
    var buttonsDelivered = 0
    var wheelDelivered = 0
    var wheelFolded = 0
    var wheelDroppedMomentum = 0
    var wheelDroppedBelowStep = 0
    /// Events passed straight through because shaping was off for them and nothing was waiting.
    var passedThrough = 0
    /// Events another program posted with its own tag; left alone.
    var foreign = 0
    /// Our own re-posted events seen again by the tap (should stay 0).
    var reentered = 0
    var tapReenabled = 0
}

struct ShaperState: Codable {
    var phase: String
    var message: String?
    var pid: Int32 = getpid()
    var updatedAt = ISO8601DateFormatter().string(from: Date())
    var startedAt: String?
    var timestampUnit: String?
    var shapingNow: Bool?
    /// How held events go back into the stream ("tapPost", "sessionPost"), and whether that is confirmed.
    var delivery: String?
    var stats: ShaperStats?

    func write() {
        var copy = self
        copy.updatedAt = ISO8601DateFormatter().string(from: Date())
        do {
            try FileManager.default.createDirectory(at: Paths.supportDir, withIntermediateDirectories: true)
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
            try encoder.encode(copy).write(to: Paths.state, options: .atomic)
        } catch {
            log("could not write state: \(error)")
        }
    }

    static func read() -> ShaperState? {
        guard let data = try? Data(contentsOf: Paths.state) else { return nil }
        return try? JSONDecoder().decode(ShaperState.self, from: data)
    }
}
