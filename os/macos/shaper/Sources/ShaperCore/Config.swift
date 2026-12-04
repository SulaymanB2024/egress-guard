import Foundation

/// The shaper's settings, read from `config.json`. Any key left out takes its default.
public struct ShaperConfig: Codable, Equatable, Sendable {
    /// No key event ever waits longer than this, whatever the config says.
    public static let hardMaxKeyLatencyMs = 60.0

    public struct Pointer: Codable, Equatable, Sendable {
        public var enabled = true
        /// Frame rate of the resampled pointer stream. Scroll events share the same frames.
        public var hz = 60.0
        /// Also put button presses on the frame grid (hides click dwell below one frame).
        public var buttons = true
        public init() {}
    }

    public struct Wheel: Codable, Equatable, Sendable {
        public var enabled = true
        /// Trackpad and Magic Mouse scrolls are delivered in multiples of this many points.
        public var continuousStepPoints = 10.0
        /// Each notch of a wheel mouse is worth exactly this many lines.
        public var discreteStepLines = 1.0
        /// Momentum updates smaller than this on both axes are dropped.
        public var momentumFloorPoints = 10.0
        public init() {}
    }

    public struct Keys: Codable, Equatable, Sendable {
        public var enabled = true
        /// Key events leave only on this grid.
        public var gridMs = 15.0
        /// Upper bound on the delay any key event gets. Never above 60.
        public var maxLatencyMs = 60.0
        public init() {}
    }

    public var enabled = true
    /// Bundle identifiers of the apps that get shaped input while frontmost.
    public var apps = ["com.google.Chrome"]
    public var pointer = Pointer()
    public var wheel = Wheel()
    public var keys = Keys()

    public init() {}

    public enum ConfigError: Error, CustomStringConvertible, Equatable {
        case invalid(String)
        public var description: String {
            switch self { case let .invalid(why): return why }
        }
    }

    /// Returns the config if every value is in range, otherwise says which one is not.
    public func validated() throws -> ShaperConfig {
        func check(_ ok: Bool, _ why: String) throws { if !ok { throw ConfigError.invalid(why) } }
        try check(!apps.isEmpty, "apps must name at least one bundle identifier")
        try check(pointer.hz >= 10 && pointer.hz <= 240, "pointer.hz must be between 10 and 240")
        try check(wheel.continuousStepPoints > 0 && wheel.continuousStepPoints <= 200,
                  "wheel.continuousStepPoints must be above 0 and at most 200")
        try check(wheel.discreteStepLines > 0 && wheel.discreteStepLines <= 10,
                  "wheel.discreteStepLines must be above 0 and at most 10")
        try check(wheel.momentumFloorPoints >= 0 && wheel.momentumFloorPoints <= 200,
                  "wheel.momentumFloorPoints must be between 0 and 200")
        try check(keys.maxLatencyMs > 0 && keys.maxLatencyMs <= Self.hardMaxKeyLatencyMs,
                  "keys.maxLatencyMs must be above 0 and at most \(Int(Self.hardMaxKeyLatencyMs))")
        try check(keys.gridMs >= 1 && keys.gridMs <= keys.maxLatencyMs,
                  "keys.gridMs must be at least 1 and no more than keys.maxLatencyMs")
        return self
    }

    public static func load(from data: Data) throws -> ShaperConfig {
        try JSONDecoder().decode(ShaperConfig.self, from: data).validated()
    }

    public func encoded() throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        return try encoder.encode(self)
    }
}

// Decoding that falls back to the default for any missing key.
extension ShaperConfig {
    private enum CodingKeys: String, CodingKey { case enabled, apps, pointer, wheel, keys }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let d = ShaperConfig()
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? d.enabled
        apps = try c.decodeIfPresent([String].self, forKey: .apps) ?? d.apps
        pointer = try c.decodeIfPresent(Pointer.self, forKey: .pointer) ?? d.pointer
        wheel = try c.decodeIfPresent(Wheel.self, forKey: .wheel) ?? d.wheel
        keys = try c.decodeIfPresent(Keys.self, forKey: .keys) ?? d.keys
    }
}

extension ShaperConfig.Pointer {
    private enum CodingKeys: String, CodingKey { case enabled, hz, buttons }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.init()
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? enabled
        hz = try c.decodeIfPresent(Double.self, forKey: .hz) ?? hz
        buttons = try c.decodeIfPresent(Bool.self, forKey: .buttons) ?? buttons
    }
}

extension ShaperConfig.Wheel {
    private enum CodingKeys: String, CodingKey {
        case enabled, continuousStepPoints, discreteStepLines, momentumFloorPoints
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.init()
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? enabled
        continuousStepPoints = try c.decodeIfPresent(Double.self, forKey: .continuousStepPoints) ?? continuousStepPoints
        discreteStepLines = try c.decodeIfPresent(Double.self, forKey: .discreteStepLines) ?? discreteStepLines
        momentumFloorPoints = try c.decodeIfPresent(Double.self, forKey: .momentumFloorPoints) ?? momentumFloorPoints
    }
}

extension ShaperConfig.Keys {
    private enum CodingKeys: String, CodingKey { case enabled, gridMs, maxLatencyMs }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.init()
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? enabled
        gridMs = try c.decodeIfPresent(Double.self, forKey: .gridMs) ?? gridMs
        maxLatencyMs = try c.decodeIfPresent(Double.self, forKey: .maxLatencyMs) ?? maxLatencyMs
    }
}
