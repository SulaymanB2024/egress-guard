/// Finger phase of a trackpad scroll gesture (CGEvent field `scrollWheelEventScrollPhase`).
public enum ScrollPhase: Int64, Sendable {
    case none = 0, began = 1, changed = 2, ended = 4, cancelled = 8, mayBegin = 128
}

/// Inertial phase after the finger lifts (CGEvent field `scrollWheelEventMomentumPhase`).
public enum MomentumPhase: Int64, Sendable {
    case none = 0, begin = 1, `continue` = 2, end = 3
}

public struct WheelDelta: Equatable, Sendable {
    public var x: Double
    public var y: Double

    public init(x: Double, y: Double) {
        self.x = x
        self.y = y
    }

    public static let zero = WheelDelta(x: 0, y: 0)
    public var isZero: Bool { x == 0 && y == 0 }

    public static func + (a: WheelDelta, b: WheelDelta) -> WheelDelta { WheelDelta(x: a.x + b.x, y: a.y + b.y) }
    public static func - (a: WheelDelta, b: WheelDelta) -> WheelDelta { WheelDelta(x: a.x - b.x, y: a.y - b.y) }
}

/// One scroll event, reduced to what quantizing needs.
///
/// For a continuous device (trackpad, Magic Mouse) `delta` is in points. For a notched wheel it counts notches:
/// each wheel event contributes its direction (-1, 0 or +1 per axis), whatever macOS acceleration made of it.
public struct WheelSample: Equatable, Sendable {
    public var continuous: Bool
    public var phase: ScrollPhase
    public var momentum: MomentumPhase
    public var delta: WheelDelta

    public init(continuous: Bool, phase: ScrollPhase = .none, momentum: MomentumPhase = .none, delta: WheelDelta) {
        self.continuous = continuous
        self.phase = phase
        self.momentum = momentum
        self.delta = delta
    }

    public var startsGesture: Bool { phase == .began || phase == .mayBegin || momentum == .begin }
    public var endsGesture: Bool { phase == .ended || phase == .cancelled || momentum == .end }
    /// Phase changes are what Chrome's gesture handling keys on, so they are never dropped or merged away.
    public var isTransition: Bool { startsGesture || endsGesture }

    /// Folds a newer scroll event into a pending one in the same frame, or returns nil when both must be
    /// delivered. A start event stays the carrier for the updates that follow it in its frame.
    public static func fold(older: WheelSample, newer: WheelSample) -> WheelSample? {
        guard older.continuous == newer.continuous, !newer.isTransition, !older.endsGesture else { return nil }
        var carrier = older.startsGesture ? older : newer
        carrier.delta = older.delta + newer.delta
        return carrier
    }
}

/// Turns scroll deltas into fixed steps.
///
/// - Continuous devices: deltas are summed and delivered in whole multiples of `stepPoints`; the remainder
///   carries to the next frame and is discarded when the gesture or its momentum ends. An update that rounds to
///   zero is dropped. Momentum updates smaller than `momentumFloorPoints` on both axes are dropped outright: they
///   are the decay tail that encodes the device's and the flick's inertia curve.
/// - Notched wheels: every notch is worth exactly `stepLines` lines, so macOS wheel acceleration (a function of
///   how fast the wheel turned) never reaches the page.
public struct WheelQuantizer: Sendable {
    public var stepPoints: Double
    public var stepLines: Double
    public var momentumFloorPoints: Double

    public private(set) var residual = WheelDelta.zero
    private var residualIsContinuous = true

    public init(stepPoints: Double, stepLines: Double, momentumFloorPoints: Double) {
        precondition(stepPoints > 0 && stepLines > 0 && momentumFloorPoints >= 0)
        self.stepPoints = stepPoints
        self.stepLines = stepLines
        self.momentumFloorPoints = momentumFloorPoints
    }

    /// True for a momentum update so small it is dropped before it is queued.
    public func isMomentumMicroDelta(_ s: WheelSample) -> Bool {
        s.continuous && s.momentum == .continue
            && abs(s.delta.x) < momentumFloorPoints && abs(s.delta.y) < momentumFloorPoints
    }

    /// The delta to deliver for a sample at its release time, or nil to drop the event.
    /// Continuous output is in points; notched output is in lines.
    public mutating func quantize(_ s: WheelSample) -> WheelDelta? {
        if s.continuous != residualIsContinuous {
            residual = .zero
            residualIsContinuous = s.continuous
        }
        guard s.continuous else {
            let out = WheelDelta(x: s.delta.x * stepLines, y: s.delta.y * stepLines)
            return out.isZero && !s.isTransition ? nil : out
        }
        if s.phase == .began || s.phase == .mayBegin { residual = .zero }
        let total = residual + s.delta
        let out = WheelDelta(x: Self.steps(total.x, stepPoints), y: Self.steps(total.y, stepPoints))
        residual = total - out
        if s.endsGesture { residual = .zero }
        return out.isZero && !s.isTransition ? nil : out
    }

    /// The whole multiple of `step` closest to `v` without passing it (toward zero).
    static func steps(_ v: Double, _ step: Double) -> Double {
        (v / step).rounded(.towardZero) * step
    }
}
