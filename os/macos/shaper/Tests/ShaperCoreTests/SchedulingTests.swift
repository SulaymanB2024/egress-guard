import Foundation
import Testing
@testable import ShaperCore

/// Small deterministic generator so the randomized tests are repeatable.
struct SplitMix64 {
    var state: UInt64
    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
    mutating func below(_ n: UInt64) -> UInt64 { next() % n }
}

let ms: UInt64 = 1_000_000
let base: UInt64 = 84_910_150_850_625 // a realistic uptime, deliberately off-grid

// MARK: - Grid

@Test func gridCeilsToTheNextPoint() {
    let g = Grid(milliseconds: 15)
    #expect(g.periodNs == 15 * ms)
    #expect(g.ceil(0) == 0)
    #expect(g.ceil(1) == 15 * ms)
    #expect(g.ceil(15 * ms) == 15 * ms)
    #expect(g.ceil(15 * ms + 1) == 30 * ms)
    #expect(Grid(hz: 60).periodNs == 16_666_667)
}

// MARK: - Key FIFO

@Test func keyFIFOReleasesOnGridInOrderWithinBound() {
    let fifo = KeyFIFO<Int>(grid: Grid(milliseconds: 15), maxLatencyNs: 60 * ms)
    var rng = SplitMix64(state: 42)
    var t = base
    for i in 0..<5000 {
        // Typing-like gaps from 0.1 ms (rollover) to 400 ms, with occasional bursts.
        t += rng.below(4) == 0 ? rng.below(2 * ms) : rng.below(400 * ms)
        fifo.enqueue(i, arrival: t)
    }
    let out = fifo.popDue(now: UInt64.max)
    #expect(out.count == 5000, "no key is ever dropped")
    #expect(out.map(\.payload) == Array(0..<5000), "order is preserved")
    for item in out {
        #expect(item.release % (15 * ms) == 0, "every release is on the 15 ms grid")
        #expect(item.release >= item.arrival, "never released before it arrived")
        #expect(item.latency < 15 * ms, "waits less than one grid step")
        #expect(item.latency <= 60 * ms, "never more than the 60 ms cap")
    }
    #expect(zip(out, out.dropFirst()).allSatisfy { $0.release <= $1.release }, "timestamps never go backwards")
    #expect(fifo.maxObservedLatencyNs < 15 * ms)
}

@Test func keyFIFOGroupsABurstIntoOneSlot() {
    let fifo = KeyFIFO<Int>(grid: Grid(milliseconds: 15), maxLatencyNs: 60 * ms)
    let start = Grid(milliseconds: 15).ceil(base) + 1 // just past a grid point
    for i in 0..<100 { fifo.enqueue(i, arrival: start + UInt64(i) * 10_000) } // 100 events in 1 ms
    let out = fifo.popDue(now: UInt64.max)
    #expect(Set(out.map(\.release)).count == 1, "a burst inside one slot leaves together")
    #expect(out.map(\.payload) == Array(0..<100))
    #expect(out.allSatisfy { $0.latency < 15 * ms })
}

@Test func keyFIFOHoldsUntilDueAndKeepsOrderWhenShapingStops() {
    let fifo = KeyFIFO<String>(grid: Grid(milliseconds: 15), maxLatencyNs: 60 * ms)
    let t = Grid(milliseconds: 15).ceil(base) + 2 * ms
    let r1 = fifo.enqueue("shaped", arrival: t)
    // Chrome loses focus: the next key is not shaped but must still leave after the first.
    let r2 = fifo.enqueue("unshaped", arrival: t + 1 * ms, shaped: false)
    #expect(r1 == t + 13 * ms)
    #expect(r2 == r1, "an unshaped key waits for the shaped one ahead of it, no longer")
    #expect(fifo.popDue(now: r1 - 1).isEmpty, "nothing leaves early")
    #expect(fifo.nextRelease == r1)
    #expect(fifo.popDue(now: r1).map(\.payload) == ["shaped", "unshaped"])
    #expect(fifo.isEmpty)
}

@Test func keyFIFODrainKeepsEverything() {
    let fifo = KeyFIFO<Int>(grid: Grid(milliseconds: 15), maxLatencyNs: 60 * ms)
    for i in 0..<10 { fifo.enqueue(i, arrival: base + UInt64(i) * ms) }
    _ = fifo.popDue(now: base) // nothing due yet
    #expect(fifo.drainAll().map(\.payload) == Array(0..<10))
    #expect(fifo.released == 10)
}

// MARK: - Pointer scheduler

struct Move: Equatable {
    var id: Int
    var dx: Double
}

func pointerScheduler() -> PointerScheduler<Move> {
    PointerScheduler<Move>(
        frame: Grid(hz: 60),
        foldMotion: { older, newer in Move(id: newer.id, dx: older.dx + newer.dx) },
        foldWheel: { _, newer in newer }
    )
}

@Test func pointerEmitsAtMostOneMovePerFrameWithLatestPosition() {
    let s = pointerScheduler()
    let frame = Grid(hz: 60)
    // A 1000 Hz gaming mouse for one second, 1 point per report.
    var lastArrivalByFrame: [UInt64: (UInt64, Int)] = [:]
    for i in 0..<1000 {
        let arrival = base + UInt64(i) * ms
        let release = s.enqueue(Move(id: i, dx: 1), kind: .motion, arrival: arrival, shaped: true)
        lastArrivalByFrame[release] = (arrival, i)
    }
    let out = s.popDue(now: UInt64.max)
    #expect(out.count == lastArrivalByFrame.count)
    #expect(out.count <= 61, "one second at 60 Hz")
    #expect(Set(out.map(\.release)).count == out.count, "at most one move per frame")
    for item in out {
        #expect(frame.isOnGrid(item.release))
        #expect(item.release - item.arrival < frame.periodNs, "the newest position lags less than one frame")
        #expect(item.release - item.firstArrival < frame.periodNs)
        #expect(item.payload.id == lastArrivalByFrame[item.release]!.1, "the latest position in the frame wins")
    }
    #expect(out.reduce(0) { $0 + $1.payload.dx } == 1000, "relative movement is preserved")
    #expect(s.foldedMotion == 1000 - out.count)
}

@Test func pointerKeepsClicksAndFoldsTheMoveAroundThem() {
    let s = pointerScheduler()
    let f0 = Grid(hz: 60).ceil(base) + 1
    s.enqueue(Move(id: 1, dx: 2), kind: .motion, arrival: f0, shaped: true)
    s.enqueue(Move(id: 2, dx: 0), kind: .button, arrival: f0 + 3 * ms, shaped: true)
    s.enqueue(Move(id: 3, dx: 5), kind: .motion, arrival: f0 + 5 * ms, shaped: true)
    s.enqueue(Move(id: 4, dx: 0), kind: .button, arrival: f0 + 90 * ms, shaped: true)
    let out = s.popDue(now: UInt64.max)
    #expect(out.map(\.kind) == [.button, .motion, .button])
    #expect(out.map(\.payload.id) == [2, 3, 4], "buttons are never dropped or reordered")
    #expect(out[1].payload.dx == 7, "the earlier move's delta is carried by the later one")
    #expect(out[0].release == out[1].release, "same frame")
    #expect(out.allSatisfy { Grid(hz: 60).isOnGrid($0.release) })
}

@Test func pointerReleasesOnlyWhenDue() {
    let s = pointerScheduler()
    let release = s.enqueue(Move(id: 1, dx: 1), kind: .motion, arrival: base, shaped: true)
    #expect(s.popDue(now: release - 1).isEmpty)
    #expect(s.nextRelease == release)
    #expect(s.popDue(now: release).count == 1)
    #expect(s.isEmpty)
}

@Test func unshapedPointerEventsKeepOrderWithoutGrid() {
    let s = pointerScheduler()
    let f0 = Grid(hz: 60).ceil(base) + 1
    let r1 = s.enqueue(Move(id: 1, dx: 1), kind: .motion, arrival: f0, shaped: true)
    let r2 = s.enqueue(Move(id: 2, dx: 1), kind: .motion, arrival: f0 + ms, shaped: false)
    #expect(r2 == r1, "waits behind the shaped move")
    let r3 = s.enqueue(Move(id: 3, dx: 1), kind: .motion, arrival: r1 + ms, shaped: false)
    #expect(r3 == r1 + ms, "and passes at once when nothing is ahead of it")
    #expect(s.popDue(now: UInt64.max).map(\.payload.id) == [1, 2, 3], "unshaped moves are never folded")
}

@Test func pointerWheelFoldsOnlyWithinAFrame() {
    let s = PointerScheduler<WheelSample>(
        frame: Grid(hz: 60),
        foldMotion: { _, newer in newer },
        foldWheel: { WheelSample.fold(older: $0, newer: $1) }
    )
    let f0 = Grid(hz: 60).ceil(base) + 1
    let tick = WheelSample(continuous: true, phase: .changed, delta: WheelDelta(x: 0, y: 3))
    for i in 0..<4 { s.enqueue(tick, kind: .wheel, arrival: f0 + UInt64(i) * ms, shaped: true) }
    let end = WheelSample(continuous: true, phase: .ended, delta: .zero)
    s.enqueue(end, kind: .wheel, arrival: f0 + 5 * ms, shaped: true)
    s.enqueue(tick, kind: .wheel, arrival: f0 + 30 * ms, shaped: true)
    let out = s.popDue(now: UInt64.max)
    #expect(out.count == 3)
    #expect(out[0].payload.delta.y == 12, "four updates in one frame fold into one")
    #expect(out[1].payload.phase == .ended, "a gesture end is never folded away")
    #expect(out[2].release > out[1].release)
}

// MARK: - Wheel quantizer

@Test func trackpadDeltasLeaveInWholeStepsAndCarryTheRemainder() {
    var q = WheelQuantizer(stepPoints: 10, stepLines: 1, momentumFloorPoints: 10)
    var delivered = 0.0
    var dropped = 0
    _ = q.quantize(WheelSample(continuous: true, phase: .began, delta: WheelDelta(x: 0, y: 3.7)))
    delivered += 0
    for _ in 0..<50 {
        if let out = q.quantize(WheelSample(continuous: true, phase: .changed, delta: WheelDelta(x: 0, y: 3.7))) {
            #expect(out.y.truncatingRemainder(dividingBy: 10) == 0, "every delivered delta is a whole step")
            #expect(out.x == 0)
            delivered += out.y
        } else {
            dropped += 1
        }
    }
    let total = 3.7 * 51
    #expect(abs(total - delivered - q.residual.y) < 1e-9, "nothing is lost mid-gesture")
    #expect(q.residual.y < 10)
    #expect(dropped > 0, "updates smaller than a step are dropped")
    let end = q.quantize(WheelSample(continuous: true, phase: .ended, delta: .zero))
    #expect(end != nil, "the gesture end is always delivered")
    #expect(q.residual == .zero, "the remainder is discarded at the end of a gesture")
}

@Test func negativeScrollQuantizesTowardZero() {
    var q = WheelQuantizer(stepPoints: 10, stepLines: 1, momentumFloorPoints: 10)
    #expect(q.quantize(WheelSample(continuous: true, phase: .changed, delta: WheelDelta(x: -25, y: -9))) ==
        WheelDelta(x: -20, y: 0))
    #expect(q.residual == WheelDelta(x: -5, y: -9))
}

@Test func momentumMicroDeltasAreRecognised() {
    let q = WheelQuantizer(stepPoints: 10, stepLines: 1, momentumFloorPoints: 10)
    #expect(q.isMomentumMicroDelta(WheelSample(continuous: true, momentum: .continue, delta: WheelDelta(x: 0, y: 4))))
    #expect(!q.isMomentumMicroDelta(WheelSample(continuous: true, momentum: .continue, delta: WheelDelta(x: 0, y: 40))))
    #expect(!q.isMomentumMicroDelta(WheelSample(continuous: true, momentum: .end, delta: WheelDelta(x: 0, y: 1))),
            "the momentum end is a transition and always kept")
    #expect(!q.isMomentumMicroDelta(WheelSample(continuous: true, phase: .changed, delta: WheelDelta(x: 0, y: 1))),
            "finger-phase updates are quantized, not dropped outright")
}

@Test func wheelNotchesIgnoreAcceleration() {
    var q = WheelQuantizer(stepPoints: 10, stepLines: 1, momentumFloorPoints: 10)
    // A slow notch and a fast, accelerated notch both arrive as one notch of direction.
    let slow = q.quantize(WheelSample(continuous: false, delta: WheelDelta(x: 0, y: 1)))
    let fast = q.quantize(WheelSample(continuous: false, delta: WheelDelta(x: 0, y: 1)))
    #expect(slow == WheelDelta(x: 0, y: 1))
    #expect(fast == slow)
    // Three notches folded into one frame move exactly three lines.
    #expect(q.quantize(WheelSample(continuous: false, delta: WheelDelta(x: 0, y: -3))) == WheelDelta(x: 0, y: -3))
}

@Test func wheelFoldRules() {
    let began = WheelSample(continuous: true, phase: .began, delta: WheelDelta(x: 0, y: 2))
    let changed = WheelSample(continuous: true, phase: .changed, delta: WheelDelta(x: 0, y: 5))
    let ended = WheelSample(continuous: true, phase: .ended, delta: .zero)
    let notch = WheelSample(continuous: false, delta: WheelDelta(x: 0, y: 1))
    #expect(WheelSample.fold(older: began, newer: changed)?.phase == .began, "the start event carries the sum")
    #expect(WheelSample.fold(older: began, newer: changed)?.delta.y == 7)
    #expect(WheelSample.fold(older: changed, newer: ended) == nil)
    #expect(WheelSample.fold(older: ended, newer: changed) == nil)
    #expect(WheelSample.fold(older: changed, newer: notch) == nil, "devices are never mixed")
}

// MARK: - Event clock

@Test func timestampUnitIsInferredFromARealEvent() {
    // Apple silicon: mach ticks at 24 MHz, timebase 125/3.
    let nowNs: UInt64 = 84_910_150_850_625
    let nowTicks = nowNs * 3 / 125
    let unit = EventTimestampUnit.infer(eventTimestamp: nowTicks - 50_000, nowNanoseconds: nowNs,
                                        nowMachTicks: nowTicks, numer: 125, denom: 3)
    #expect(unit == .machTicks(numer: 125, denom: 3))
    #expect(EventTimestampUnit.infer(eventTimestamp: nowNs - 3 * ms, nowNanoseconds: nowNs,
                                     nowMachTicks: nowTicks, numer: 125, denom: 3) == .nanoseconds)
    #expect(EventTimestampUnit.infer(eventTimestamp: 0, nowNanoseconds: nowNs, nowMachTicks: nowTicks,
                                     numer: 125, denom: 3) == nil)
    let grid15 = Grid(milliseconds: 15).ceil(nowNs)
    #expect(EventTimestampUnit.machTicks(numer: 125, denom: 3).eventTimestamp(fromNanoseconds: grid15) ==
        grid15 * 3 / 125)
}

// MARK: - Config

@Test func configDefaultsAndValidation() throws {
    let partial = try ShaperConfig.load(from: Data(#"{"keys": {"gridMs": 20}}"#.utf8))
    #expect(partial.keys.gridMs == 20)
    #expect(partial.keys.maxLatencyMs == 60)
    #expect(partial.pointer.hz == 60)
    #expect(partial.apps == ["com.google.Chrome"])

    #expect(throws: ShaperConfig.ConfigError.self) {
        try ShaperConfig.load(from: Data(#"{"keys": {"maxLatencyMs": 61}}"#.utf8))
    }
    #expect(throws: ShaperConfig.ConfigError.self) {
        try ShaperConfig.load(from: Data(#"{"keys": {"gridMs": 70}}"#.utf8))
    }
    #expect(throws: ShaperConfig.ConfigError.self) {
        try ShaperConfig.load(from: Data(#"{"pointer": {"hz": 1000}}"#.utf8))
    }
    let roundTrip = try ShaperConfig.load(from: ShaperConfig().encoded())
    #expect(roundTrip == ShaperConfig())
}
