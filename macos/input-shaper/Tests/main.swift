// Checks for the shaping schedule. Built with the core by build.sh (no XCTest: the Command Line Tools here
// cannot link SwiftPM or XCTest). Exits non-zero on the first failed expectation.
import Darwin

var failures = 0
func expect(_ ok: Bool, _ what: String, file: String = #file, line: Int = #line) {
    if !ok { failures += 1; print("FAIL \(what) (line \(line))") }
}

struct Rec { var id: Int; var x = 0.0; var y = 0.0 }
let ms: UInt64 = 1_000_000
let tick = 16_666_667.0

func core(seed: UInt64 = 1) -> ShaperCore<Rec> {
    var rng = SeededRandom(seed: seed)
    return ShaperCore<Rec>(uniform: { rng.next() })
}

/// Feed (time, input, record) in order the way the daemon does: whatever is due before each arrival is posted first.
func run(_ c: ShaperCore<Rec>, _ events: [(UInt64, Input, Rec)]) -> [Output<Rec>] {
    var out: [Output<Rec>] = []
    for (t, input, rec) in events {
        out += c.take(dueBy: t)
        _ = c.ingest(input, payload: rec, at: t)
    }
    out += c.drain()
    return out
}

func median(_ v: [Double]) -> Double { let s = v.sorted(); return s.isEmpty ? .nan : s[s.count / 2] }

func test(_ name: String, _ body: () -> Void) {
    let before = failures
    body()
    print((failures == before ? "ok   " : "FAIL ") + name)
}

test("a 1000 Hz mouse becomes one sample per 60 Hz tick, with no motion lost") {
    for rate in [1000.0, 500.0, 125.0, 120.0] {
        let c = core()
        var events: [(UInt64, Input, Rec)] = []
        let n = Int(rate * 2)
        for i in 0..<n {
            let t = UInt64(Double(i) * 1e9 / rate) + 5 * ms
            events.append((t, .move(dx: 1, dy: -0.5), Rec(id: i, x: Double(i + 1), y: -Double(i + 1) / 2)))
        }
        let out = run(c, events)
        let dts = zip(out.dropFirst(), out).map { Double($0.due - $1.due) }
        expect(abs(median(dts) - tick) < 0.5e6, "\(rate) Hz: median interval \(median(dts)) is one tick")
        expect(dts.allSatisfy { abs($0 - tick) <= 0.8e6 }, "\(rate) Hz: every interval within ±0.8 ms of a tick")
        let sum = out.reduce(0.0) { if case .move(let dx, _) = $1.kind { return $0 + dx }; return $0 }
        expect(sum == Double(n), "\(rate) Hz: summed deltas \(sum) equal the real motion \(n)")
        expect(out.last?.payload.id == n - 1, "\(rate) Hz: the last sample is the newest real position")
    }
}

test("a press lands where the pointer is, at once, after a flush of the waiting sample") {
    let c = core()
    var events: [(UInt64, Input, Rec)] = []
    for i in 0..<50 { events.append((UInt64(i) * ms, .move(dx: 1, dy: 0), Rec(id: i, x: Double(i)))) }
    events.append((50 * ms + 300_000, .buttonDown(.left), Rec(id: 100, x: 49)))
    events.append((50 * ms + 300_000 + 200 * ms, .buttonUp(.left), Rec(id: 101, x: 49)))
    let out = run(c, events)
    let down = out.firstIndex { $0.payload.id == 100 }!
    expect(out[down].due == 50 * ms + 300_000, "the press is not delayed")
    expect(out[down - 1].payload.x == 49 && out[down - 1].due <= out[down].due, "the sample before the press is the real position")
    let up = out.first { $0.payload.id == 101 }!
    expect(up.due == 250 * ms + 300_000, "a 200 ms click keeps its dwell")
}

test("short clicks stretch toward the log-normal, by at most 45 ms") {
    var added: [Double] = []
    for seed in 1...400 {
        let c = core(seed: UInt64(seed))
        let real = UInt64(30 + seed % 90) * ms
        let out = run(c, [(10 * ms, .buttonDown(.left), Rec(id: 0)), (10 * ms + real, .buttonUp(.left), Rec(id: 1))])
        let dwell = out[1].due - out[0].due
        expect(dwell >= real, "a click is never shortened")
        added.append(Double(dwell - real))
    }
    expect(added.max()! <= 45e6, "added dwell \(added.max()!) ≤ 45 ms")
    expect(added.filter { $0 > 0 }.count > 200, "most short clicks are stretched")
}

test("keys stay first in, first out, within 60 ms, with a 25 ms dwell floor") {
    for seed in 1...200 {
        let c = core(seed: UInt64(seed))
        var r = SeededRandom(seed: UInt64(seed) * 7)
        var events: [(UInt64, Input, Rec)] = []
        var t: UInt64 = 0
        for i in 0..<40 {                              // a fast typist with rollover: next press before the release
            t += UInt64(40 + r.next() * 120) * ms
            let dwell = UInt64(8 + r.next() * 120) * ms
            events.append((t, .keyDown(code: i % 7, shortcut: false), Rec(id: 2 * i)))
            events.append((t + dwell, .keyUp(code: i % 7, shortcut: false), Rec(id: 2 * i + 1)))
        }
        events.sort { $0.0 < $1.0 }
        let arrival = Dictionary(uniqueKeysWithValues: events.map { ($0.2.id, $0.0) })
        let out = run(c, events)
        expect(out.map { $0.payload.id } == events.map { $0.2.id }, "seed \(seed): order unchanged")
        for o in out { expect(o.due - arrival[o.payload.id]! <= 60 * ms, "seed \(seed): added latency \(o.due - arrival[o.payload.id]!) ≤ 60 ms") }
        var downAt: [Int: UInt64] = [:]
        for o in out {
            if o.payload.id % 2 == 0 { downAt[o.payload.id / 2 % 7] = o.due }
            else if let d = downAt[o.payload.id / 2 % 7] { expect(o.due - d >= 25 * ms, "seed \(seed): dwell \(o.due - d) ≥ 25 ms") }
        }
    }
}

test("shortcuts pass through with nothing added, and a modifier-click stays one") {
    let c = core()
    let out = run(c, [(10 * ms, .flags(shortcut: true), Rec(id: 0)), (60 * ms, .keyDown(code: 8, shortcut: true), Rec(id: 1)),
                      (130 * ms, .keyUp(code: 8, shortcut: true), Rec(id: 2)), (200 * ms, .flags(shortcut: true), Rec(id: 3))])
    expect(out.map { $0.due } == [10 * ms, 60 * ms, 130 * ms, 200 * ms], "shortcut timing untouched")
    let c2 = core(seed: 9)
    let out2 = run(c2, [(10 * ms, .flags(shortcut: false), Rec(id: 0)), (11 * ms, .buttonDown(.left), Rec(id: 1)), (90 * ms, .buttonUp(.left), Rec(id: 2)),
                        (91 * ms, .keyDown(code: 3, shortcut: false), Rec(id: 3))])
    expect(out2.map { $0.payload.id } == [0, 1, 2, 3], "shift-click and click-then-type keep their order")
}

test("pointer samples do not wait for typing") {
    let c = core(seed: 3)
    var events: [(UInt64, Input, Rec)] = []
    for i in 0..<20 { events.append((UInt64(i) * 30 * ms, .keyDown(code: i, shortcut: false), Rec(id: 1000 + i))) }
    for i in 0..<600 { events.append((UInt64(i) * ms, .move(dx: 1, dy: 0), Rec(id: i))) }
    events.sort { $0.0 < $1.0 }
    let out = run(c, events)
    var last: UInt64 = 0
    for o in out where o.payload.id < 1000 { expect(o.due - last >= 15_800_000 || last == 0, "moves stay a tick apart"); last = o.due }
    let moveLag = out.filter { $0.payload.id < 1000 }.map { Double($0.due) - Double($0.payload.id) * 1e6 }
    expect(moveLag.max()! <= tick + 0.5e6, "a sample waits at most one tick (\(moveLag.max()!))")
}

test("a trackpad gesture becomes vertical 40 px notches on the tick, with drift and momentum gone") {
    let c = core()
    var events: [(UInt64, Input, Rec)] = []
    var t: UInt64 = 10 * ms, total = 0.0, id = 0
    events.append((t, .scroll(Scroll(continuous: true, phase: 1, dx: 0.5, dy: -2)), Rec(id: id))); total += -2
    for i in 0..<60 {                                  // ~8 ms samples, a bell-shaped speed profile, sideways drift
        t += 8 * ms; id += 1
        let dy = -12 * sin(Double(i) / 60 * Double.pi) - 0.4
        total += dy
        events.append((t, .scroll(Scroll(continuous: true, phase: 2, dx: i % 3 == 0 ? 1.5 : -1, dy: dy)), Rec(id: id)))
    }
    t += 8 * ms; id += 1
    events.append((t, .scroll(Scroll(continuous: true, phase: 4)), Rec(id: id)))
    for i in 0..<40 { t += 16 * ms; id += 1; events.append((t, .scroll(Scroll(continuous: true, momentum: i == 0 ? 1 : 2, dy: -8 * exp(-Double(i) / 10))), Rec(id: id))) }
    let out = run(c, events)
    var lines = 0
    for o in out {
        guard case .notch(let axis, let l) = o.kind else { expect(false, "only notches come out"); continue }
        expect(axis == .vertical, "no horizontal drift")
        lines += l
    }
    expect(abs(Double(lines) * 40 - total) <= 20, "notches sum to the finger's distance (\(lines * 40) vs \(total)), momentum dropped")
    let dts = zip(out.dropFirst(), out).map { Double($0.due - $1.due) }
    expect(dts.allSatisfy { $0 >= tick - 0.8e6 }, "at most one notch a tick")
    expect(out.allSatisfy { if case .notch(_, let l) = $0.kind { return abs(l) == 1 }; return false }, "a moderate gesture is single-line notches")
}

test("an accelerated wheel turns into single-line notches, and a fast flick widens to at most 3 lines") {
    let c = core()
    let out = run(c, [(0, .scroll(Scroll(continuous: false, dy: 120)), Rec(id: 0))])
    expect(out.count == 3 && out.allSatisfy { $0.kind == .notch(axis: .vertical, lines: 1) }, "3 lines become 3 notches")
    let c2 = core()
    var events: [(UInt64, Input, Rec)] = [(0, .scroll(Scroll(continuous: true, phase: 1, dy: -10)), Rec(id: 0))]
    for i in 1...20 { events.append((UInt64(i) * 4 * ms, .scroll(Scroll(continuous: true, phase: 2, dy: -60)), Rec(id: i))) }
    let out2 = run(c2, events)
    let widths = out2.compactMap { o -> Int? in if case .notch(_, let l) = o.kind { return abs(l) }; return nil }
    expect(widths.max()! <= 3, "no notch over 3 lines")
    let added = out2.map { Double($0.due) }.max()! - 80e6
    expect(added <= 60e6, "the backlog stays under 60 ms (\(added))")
}

test("a horizontal gesture keeps its axis and zeroes vertical drift") {
    let c = core()
    var events: [(UInt64, Input, Rec)] = [(0, .scroll(Scroll(continuous: true, phase: 1, dx: 4, dy: 1)), Rec(id: 0))]
    for i in 1...30 { events.append((UInt64(i) * 8 * ms, .scroll(Scroll(continuous: true, phase: 2, dx: 9, dy: i % 2 == 0 ? 2 : -2)), Rec(id: i))) }
    let out = run(c, events)
    expect(!out.isEmpty && out.allSatisfy { if case .notch(let a, _) = $0.kind { return a == .horizontal }; return false }, "horizontal notches only")
}

test("random input keeps both lanes in order, the 60 Hz pointer and the key bound") {
    for seed in 1...50 {
        var r = SeededRandom(seed: UInt64(seed))
        let c = core(seed: UInt64(seed) + 100)
        var events: [(UInt64, Input, Rec)] = []
        var t: UInt64 = 0
        var down: Set<Int> = [], button = false
        for i in 0..<3000 {
            t += UInt64(r.next() * 6 * 1e6)
            let k = r.next()
            let input: Input
            if k < 0.6 { input = .move(dx: 1, dy: 1) }
            else if k < 0.7 { input = .scroll(Scroll(continuous: true, phase: 2, dy: r.next() * 30 - 15)) }
            else if k < 0.8 { input = button ? .buttonUp(.left) : .buttonDown(.left); button.toggle() }
            else if k < 0.95 {
                let code = Int(r.next() * 5)
                if down.contains(code) { input = .keyUp(code: code, shortcut: false); down.remove(code) }
                else { input = .keyDown(code: code, shortcut: false); down.insert(code) }
            } else { input = .flags(shortcut: r.next() < 0.5) }
            events.append((t, input, Rec(id: i)))
        }
        let kinds = Dictionary(uniqueKeysWithValues: events.map { ($0.2.id, $0.1) })
        let arrival = Dictionary(uniqueKeysWithValues: events.map { ($0.2.id, $0.0) })
        let out = run(c, events)
        expect(zip(out.dropFirst(), out).allSatisfy { $0.due >= $1.due }, "seed \(seed): posts never go back in time")
        var lastKeyId = -1, lastButtonId = -1
        for o in out {
            switch kinds[o.payload.id]! {
            case .keyDown, .keyUp, .flags:
                expect(o.payload.id > lastKeyId, "seed \(seed): keys in order"); lastKeyId = o.payload.id
                expect(o.due - arrival[o.payload.id]! <= 60 * ms, "seed \(seed): key latency \(o.due - arrival[o.payload.id]!)")
            case .buttonDown, .buttonUp:
                expect(o.payload.id > lastButtonId, "seed \(seed): buttons in order"); lastButtonId = o.payload.id
            default: break
            }
        }
    }
}

print(failures == 0 ? "all shaping checks passed" : "\(failures) failed")
exit(failures == 0 ? 0 : 1)
