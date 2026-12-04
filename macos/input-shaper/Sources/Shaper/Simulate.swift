import Foundation

/// Runs recorded events through the same schedule the daemon uses, on a virtual clock. Records are the eval lab's
/// fixture format: `t` in milliseconds; `move` (x, y, dx, dy, buttons), `down`/`up` (button, x, y), `wheel` (x, y,
/// DOM deltaX/deltaY with positive = down or right, continuous, phase, momentum), `keydown`/`keyup` (code, key,
/// shortcut) and `flags` (shortcut). The output uses the same format with each event's posting time.
func simulate(_ records: [[String: Any]], seed: UInt64) -> [[String: Any]] {
    var rng = SeededRandom(seed: seed)
    let core = ShaperCore<[String: Any]>(uniform: { rng.next() })
    var codes: [String: Int] = [:]
    var out: [[String: Any]] = []
    let number = { (r: [String: Any], k: String) -> Double in (r[k] as? NSNumber)?.doubleValue ?? 0 }

    func emit(_ items: [Output<[String: Any]>]) {
        for item in items {
            var r = item.payload
            r["t"] = Double(item.due) / 1e6
            switch item.kind {
            case .event: break
            case .move(let dx, let dy): r["dx"] = dx; r["dy"] = dy
            case .notch(let axis, let lines):
                r = ["type": "wheel", "t": Double(item.due) / 1e6, "x": item.payload["x"] ?? 0, "y": item.payload["y"] ?? 0,
                     "deltaX": axis == .horizontal ? Double(-lines) * 40 : 0.0, "deltaY": axis == .vertical ? Double(-lines) * 40 : 0.0,
                     "continuous": false, "notch": true, "lines": lines]
            }
            out.append(r)
        }
    }

    for r in records.sorted(by: { number($0, "t") < number($1, "t") }) {
        let t = UInt64(max(0, number(r, "t")) * 1e6)
        emit(core.take(dueBy: t))
        let shortcut = r["shortcut"] as? Bool ?? false
        let code = { () -> Int in
            let name = r["code"] as? String ?? ""
            if let known = codes[name] { return known }
            codes[name] = codes.count
            return codes.count - 1
        }
        let button = Button(rawValue: Int(number(r, "button"))) ?? .left
        let input: Input
        switch r["type"] as? String ?? "" {
        case "move": input = .move(dx: number(r, "dx"), dy: number(r, "dy"))
        case "down": input = .buttonDown(button)
        case "up": input = .buttonUp(button)
        case "wheel":
            input = .scroll(Scroll(continuous: r["continuous"] as? Bool ?? true, phase: Int(number(r, "phase")),
                                   momentum: Int(number(r, "momentum")), dx: -number(r, "deltaX"), dy: -number(r, "deltaY")))
        case "keydown": input = .keyDown(code: code(), shortcut: shortcut)
        case "keyup": input = .keyUp(code: code(), shortcut: shortcut)
        case "flags": input = .flags(shortcut: shortcut)
        default: input = .other
        }
        _ = core.ingest(input, payload: r, at: t)
    }
    emit(core.drain())
    return out
}
