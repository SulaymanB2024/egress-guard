// egress-input-shaper: reshapes the timing of the owner's own pointer, wheel and key events before Chrome gets
// them, so behavioural fingerprinting has less to link. Off unless the control center turns it on.
//
//   egress-input-shaper run [--state DIR]      the LaunchAgent's command; exits at once if shaping is off
//   egress-input-shaper simulate [--seed N]    JSON events on stdin, shaped events on stdout (the eval lab uses this)
//   egress-input-shaper timing [--seconds S]   how late 60 Hz ticks land on this Mac
//   egress-input-shaper status [--state DIR]   the status the control center shows
//
// It never logs, stores or sends input: events live in memory only until they are posted.
import AppKit
import ApplicationServices
import Foundation

func option(_ name: String) -> String? {
    let args = CommandLine.arguments
    guard let i = args.firstIndex(of: name), i + 1 < args.count else { return nil }
    return args[i + 1]
}

func printJSON(_ object: Any) {
    if let data = try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys]) {
        FileHandle.standardOutput.write(data + Data("\n".utf8))
    }
}

func runDaemon() -> Never {
    let files = ShaperFiles(dir: ShaperFiles.stateDir(option("--state")))
    guard files.enabled() else {
        files.report("off", "Input shaping is off.")
        exit(0)
    }
    let activity = ProcessInfo.processInfo.beginActivity(options: [.userInitiatedAllowingIdleSystemSleep, .latencyCritical],
                                                          reason: "Input timing is shaped in real time")
    _ = activity
    var driver: Driver? = nil
    var watch: ChromeWatch? = nil
    var lastAttempt = Date.distantPast
    var fellBack = false

    func shutdown(_ state: String, _ detail: String) -> Never {
        driver?.stop()
        files.report(state, detail)
        exit(0)
    }
    for sig in [SIGTERM, SIGINT, SIGHUP] {
        signal(sig, SIG_IGN)
        let source = DispatchSource.makeSignalSource(signal: sig, queue: .main)
        source.setEventHandler { shutdown("off", "Input shaping is off.") }
        source.resume()
        _ = Unmanaged.passRetained(source)
    }

    func tryStart() {
        guard driver == nil, !fellBack, Date().timeIntervalSince(lastAttempt) >= 5 else { return }
        guard AXIsProcessTrusted() else {
            files.report("needs_permission", "Allow Egress Input Shaper in System Settings → Privacy & Security → Accessibility.")
            return
        }
        lastAttempt = Date()
        guard let candidate = Driver(), candidate.start() else {
            files.report("pass_through", "macOS did not allow the event tap; input passes through unchanged. Retrying.")
            return
        }
        candidate.onPanic = {
            files.setEnabled(false, by: "hotkey")
            shutdown("off", "Turned off with Control-Option-Command-Period.")
        }
        candidate.onHealth = { health in
            if case .passThrough(let why) = health {
                fellBack = true
                candidate.stop()
                files.report("pass_through", why + " Input passes through unchanged until shaping is turned off and on again.")
            }
        }
        watch = ChromeWatch { pids, front in candidate.setChrome(pids: pids, front: front) }
        watch?.start()
        driver = candidate
        files.report("shaping", "Shaping pointer, wheel and key timing for Chrome. Control-Option-Command-Period turns it off.")
    }

    // Ask once, the standard way; the owner grants it in System Settings.
    let options = [kAXTrustedCheckOptionPrompt.takeUnretainedValue() as String: true] as CFDictionary
    if !AXIsProcessTrustedWithOptions(options) {
        files.report("needs_permission", "Allow Egress Input Shaper in System Settings → Privacy & Security → Accessibility.")
    }
    tryStart()
    Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in
        if !files.enabled() { shutdown("off", "Input shaping is off.") }
        tryStart()
        watch?.refresh()
    }
    RunLoop.main.run()
    exit(0)
}

let command = CommandLine.arguments.dropFirst().first ?? "help"
switch command {
case "run":
    runDaemon()
case "simulate":
    let seed = UInt64(option("--seed") ?? "") ?? UInt64.random(in: 1...UInt64.max)
    let input = FileHandle.standardInput.readDataToEndOfFile()
    guard let records = try? JSONSerialization.jsonObject(with: input) as? [[String: Any]] else {
        FileHandle.standardError.write(Data("simulate: stdin must be a JSON array of events\n".utf8))
        exit(2)
    }
    printJSON(simulate(records, seed: seed))
case "timing":
    printJSON(measureTiming(seconds: Double(option("--seconds") ?? "") ?? 5))
case "status":
    let files = ShaperFiles(dir: ShaperFiles.stateDir(option("--state")))
    let status = (try? Data(contentsOf: files.status)).flatMap { try? JSONSerialization.jsonObject(with: $0) } ?? [:]
    printJSON(["enabled": files.enabled(), "status": status, "accessibility": AXIsProcessTrusted()])
default:
    print("usage: egress-input-shaper run|simulate|timing|status  (see macos/input-shaper/README.md)")
    exit(command == "help" || command == "--help" ? 0 : 2)
}
