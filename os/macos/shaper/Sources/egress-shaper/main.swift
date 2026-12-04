import AppKit
import ApplicationServices
import Foundation
import ShaperCore

let usage = """
egress-shaper \(Paths.version): puts Chrome's mouse, scroll and key timing on fixed grids.

Usage:
  egress-shaper run [--config PATH]   run the event tap (the LaunchAgent runs this)
  egress-shaper status                what is installed, running and shaped
  egress-shaper await-grant           wait for the Accessibility grant, then load the LaunchAgent (install.sh)

Turn it off:  launchctl bootout \(Paths.launchdTarget)
Settings:     \(Paths.config.path)  (edit, then: launchctl kill HUP \(Paths.launchdTarget))
"""

func loadConfig(_ path: URL) -> ShaperConfig {
    guard let data = try? Data(contentsOf: path) else { return ShaperConfig() }
    do {
        return try ShaperConfig.load(from: data)
    } catch {
        log("config \(path.path) rejected (\(error)); using defaults")
        return ShaperConfig()
    }
}

func option(_ name: String) -> String? {
    let args = CommandLine.arguments
    guard let i = args.firstIndex(of: name), i + 1 < args.count else { return nil }
    return args[i + 1]
}

// MARK: - run

func runShaper() -> Int32 {
    let configPath = option("--config").map { URL(fileURLWithPath: $0) } ?? Paths.config
    guard AXIsProcessTrusted() else {
        let message = "Accessibility is not granted. \(Paths.grantStep)"
        log(message)
        ShaperState(phase: "grant-missing", message: message).write()
        return 78 // EX_CONFIG; launchd retries after its throttle interval
    }
    let config = loadConfig(configPath)
    let shaper = Shaper(config: config)
    guard shaper.start() else {
        let message = "macOS refused the event tap. Check \(Paths.grantStep), and Input Monitoring if listed."
        log(message)
        _ = CGRequestListenEventAccess()
        ShaperState(phase: "tap-refused", message: message).write()
        return 78
    }
    log("running: pointer \(config.pointer.enabled ? "\(Int(config.pointer.hz)) Hz" : "off"), "
        + "wheel \(config.wheel.enabled ? "on" : "off"), keys \(config.keys.enabled ? "\(Int(config.keys.gridMs)) ms grid" : "off"), "
        + "apps \(config.apps.joined(separator: ","))")

    // Keep timers precise when the Mac is otherwise idle.
    let activity = ProcessInfo.processInfo.beginActivity(
        options: [.userInitiatedAllowingIdleSystemSleep, .latencyCritical],
        reason: "Resampling input onto fixed grids"
    )

    shaper.onDeliveryFailed = {
        shaper.stop(phase: "delivery-failed",
                    message: "Held events did not reach apps, so the shaper handed them back and stopped.")
        ProcessInfo.processInfo.endActivity(activity)
        exit(0) // a clean exit: launchd does not restart it
    }

    var signalSources: [DispatchSourceSignal] = []
    for sig in [SIGTERM, SIGINT] {
        signal(sig, SIG_IGN)
        let source = DispatchSource.makeSignalSource(signal: sig, queue: .main)
        source.setEventHandler {
            shaper.stop()
            ProcessInfo.processInfo.endActivity(activity)
            log("stopped")
            exit(0)
        }
        source.resume()
        signalSources.append(source)
    }
    signal(SIGHUP, SIG_IGN)
    let hup = DispatchSource.makeSignalSource(signal: SIGHUP, queue: .main)
    hup.setEventHandler { shaper.reload(loadConfig(configPath)) }
    hup.resume()
    signalSources.append(hup)

    withExtendedLifetime((shaper, signalSources, activity)) {
        CFRunLoopRun()
    }
    return 0
}

// MARK: - await-grant

/// Runs from the app bundle (install.sh opens it), so the Accessibility entry is the app's own. Asks macOS to
/// list the app in Accessibility, waits for the owner to switch it on, then loads the LaunchAgent and exits.
func awaitGrant() -> Int32 {
    let prompt = [kAXTrustedCheckOptionPrompt.takeUnretainedValue() as String: true] as CFDictionary
    var trusted = AXIsProcessTrustedWithOptions(prompt)
    let deadline = Date().addingTimeInterval(7 * 24 * 3600)
    if !trusted {
        ShaperState(phase: "waiting-for-grant", message: Paths.grantStep).write()
        log("waiting for the grant: \(Paths.grantStep)")
    }
    while !trusted && Date() < deadline {
        Thread.sleep(forTimeInterval: 2)
        trusted = AXIsProcessTrusted()
    }
    guard trusted else {
        ShaperState(phase: "grant-timed-out", message: "Re-run install.sh after: \(Paths.grantStep)").write()
        return 1
    }
    let loaded = launchctl(["bootstrap", Paths.launchdDomain, Paths.launchAgent.path])
    if loaded != 0 {
        // Already loaded (status 37 or 5 on recent macOS): restart it so it picks up the grant.
        _ = launchctl(["kickstart", "-k", Paths.launchdTarget])
    }
    ShaperState(phase: "granted", message: "LaunchAgent loaded").write()
    log("grant found; LaunchAgent loaded")
    return 0
}

@discardableResult
func launchctl(_ args: [String]) -> Int32 {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: "/bin/launchctl")
    p.arguments = args
    p.standardOutput = FileHandle.nullDevice
    p.standardError = FileHandle.nullDevice
    do {
        try p.run()
        p.waitUntilExit()
        return p.terminationStatus
    } catch {
        return -1
    }
}

// MARK: - status

func launchctlPrint() -> (loaded: Bool, pid: String?) {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: "/bin/launchctl")
    p.arguments = ["print", Paths.launchdTarget]
    let pipe = Pipe()
    p.standardOutput = pipe
    p.standardError = FileHandle.nullDevice
    guard (try? p.run()) != nil else { return (false, nil) }
    let out = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
    p.waitUntilExit()
    guard p.terminationStatus == 0 else { return (false, nil) }
    let pid = out.split(separator: "\n")
        .first { $0.trimmingCharacters(in: .whitespaces).hasPrefix("pid = ") }
        .map { String($0.trimmingCharacters(in: .whitespaces).dropFirst(6)) }
    return (true, pid)
}

func printStatus() -> Int32 {
    let fm = FileManager.default
    print("egress-shaper \(Paths.version)")
    print("App:         \(fm.fileExists(atPath: Paths.app.path) ? Paths.app.path : "not installed (run os/macos/shaper/install.sh)")")
    let agent = launchctlPrint()
    let agentLine: String
    if agent.loaded {
        agentLine = agent.pid.map { "loaded, running (pid \($0))" } ?? "loaded, not running (see \(Paths.log.path))"
    } else if fm.fileExists(atPath: Paths.launchAgent.path) {
        agentLine = "installed, not loaded yet (it loads itself once the grant is on)"
    } else {
        agentLine = "not installed"
    }
    print("LaunchAgent: \(agentLine)")

    if let state = ShaperState.read() {
        var line = "\(state.phase) (as of \(state.updatedAt))"
        if let message = state.message { line += ": \(message)" }
        print("Shaper:      \(line)")
        if ["waiting-for-grant", "grant-missing", "tap-refused", "grant-timed-out"].contains(state.phase) {
            print("Next step:   \(Paths.grantStep)")
        }
        if let s = state.stats, state.phase == "running" {
            print("Shaping now: \(state.shapingNow == true ? "yes (Chrome is frontmost)" : "no (Chrome is not frontmost)")")
            print("Timestamps:  \(state.timestampUnit ?? "not learned yet")")
            print("Delivery:    \(state.delivery ?? "unknown")")
            print(String(format: "Keys:        %d delivered, max added latency %.1f ms", s.keysDelivered, s.keyMaxLatencyMs))
            print(String(format: "Pointer:     %d moves delivered, %d folded, %d buttons, max lag %.1f ms",
                         s.motionDelivered, s.motionFolded, s.buttonsDelivered, s.pointerMaxLagMs))
            print("Wheel:       \(s.wheelDelivered) delivered, \(s.wheelFolded) folded, "
                + "\(s.wheelDroppedMomentum) momentum micro-deltas dropped, \(s.wheelDroppedBelowStep) below one step")
            print("Other:       \(s.passedThrough) passed through, \(s.tapReenabled) tap re-enables, "
                + "\(s.reentered) re-entered, \(s.foreign) foreign")
        }
    } else {
        print("Shaper:      no state yet")
    }

    let config = loadConfig(Paths.config)
    print("Config:      \(Paths.config.path)")
    print("             \(config.enabled ? "on" : "off") for \(config.apps.joined(separator: ", "))")
    print("             pointer \(config.pointer.enabled ? "\(Int(config.pointer.hz)) Hz" + (config.pointer.buttons ? ", buttons on the grid" : "") : "off")")
    print("             wheel \(config.wheel.enabled ? "steps of \(config.wheel.continuousStepPoints) pt / \(config.wheel.discreteStepLines) line, momentum below \(config.wheel.momentumFloorPoints) pt dropped" : "off")")
    print("             keys \(config.keys.enabled ? "\(config.keys.gridMs) ms grid (cap \(config.keys.maxLatencyMs) ms)" : "off")")
    print("Turn off:    launchctl bootout \(Paths.launchdTarget)")
    return 0
}

// MARK: - main

switch CommandLine.arguments.dropFirst().first {
case "run": exit(runShaper())
case "status": exit(printStatus())
case "await-grant": exit(awaitGrant())
case "version", "--version": print(Paths.version)
default:
    print(usage)
    exit(CommandLine.arguments.count > 1 ? 64 : 0)
}
