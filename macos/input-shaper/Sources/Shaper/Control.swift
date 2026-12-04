import AppKit
import Foundation

/// The on/off switch and the status line the control center reads, both in Egress Guard's state folder. Neither file
/// ever holds input: only whether shaping is on, why, and when.
struct ShaperFiles {
    let dir: URL
    var control: URL { dir.appendingPathComponent("input-shaper.json") }
    var status: URL { dir.appendingPathComponent("input-shaper-status.json") }

    static func stateDir(_ override: String?) -> URL {
        if let override { return URL(fileURLWithPath: override) }
        if let env = ProcessInfo.processInfo.environment["EGRESS_GUARD_STATE"], !env.isEmpty { return URL(fileURLWithPath: env) }
        return FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support/egress-guard")
    }

    /// Off unless the control file says exactly `"enabled": true`.
    func enabled() -> Bool {
        guard let data = try? Data(contentsOf: control), data.count < 4096,
              let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return false }
        return object["enabled"] as? Bool == true
    }

    func setEnabled(_ on: Bool, by: String) {
        write(["enabled": on, "changed": Date().timeIntervalSince1970, "by": by], to: control)
    }

    func report(_ state: String, _ detail: String) {
        write(["state": state, "detail": detail, "pid": Int(getpid()), "updated": Date().timeIntervalSince1970], to: status)
    }

    private func write(_ object: [String: Any], to url: URL) {
        guard let data = try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys]) else { return }
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let temporary = dir.appendingPathComponent(".\(url.lastPathComponent).\(getpid())")
        guard FileManager.default.createFile(atPath: temporary.path, contents: data + Data("\n".utf8), attributes: [.posixPermissions: 0o600]) else { return }
        if rename(temporary.path, url.path) != 0 { unlink(temporary.path) }
    }
}

/// Which processes are Chrome, and whether one of them is in front. Updated on the main run loop.
final class ChromeWatch {
    static let bundles: Set<String> = ["com.google.Chrome", "com.google.Chrome.beta", "com.google.Chrome.dev",
                                       "com.google.Chrome.canary", "org.chromium.Chromium"]
    private let onChange: (Set<pid_t>, Bool) -> Void
    private var observers: [NSObjectProtocol] = []

    init(onChange: @escaping (Set<pid_t>, Bool) -> Void) { self.onChange = onChange }

    func start() {
        let center = NSWorkspace.shared.notificationCenter
        for name in [NSWorkspace.didActivateApplicationNotification, NSWorkspace.didLaunchApplicationNotification,
                     NSWorkspace.didTerminateApplicationNotification] {
            observers.append(center.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in self?.refresh() })
        }
        refresh()
    }

    func refresh() {
        let workspace = NSWorkspace.shared
        let pids = Set(workspace.runningApplications.filter { Self.bundles.contains($0.bundleIdentifier ?? "") }.map { $0.processIdentifier })
        let front = workspace.frontmostApplication.map { Self.bundles.contains($0.bundleIdentifier ?? "") } ?? false
        onChange(pids, front)
    }
}
