import Foundation

enum Paths {
    static let label = "com.egressguard.shaper"
    static let appName = "EgressShaper"
    static let version = "0.1.0"

    /// The one step the owner takes. Printed by install.sh, `status` and the agent log.
    static let grantStep = "System Settings › Privacy & Security › Accessibility → turn on “\(appName)”"

    static var home: URL { FileManager.default.homeDirectoryForCurrentUser }

    static var supportDir: URL {
        home.appendingPathComponent("Library/Application Support/egress-guard/shaper", isDirectory: true)
    }

    static var config: URL { supportDir.appendingPathComponent("config.json") }
    static var state: URL { supportDir.appendingPathComponent("state.json") }
    static var app: URL { supportDir.appendingPathComponent("\(appName).app", isDirectory: true) }
    static var launchAgent: URL { home.appendingPathComponent("Library/LaunchAgents/\(label).plist") }
    static var log: URL { home.appendingPathComponent("Library/Logs/egress-shaper.log") }

    static var launchdDomain: String { "gui/\(getuid())" }
    static var launchdTarget: String { "\(launchdDomain)/\(label)" }
}

func log(_ message: String) {
    let stamp = ISO8601DateFormatter().string(from: Date())
    FileHandle.standardError.write(Data("\(stamp) \(message)\n".utf8))
}
