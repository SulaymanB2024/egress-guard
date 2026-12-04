// swift-tools-version:6.0
import PackageDescription

let package = Package(
    name: "egress-shaper",
    platforms: [.macOS(.v13)],
    products: [
        .executable(name: "egress-shaper", targets: ["egress-shaper"]),
    ],
    targets: [
        // Pure scheduling logic: no CoreGraphics, so it is unit-testable.
        .target(name: "ShaperCore"),
        // The CGEventTap, the LaunchAgent entry point and the CLI.
        .executableTarget(
            name: "egress-shaper",
            dependencies: ["ShaperCore"],
            linkerSettings: [
                .linkedFramework("ApplicationServices"),
                .linkedFramework("AppKit"),
            ]
        ),
        .testTarget(name: "ShaperCoreTests", dependencies: ["ShaperCore"]),
    ],
    swiftLanguageModes: [.v5]
)
