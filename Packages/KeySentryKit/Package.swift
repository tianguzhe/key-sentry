// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "KeySentryKit",
    defaultLocalization: "zh-Hans",
    platforms: [.macOS(.v14)],
    products: [
        .library(name: "KeySentryCore", targets: ["KeySentryCore"]),
        .library(name: "KeySentryAgent", targets: ["KeySentryAgent"]),
        .library(name: "KeySentryAudit", targets: ["KeySentryAudit"]),
    ],
    targets: [
        .target(
            name: "CArgon2",
            exclude: ["LICENSE", "UPSTREAM.md"],
            publicHeadersPath: "include",
            cSettings: [
                .define("ARGON2_NO_THREADS"),
                .headerSearchPath("include"),
            ]
        ),
        .target(
            name: "CBcryptPBKDF",
            exclude: ["LICENSE", "UPSTREAM.md"],
            publicHeadersPath: "include"
        ),
        .target(
            name: "KeySentryCore",
            dependencies: ["CArgon2", "CBcryptPBKDF"]
        ),
        .target(
            name: "KeySentryAgent",
            dependencies: ["KeySentryCore"]
        ),
        .target(
            name: "KeySentryAudit",
            dependencies: ["KeySentryCore"]
        ),
        .testTarget(
            name: "KeySentryKitTests",
            dependencies: ["KeySentryCore", "KeySentryAgent", "KeySentryAudit", "CArgon2"],
            resources: [.copy("Fixtures")]
        ),
    ],
    swiftLanguageModes: [.v6]
)
