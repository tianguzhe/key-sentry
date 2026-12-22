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
        // Foundation-only age wire formats, shared with the standalone age-plugin-keysentry binary.
        .library(name: "KeySentryAgeWire", targets: ["KeySentryAgeWire"]),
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
            name: "CMLKEM",
            exclude: ["LICENSE", "UPSTREAM.md"],
            publicHeadersPath: "include",
            cSettings: [
                // ML-KEM-768 only, portable C backends only (no assembly), and no randomized API:
                // KeySentry derives every key from its own seed, so mlkem-native needs no RNG.
                .define("MLK_CONFIG_PARAMETER_SET", to: "768"),
                .define("MLK_CONFIG_NAMESPACE_PREFIX", to: "ks_mlkem"),
                .define("MLK_CONFIG_NO_RANDOMIZED_API"),
                .headerSearchPath("mlkem"),
            ]
        ),
        .target(name: "KeySentryAgeWire"),
        // Built here only for the end-to-end tests; the app embeds the XcodeGen tool target of the same sources.
        .executableTarget(name: "AgePluginKeySentry", dependencies: ["KeySentryAgeWire"]),
        .target(
            name: "KeySentryCore",
            dependencies: ["CArgon2", "CBcryptPBKDF", "CMLKEM", "KeySentryAgeWire"]
        ),
        .target(
            name: "KeySentryAgent",
            dependencies: ["KeySentryCore", "KeySentryAgeWire"]
        ),
        .target(
            name: "KeySentryAudit",
            dependencies: ["KeySentryCore"]
        ),
        .testTarget(
            name: "KeySentryKitTests",
            dependencies: ["KeySentryCore", "KeySentryAgent", "KeySentryAudit", "KeySentryAgeWire", "CArgon2",
                           "AgePluginKeySentry"],
            resources: [.copy("Fixtures")]
        ),
    ],
    swiftLanguageModes: [.v6]
)
