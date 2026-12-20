// swift-tools-version:5.9
// LochnessShared: the pure logic of the lochness iOS app and its Packet
// Tunnel extension, tested on the Mac with `swift test`. It never imports
// LochnessKit (the Go node has iOS slices only); the extension adapts the
// C ABI to the protocols declared here.
import PackageDescription

let package = Package(
    name: "LochnessShared",
    platforms: [.iOS(.v16), .macOS(.v13)],
    products: [
        .library(name: "LochnessShared", targets: ["LochnessShared"]),
    ],
    targets: [
        .target(name: "LochnessC"),
        .target(name: "LochnessShared", dependencies: ["LochnessC"]),
        .testTarget(name: "LochnessSharedTests", dependencies: ["LochnessShared"]),
    ]
)
