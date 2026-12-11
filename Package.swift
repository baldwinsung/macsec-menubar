// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "MacSecMenuBar",
    platforms: [.macOS(.v13)],
    products: [
        .executable(name: "MacSecMenuBar", targets: ["MacSecMenuBar"])
    ],
    targets: [
        .executableTarget(name: "MacSecMenuBar", path: "Sources/MacSecMenuBar")
    ]
)
