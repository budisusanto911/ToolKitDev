// swift-tools-version: 5.7
import PackageDescription

let package = Package(
    name: "ToolKitDevGuard",
    platforms: [
        .iOS(.v13)
    ],
    products: [
        .library(
            name: "ToolKitDevGuard",
            targets: ["ToolKitDevGuard"]
        )
    ],
    targets: [
        .target(
            name: "ToolKitDevGuard",
            path: "Sources/ToolKitDevGuard"
        )
    ]
)
