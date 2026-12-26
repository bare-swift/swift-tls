// swift-tools-version: 6.4
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

import PackageDescription

let package = Package(
    name: "swift-tls",
    platforms: [.macOS(.v15)],
    products: [
        .library(name: "TLS", targets: ["TLS"])
    ],
    dependencies: [
        .package(url: "https://github.com/swiftlang/swift-docc-plugin.git", from: "1.4.0"),
        .package(url: "https://github.com/apple/swift-crypto.git", from: "3.0.0"),
        .package(url: "https://github.com/bare-swift/swift-webpki.git", from: "0.1.0"),
    ],
    targets: [
        .target(
            name: "TLS",
            dependencies: [
                .product(name: "Crypto", package: "swift-crypto"),
                .product(name: "WebPKI", package: "swift-webpki"),
                .product(name: "WebPKICrypto", package: "swift-webpki"),
            ]
        ),
        .testTarget(
            name: "TLSTests",
            dependencies: [
                "TLS",
                .product(name: "WebPKI", package: "swift-webpki"),
            ],
            exclude: ["Fixtures"]
        ),
    ]
)
