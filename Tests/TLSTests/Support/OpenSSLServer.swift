// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

#if canImport(Glibc)
    import Glibc
#elseif canImport(Darwin)
    import Darwin
#endif
import TLS
import WebPKI

/// The directory holding test fixtures.
let fixturesDirectory: String = {
    var path = #filePath
    while let last = path.lastIndex(of: "/"), !path.hasSuffix("/TLSTests") {
        path = String(path[..<last])
    }
    return path + "/Fixtures"
}()

func readFile(_ path: String) -> [UInt8] {
    guard let f = fopen(path, "rb") else { fatalError("can't open \(path)") }
    defer { fclose(f) }
    var out: [UInt8] = []
    var buf = [UInt8](repeating: 0, count: 65536)
    while true {
        let n = fread(&buf, 1, buf.count, f)
        if n <= 0 { break }
        out += buf[0..<n]
    }
    return out
}

/// Where `openssl` is, if anywhere.
let opensslPath: String? = {
    for p in ["/usr/bin/openssl", "/usr/local/bin/openssl", "/opt/homebrew/bin/openssl"] where access(p, X_OK) == 0 {
        return p
    }
    return nil
}()

/// Whether `openssl s_server` tests can run here: openssl 3 must be
/// installed (macOS's LibreSSL `openssl` lacks some options used).
let opensslAvailable: Bool = {
    guard let path = opensslPath else { return false }
    return (try? runCapture([path, "version"]))?.hasPrefix("OpenSSL 3") ?? false
}()

// Darwin declares posix_spawn_file_actions_t as an optional opaque pointer
// that init fills in; Glibc declares it as a struct.
#if canImport(Darwin)
typealias FileActions = posix_spawn_file_actions_t?
func makeFileActions() -> FileActions { nil }
#else
typealias FileActions = posix_spawn_file_actions_t
func makeFileActions() -> FileActions { posix_spawn_file_actions_t() }
#endif

/// Runs a command and returns its standard output.
func runCapture(_ argv: [String]) throws -> String {
    var fds: [Int32] = [0, 0]
    guard pipe(&fds) == 0 else { throw POSIXFailure(what: "pipe") }
    var actions = makeFileActions()
    posix_spawn_file_actions_init(&actions)
    posix_spawn_file_actions_adddup2(&actions, fds[1], 1)
    posix_spawn_file_actions_addclose(&actions, fds[0])
    let pid = try spawn(argv, actions: &actions)
    posix_spawn_file_actions_destroy(&actions)
    close(fds[1])
    var out: [UInt8] = []
    var buf = [UInt8](repeating: 0, count: 4096)
    while true {
        let n = read(fds[0], &buf, buf.count)
        if n <= 0 { break }
        out += buf[0..<n]
    }
    close(fds[0])
    var status: Int32 = 0
    waitpid(pid, &status, 0)
    return String(decoding: out, as: UTF8.self)
}

struct POSIXFailure: Error, CustomStringConvertible {
    var what: String
    var code: Int32 = errno
    var description: String { "\(what) failed: errno \(code)" }
}

func spawn(_ argv: [String], actions: inout FileActions) throws -> pid_t {
    var pid: pid_t = 0
    var cargs: [UnsafeMutablePointer<CChar>?] = argv.map { strdup($0) } + [nil]
    defer { for p in cargs { free(p) } }
    let rc = posix_spawn(&pid, argv[0], &actions, nil, &cargs, environ)
    guard rc == 0 else { throw POSIXFailure(what: "posix_spawn", code: rc) }
    return pid
}

/// An `openssl s_server` process on a local port.
final class OpenSSLServer {
    let pid: pid_t
    let port: UInt16

    /// Starts `openssl s_server -www` with `cert` (a fixture name) and extra
    /// arguments, and waits until it accepts connections.
    init(cert: String, _ extra: [String] = [], version: String = "-tls1_3") throws {
        let dir = fixturesDirectory + "/openssl/"
        var lastError: Error = POSIXFailure(what: "start")
        for _ in 0..<20 {
            guard let port = freePort() else { continue }
            var actions = makeFileActions()
            posix_spawn_file_actions_init(&actions)
            posix_spawn_file_actions_addopen(&actions, 1, "/dev/null", O_WRONLY, 0)
            posix_spawn_file_actions_addopen(&actions, 2, "/dev/null", O_WRONLY, 0)
            let argv =
                [
                    opensslPath!, "s_server", "-accept", "127.0.0.1:\(port)", "-cert", dir + cert + ".pem",
                    "-key", dir + cert + ".key", version, "-www", "-quiet",
                ] + extra
            let pid: pid_t
            do {
                pid = try spawn(argv, actions: &actions)
            } catch {
                posix_spawn_file_actions_destroy(&actions)
                lastError = error
                continue
            }
            posix_spawn_file_actions_destroy(&actions)
            // Wait for the port to open.
            for _ in 0..<100 {
                if let fd = try? TCPSocket(port: port) {
                    fd.closeSocket()
                    // If s_server couldn't bind, the port belongs to someone
                    // else: make sure our process is the one listening.
                    var status: Int32 = 0
                    if waitpid(pid, &status, WNOHANG) == pid { break }
                    self.pid = pid
                    self.port = port
                    return
                }
                var status: Int32 = 0
                if waitpid(pid, &status, WNOHANG) == pid { break }
                usleep(20_000)
            }
            kill(pid, SIGKILL)
            var status: Int32 = 0
            waitpid(pid, &status, 0)
            lastError = POSIXFailure(what: "s_server start on \(port)")
        }
        throw lastError
    }

    deinit {
        kill(pid, SIGKILL)
        var status: Int32 = 0
        waitpid(pid, &status, 0)
    }
}

/// A port on 127.0.0.1 that was free a moment ago, from the kernel.
func freePort() -> UInt16? {
    #if canImport(Glibc)
        let fd = socket(AF_INET, Int32(SOCK_STREAM.rawValue), 0)
    #else
        let fd = socket(AF_INET, SOCK_STREAM, 0)
    #endif
    guard fd >= 0 else { return nil }
    defer { close(fd) }
    var addr = sockaddr_in()
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_port = 0
    addr.sin_addr.s_addr = UInt32(0x7f00_0001).bigEndian
    var length = socklen_t(MemoryLayout<sockaddr_in>.size)
    let ok = withUnsafeMutablePointer(to: &addr) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            bind(fd, $0, length) == 0 && getsockname(fd, $0, &length) == 0
        }
    }
    return ok ? UInt16(bigEndian: addr.sin_port) : nil
}

/// A blocking TCP connection to 127.0.0.1.
struct TCPSocket {
    let fd: Int32

    init(port: UInt16) throws {
        #if canImport(Glibc)
            let fd = socket(AF_INET, Int32(SOCK_STREAM.rawValue), 0)
        #else
            let fd = socket(AF_INET, SOCK_STREAM, 0)
        #endif
        guard fd >= 0 else { throw POSIXFailure(what: "socket") }
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr.s_addr = UInt32(0x7f00_0001).bigEndian
        let rc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard rc == 0 else {
            close(fd)
            throw POSIXFailure(what: "connect")
        }
        var tv = timeval(tv_sec: 10, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        self.fd = fd
    }

    func send(_ bytes: [UInt8]) throws {
        var off = 0
        while off < bytes.count {
            let n = bytes[off...].withUnsafeBytes { write(fd, $0.baseAddress, $0.count) }
            guard n > 0 else { throw POSIXFailure(what: "write") }
            off += n
        }
    }

    /// Reads what is available; empty at end of stream.
    func receive() throws -> [UInt8] {
        var buf = [UInt8](repeating: 0, count: 16384)
        let n = read(fd, &buf, buf.count)
        guard n >= 0 else { throw POSIXFailure(what: "read") }
        return Array(buf[0..<n])
    }

    func closeSocket() { close(fd) }
}

/// The CA that signed the openssl fixtures, as a trust anchor.
let fixtureAnchor: TrustAnchor = try! TrustAnchor(trustedCertificate: readFile(fixturesDirectory + "/openssl/ca.der"))

/// Drives `tls` over `socket` until the handshake completes or fails.
func handshake(_ tls: inout ClientConnection, _ socket: TCPSocket) throws {
    var out: [UInt8] = []
    while tls.isHandshaking {
        out.removeAll(keepingCapacity: true)
        tls.write(into: &out)
        if !out.isEmpty { try socket.send(out) }
        let input = try socket.receive()
        if input.isEmpty { throw TLSError.unexpectedEOF }
        tls.feed(input)
        do {
            try tls.process()
        } catch {
            // Flush the alert, as a real client would.
            out.removeAll(keepingCapacity: true)
            tls.write(into: &out)
            try? socket.send(out)
            throw error
        }
    }
    out.removeAll(keepingCapacity: true)
    tls.write(into: &out)
    if !out.isEmpty { try socket.send(out) }
}

/// Sends an HTTP GET over an established connection and returns the
/// response text, read until the server closes.
func fetch(_ tls: inout ClientConnection, _ socket: TCPSocket, path: String = "/") throws -> String {
    try tls.send(Array("GET \(path) HTTP/1.0\r\n\r\n".utf8))
    var out: [UInt8] = []
    tls.write(into: &out)
    try socket.send(out)
    var response: [UInt8] = []
    while !tls.hasReceivedCloseNotify {
        let input = try socket.receive()
        if input.isEmpty { break }
        tls.feed(input)
        response += try tls.read()
        out.removeAll(keepingCapacity: true)
        tls.write(into: &out)
        if !out.isEmpty { try socket.send(out) }
    }
    response += try tls.read()
    return String(decoding: response, as: UTF8.self)
}
