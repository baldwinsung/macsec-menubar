// MacSecMenuBar
// Created with assistance from Claude (https://claude.ai) by Anthropic.
// MIT License — see LICENSE file for details.

import Foundation

/// What one tool run produced. `error` is set when the tool never ran
/// (not found, launch failed) or was killed at the deadline, so an empty
/// `out` can be told apart from "ran and printed nothing".
struct ShellResult {
    var out = ""
    var status: Int32 = 0
    var error: String?
    var path = ""

    var lines: [String] {
        out.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
    }
    /// One line for diagnostics: "netstat: not found", "/usr/sbin/netstat exit 0, no output".
    var describe: String {
        if let e = error { return e }
        let n = lines.count
        return "\(path) exit \(status), " + (n == 0 ? "no output" : "\(n) lines")
    }
}

/// Runs a system tool and returns its output (stdout + stderr). Never throws:
/// a missing tool or a timeout returns "". All checks are read-only and run
/// as the logged-in user, without sudo.
enum Shell {
    /// The tool at `path`, or the same name in the other system bin folders
    /// (macOS has moved tools between /usr/sbin and /usr/bin before).
    static func find(_ path: String) -> String? {
        let fm = FileManager.default
        if fm.isExecutableFile(atPath: path) { return path }
        let name = (path as NSString).lastPathComponent
        for dir in ["/usr/sbin", "/usr/bin", "/sbin", "/bin", "/usr/libexec"] {
            let p = "\(dir)/\(name)"
            if fm.isExecutableFile(atPath: p) { return p }
        }
        return nil
    }

    static func exec(_ path: String, _ args: [String] = [], timeout: TimeInterval = 8) -> ShellResult {
        let name = (path as NSString).lastPathComponent
        guard let tool = find(path) else { return ShellResult(error: "\(name): not found") }
        var r = ShellResult(path: tool)
        let p = Process()
        p.executableURL = URL(fileURLWithPath: tool)
        p.arguments = args
        // A GUI app's environment is minimal; give tools a sane one.
        var env = ProcessInfo.processInfo.environment
        env["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
        env["LC_ALL"] = "C"
        p.environment = env
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = pipe
        p.standardInput = FileHandle.nullDevice
        do { try p.run() } catch {
            r.error = "\(tool): couldn't start (\(error.localizedDescription))"
            return r
        }

        // Read while it runs (a full pipe would block the tool), with a deadline.
        var data = Data()
        let lock = NSLock()
        let done = DispatchSemaphore(value: 0)
        DispatchQueue.global(qos: .utility).async {
            let d = pipe.fileHandleForReading.readDataToEndOfFile()
            lock.lock(); data = d; lock.unlock()
            done.signal()
        }
        if done.wait(timeout: .now() + timeout) == .timedOut {
            p.terminate()
            _ = done.wait(timeout: .now() + 2)
            r.error = "\(tool): no answer within \(Int(timeout)) s"
        }
        p.waitUntilExit()
        r.status = p.terminationStatus
        lock.lock(); r.out = String(decoding: data, as: UTF8.self); lock.unlock()
        return r
    }

    static func run(_ path: String, _ args: [String] = [], timeout: TimeInterval = 8) -> String {
        exec(path, args, timeout: timeout).out
    }

    /// Lines of output, trimmed, empty ones dropped.
    static func lines(_ path: String, _ args: [String] = [], timeout: TimeInterval = 8) -> [String] {
        exec(path, args, timeout: timeout).lines
    }
}
