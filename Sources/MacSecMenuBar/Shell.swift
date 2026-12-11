// MacSecMenuBar
// Created with assistance from Claude (https://claude.ai) by Anthropic.
// MIT License — see LICENSE file for details.

import Foundation

/// Runs a system tool and returns its output (stdout + stderr). Never throws:
/// a missing tool or a timeout returns "". All checks are read-only and run
/// as the logged-in user, without sudo.
enum Shell {
    /// Exit status of the most recent run (diagnostics only; not thread-exact).
    static var lastStatus: Int32 = 0

    static func run(_ path: String, _ args: [String] = [], timeout: TimeInterval = 8) -> String {
        guard FileManager.default.isExecutableFile(atPath: path) else { return "" }
        let p = Process()
        p.executableURL = URL(fileURLWithPath: path)
        p.arguments = args
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = pipe
        p.standardInput = FileHandle.nullDevice
        do { try p.run() } catch { return "" }

        // Read while it runs (a full pipe would block the tool), with a deadline.
        var data = Data()
        let lock = NSLock()
        let reader = DispatchQueue(label: "MacSecMenuBar.shell")
        let done = DispatchSemaphore(value: 0)
        reader.async {
            let d = pipe.fileHandleForReading.readDataToEndOfFile()
            lock.lock(); data = d; lock.unlock()
            done.signal()
        }
        if done.wait(timeout: .now() + timeout) == .timedOut {
            p.terminate()
            _ = done.wait(timeout: .now() + 2)
        }
        p.waitUntilExit()
        lastStatus = p.terminationStatus
        lock.lock(); defer { lock.unlock() }
        return String(decoding: data, as: UTF8.self)
    }

    /// Lines of output, trimmed, empty ones dropped.
    static func lines(_ path: String, _ args: [String] = [], timeout: TimeInterval = 8) -> [String] {
        run(path, args, timeout: timeout)
            .split(separator: "\n")
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
    }
}
