// MacSecMenuBar
// Created with assistance from Claude (https://claude.ai) by Anthropic.
// MIT License — see LICENSE file for details.
//
// The full security check: network and router, what listens, who is
// connected, macOS protections, sharing, and what starts at login. Read-only:
// it changes nothing and needs no admin password.

import Foundation

enum CheckStatus: String {
    case ok = "✅", warn = "⚠️", fail = "❌", info = "ℹ️"
}

final class Report {
    private(set) var lines: [String] = []
    private(set) var warnings = 0
    private(set) var failures = 0
    private(set) var suggestions: [String] = []
    let started = Date()

    func section(_ title: String) {
        if !lines.isEmpty { lines.append("") }
        lines.append(title)
        lines.append(String(repeating: "─", count: title.count))
    }
    func add(_ status: CheckStatus, _ text: String, fix: String? = nil) {
        if status == .warn { warnings += 1 }
        if status == .fail { failures += 1 }
        lines.append("\(status.rawValue) \(text)")
        if let fix = fix, status == .warn || status == .fail { suggestions.append(fix) }
    }
    func detail(_ text: String) { lines.append("     \(text)") }

    var summary: String {
        if failures == 0 && warnings == 0 { return "All checks passed" }
        var parts: [String] = []
        if failures > 0 { parts.append("\(failures) failed") }
        if warnings > 0 { parts.append("\(warnings) warning\(warnings == 1 ? "" : "s")") }
        return parts.joined(separator: ", ")
    }

    var text: String {
        let f = DateFormatter()
        f.dateStyle = .medium
        f.timeStyle = .medium
        var out = "MacSecMenuBar security check — \(f.string(from: started))\nResult: \(summary)\n\n" + lines.joined(separator: "\n") + "\n"
        if !suggestions.isEmpty {
            out += "\nSuggestions\n───────────\n" + suggestions.enumerated().map { "\($0.offset + 1). \($0.element)" }.joined(separator: "\n") + "\n"
        }
        return out
    }
}

enum Security {
    static let fw = "/usr/libexec/ApplicationFirewall/socketfilterfw"

    static func firewall() -> (on: Bool?, stealth: Bool?, blockAll: Bool?) {
        func flag(_ arg: String) -> Bool? {
            let s = Shell.run(fw, [arg]).lowercased()
            if s.isEmpty { return nil }
            if s.contains("disabled") || s.contains(" is off") || s.contains("state = 0") { return false }
            if s.contains("enabled") || s.contains(" is on") || s.contains("state = 1") || s.contains("state = 2") { return true }
            return nil
        }
        return (flag("--getglobalstate"), flag("--getstealthmode"), flag("--getblockall"))
    }

    /// nil when the key isn't set (defaults exits non-zero and prints
    /// "Could not find key ..." on macOS 27, "does not exist" before).
    static func defaultsRead(_ domain: String, _ key: String) -> String? {
        let r = Shell.exec("/usr/bin/defaults", ["read", domain, key])
        let s = r.out.trimmingCharacters(in: .whitespacesAndNewlines)
        if r.error != nil || r.status != 0 || s.isEmpty { return nil }
        if s.contains("does not exist") || s.contains("Could not find") || s.hasPrefix("Error") { return nil }
        return s
    }

    static func run() -> Report {
        let r = Report()
        let snap = Snapshot.take(fetchRouter: true, fetchPublicIP: true)
        let k = snap.link

        // 1. Network
        r.section("1. Network (what this Mac is connected to)")
        if k.ip.isEmpty {
            r.add(.warn, "No network connection (no default route)")
        } else {
            r.add(.info, "Connection: \(k.port.isEmpty ? k.interface : "\(k.port) (\(k.interface))")")
            r.add(.info, "This Mac's IP (from DHCP): \(k.ip)")
            r.add(.info, "Router / gateway: \(k.gateway)\(k.gatewayMAC.isEmpty ? "" : "  MAC \(k.gatewayMAC)")")
            r.add(.info, "Router identifies as: \(k.routerTitle.isEmpty ? "(no web page title — Local Network permission off, or the router has no web page)" : k.routerTitle)")
            if k.isLikelyHotspot { r.detail("Looks like a mobile hotspot (MiFi / phone).") }
            if !k.dhcpServer.isEmpty { r.add(.info, "DHCP server: \(k.dhcpServer)\(k.leaseSeconds > 0 ? ", lease \(k.leaseSeconds / 3600) h" : "")") }
            if !k.domain.isEmpty { r.add(.info, "DHCP domain: \(k.domain)") }
            if !k.dns.isEmpty { r.add(.info, "DNS servers (from DHCP): \(k.dns.joined(separator: ", "))") }
            r.add(.info, "Public IP (as the internet sees you): \(k.publicIP.isEmpty ? "unknown (no answer from \(Net.publicIPURL.host ?? ""))" : k.publicIP)")
            let vpn = Net.vpns()
            r.add(.info, vpn.isEmpty ? "VPN: none connected" : "VPN connected: \(vpn.joined(separator: ", "))")

            let n = Net.neighbors(interface: k.interface, excluding: [k.gateway, k.ip])
            if n.isEmpty {
                r.add(.ok, "No other devices seen on this network (ARP cache)")
            } else {
                r.add(n.count > 3 ? .warn : .info, "\(n.count) other device\(n.count == 1 ? "" : "s") seen on this network:",
                      fix: "You share this network with \(n.count) other devices. Keep the firewall on with stealth mode, and AirDrop off or Contacts Only.")
                for d in n.prefix(20) { r.detail("\(d.ip)  \(d.mac)") }
                if n.count > 20 { r.detail("… and \(n.count - 20) more") }
            }
        }

        // 2. Listening
        r.section("2. Listening (what other devices could connect to)")
        let names = Net.processNames(["-iTCP", "-sTCP:LISTEN"])
        if !snap.tcpDiag.isEmpty { r.add(.warn, "Connection list may be incomplete: \(snap.tcpDiag)") }
        if snap.listeningOpen.isEmpty {
            r.add(.ok, "Nothing listens on the network (only on this Mac itself)")
        } else {
            for s in snap.listeningOpen {
                let who = names[s.localPort].map { $0.sorted().joined(separator: ", ") } ?? "(system service)"
                let svc = knownServices[s.localPort].map { " — \($0)" } ?? ""
                let shared = [22, 88, 445, 548, 3283, 5900].contains(s.localPort)
                r.add(shared ? .warn : .info, "TCP \(s.localHost == "*" ? "all addresses" : s.localHost) port \(s.localPort): \(who)\(svc)",
                      fix: shared ? "Port \(s.localPort)\(svc) is open to the network. Turn it off in System Settings → General → Sharing unless you need it." : nil)
            }
        }
        r.add(.info, "\(snap.listeningLocal) port\(snap.listeningLocal == 1 ? "" : "s") listen on this Mac only (127.0.0.1 / ::1): not reachable from the network")
        let udp = Set(Net.udpSockets().filter { !$0.isLoopback && $0.remoteHost == "*" && $0.localPort > 0 }.map(\.localPort)).sorted()
        if !udp.isEmpty {
            r.add(.info, "UDP ports open: " + udp.prefix(15).map { p in knownServices[p].map { "\(p) (\($0))" } ?? "\(p)" }.joined(separator: ", ") + (udp.count > 15 ? ", …" : ""))
        }

        // 3. Connected
        r.section("3. Who is connected")
        if snap.inbound.isEmpty {
            r.add(.ok, "No incoming connections from other machines")
        } else {
            for s in snap.inbound {
                r.add(.warn, "Incoming: \(s.remoteHost):\(s.remotePort) → port \(s.localPort)\(knownServices[s.localPort].map { " (\($0))" } ?? "")",
                      fix: "Check the incoming connection from \(s.remoteHost) to port \(s.localPort). If you don't recognise it, turn off that sharing service and change your password.")
            }
        }
        let sessions = Net.sessions()
        for s in sessions {
            if let remote = s.remote {
                r.add(.warn, "Remote login session: \(s.line)", fix: "Someone is logged in from \(remote). If that isn't you, turn off Remote Login and change your password.")
            } else {
                r.add(.info, "Local session: \(s.line)")
            }
        }
        let outNames = Net.processNames(["-iTCP", "-sTCP:ESTABLISHED"])
        let apps = Set(outNames.values.flatMap { $0 }).sorted()
        r.add(.info, "Outgoing connections: \(snap.outboundCount)\(apps.isEmpty ? "" : " — your apps: " + apps.prefix(15).joined(separator: ", ") + (apps.count > 15 ? ", …" : ""))")

        // 4. Protection
        r.section("4. macOS protection")
        let fwState = Security.firewall()
        switch fwState.on {
        case true?: r.add(.ok, "Firewall: on")
        case false?: r.add(.fail, "Firewall: OFF", fix: "Turn the firewall on: System Settings → Network → Firewall.")
        case nil: r.add(.info, "Firewall: unknown")
        }
        if fwState.on == true {
            if fwState.stealth == true { r.add(.ok, "Stealth mode: on (doesn't answer pings or probes)") }
            else { r.add(.warn, "Stealth mode: off", fix: "On public or hotel Wi-Fi, turn on stealth mode: System Settings → Network → Firewall → Options.") }
            if fwState.blockAll == true { r.add(.info, "Block all incoming connections: on") }
        }
        let fv = Shell.run("/usr/bin/fdesetup", ["status"])
        if fv.contains("FileVault is On") { r.add(.ok, "FileVault disk encryption: on") }
        else if fv.contains("FileVault is Off") { r.add(.fail, "FileVault disk encryption: OFF", fix: "Turn on FileVault (System Settings → Privacy & Security → FileVault) so a lost laptop's data can't be read.") }
        else { r.add(.info, "FileVault: \(fv.trimmingCharacters(in: .whitespacesAndNewlines))") }
        let sip = Shell.run("/usr/bin/csrutil", ["status"])
        if sip.contains("enabled.") { r.add(.ok, "System Integrity Protection: on") }
        else { r.add(.fail, "System Integrity Protection: \(sip.trimmingCharacters(in: .whitespacesAndNewlines))", fix: "Re-enable System Integrity Protection (csrutil enable from Recovery).") }
        let gk = Shell.run("/usr/sbin/spctl", ["--status"])
        if gk.contains("assessments enabled") { r.add(.ok, "Gatekeeper: on") }
        else { r.add(.fail, "Gatekeeper: off", fix: "Re-enable Gatekeeper: sudo spctl --master-enable") }

        let su = "/Library/Preferences/com.apple.SoftwareUpdate"
        let critical = defaultsRead(su, "CriticalUpdateInstall")
        let config = defaultsRead(su, "ConfigDataInstall")
        if critical == "0" || config == "0" {
            r.add(.warn, "Security responses / system data files (XProtect) don't install automatically",
                  fix: "Turn on \"Install Security Responses and system files\": System Settings → General → Software Update → Automatic Updates.")
        } else {
            r.add(.ok, "Security responses and XProtect updates install automatically")
        }
        let os = Shell.run("/usr/bin/sw_vers", ["-productVersion"]).trimmingCharacters(in: .whitespacesAndNewlines)
        let build = Shell.run("/usr/bin/sw_vers", ["-buildVersion"]).trimmingCharacters(in: .whitespacesAndNewlines)
        r.add(.info, "macOS \(os) (\(build))")

        // sysadminctl logs to stderr with a timestamp prefix, e.g.
        // "2026-12-11 09:59:17.661 sysadminctl[13317:136607] screenlock delay is 300 seconds".
        let lock = Shell.run("/usr/sbin/sysadminctl", ["-screenLock", "status"]).lowercased()
        let lockFix = "Require a password immediately after sleep or screen saver: System Settings → Lock Screen."
        if lock.contains("immediate") { r.add(.ok, "Password after sleep / screen saver: immediately") }
        else if lock.contains("is off") || lock.contains("is disabled") { r.add(.fail, "Password after sleep / screen saver: OFF", fix: lockFix) }
        else if let m = lock.range(of: #"delay is (\d+) seconds"#, options: .regularExpression),
                let secs = Int(lock[m].filter(\.isNumber)) {
            if secs == 0 { r.add(.ok, "Password after sleep / screen saver: immediately") }
            else {
                let when = secs % 60 == 0 ? "\(secs / 60) min" : "\(secs) s"
                r.add(.warn, "Password after sleep / screen saver: after \(when)", fix: lockFix)
            }
        } else if let line = lock.split(separator: "\n").first(where: { $0.contains("screenlock") }) {
            let msg = line.components(separatedBy: "] ").last ?? String(line)
            r.add(.warn, "Screen lock: \(msg.trimmingCharacters(in: .whitespaces))", fix: lockFix)
        }

        // 5. Sharing and discoverability
        r.section("5. Sharing and discoverability")
        switch defaultsRead("com.apple.sharingd", "DiscoverableMode") {
        case "Everyone"?: r.add(.warn, "AirDrop: Everyone", fix: "Set AirDrop to Contacts Only or Off when travelling (Control Center → AirDrop).")
        case let m?: r.add(.ok, "AirDrop: \(m)")
        case nil: r.add(.info, "AirDrop: default (Contacts Only)")
        }
        if defaultsRead("/Library/Preferences/com.apple.loginwindow", "GuestEnabled") == "1" {
            r.add(.warn, "Guest user: on", fix: "Turn off the guest user: System Settings → Users & Groups.")
        } else { r.add(.ok, "Guest user: off") }
        if let u = defaultsRead("/Library/Preferences/com.apple.loginwindow", "autoLoginUser") {
            r.add(.fail, "Automatic login as \(u): ON", fix: "Turn off automatic login: System Settings → Users & Groups.")
        } else { r.add(.ok, "Automatic login: off") }
        let shared = snap.listeningOpen.compactMap { knownServices[$0.localPort] }.filter { !$0.hasPrefix("Bonjour") && !$0.hasPrefix("Kerberos") }
        r.add(shared.isEmpty ? .ok : .info, shared.isEmpty ? "No sharing services listening (SSH, Screen Sharing, File Sharing, AirPlay …)" : "Sharing services listening: \(Set(shared).sorted().joined(separator: ", "))")

        // 6. Starts automatically
        r.section("6. Starts automatically (launch agents and daemons, not Apple's)")
        let fm = FileManager.default
        let dirs = [("~/Library/LaunchAgents", NSString(string: "~/Library/LaunchAgents").expandingTildeInPath),
                    ("/Library/LaunchAgents", "/Library/LaunchAgents"),
                    ("/Library/LaunchDaemons", "/Library/LaunchDaemons")]
        var total = 0
        for (label, path) in dirs {
            let items = ((try? fm.contentsOfDirectory(atPath: path)) ?? []).filter { $0.hasSuffix(".plist") && !$0.hasPrefix("com.apple.") }.sorted()
            total += items.count
            r.add(.info, "\(label): \(items.isEmpty ? "none" : "\(items.count)")")
            for i in items { r.detail(i) }
        }
        if total > 0 { r.detail("Anything here you don't recognise deserves a look: this is where malware hides.") }

        return r
    }
}
