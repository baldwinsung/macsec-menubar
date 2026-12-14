// MacSecMenuBar
// Created with assistance from Claude (https://claude.ai) by Anthropic.
// MIT License — see LICENSE file for details.
//
// What this Mac is connected to and what is talking to it: the network and
// router (DHCP), sockets listening, connections, logged-in users.

import Foundation

struct Socket: Hashable {
    let proto: String      // tcp4 / tcp6 / tcp46 / udp4 ...
    let localHost: String  // "*", "127.0.0.1", "192.168.1.23", "::1"
    let localPort: Int
    let remoteHost: String
    let remotePort: Int
    let state: String      // LISTEN, ESTABLISHED, "" for udp
    var app = ""           // process name, when the source gives it (nettop)

    var isLoopback: Bool { Socket.loopback(localHost) }
    static func loopback(_ h: String) -> Bool {
        h.hasPrefix("127.") || h == "::1" || h.hasPrefix("fe80::1%lo") || h == "localhost"
    }

    /// netstat prints "192.168.1.5.52344", "*.22", "fe80::1%lo0.631": the port is after the last dot.
    static func split(_ s: String) -> (String, Int)? {
        guard let dot = s.lastIndex(of: ".") else { return nil }
        let host = String(s[..<dot])
        let port = String(s[s.index(after: dot)...])
        if port == "*" { return (host, 0) }
        guard let p = Int(port) else { return nil }
        return (host, p)
    }
}

/// Well-known macOS sharing services, by listening port.
let knownServices: [Int: String] = [
    22: "Remote Login (SSH)", 88: "Kerberos (Screen Sharing / Back to My Mac)",
    445: "File Sharing (SMB)", 548: "File Sharing (AFP)", 631: "Printer Sharing (CUPS)",
    3283: "Remote Management (ARD)", 5900: "Screen Sharing (VNC)",
    5000: "AirPlay Receiver", 7000: "AirPlay Receiver", 3689: "Media Sharing (DAAP)",
    5353: "Bonjour (mDNS)", 137: "NetBIOS", 138: "NetBIOS", 139: "NetBIOS",
]

enum Net {
    // MARK: sockets

    /// TCP sockets plus where they came from, so an empty result can be told
    /// apart from "no connections" (1.0.2 and 1.1 showed 0 on macOS 27.2.1).
    /// nettop first (every process, with names, without root), then netstat
    /// (silent inside the app on macOS 27.2.1, though it works in Terminal),
    /// then lsof, which without root sees only this user's processes.
    struct TCPRead { var sockets: [Socket] = []; var diag = "" }
    static func tcpRead() -> TCPRead {
        let nt = Shell.exec("/usr/bin/nettop", ["-m", "tcp", "-n", "-x", "-L", "1"])
        let ntsocks = parseNettop(nt.lines)
        if !ntsocks.isEmpty { return TCPRead(sockets: fullNames(ntsocks)) }
        let ns = Shell.exec("/usr/sbin/netstat", ["-an", "-p", "tcp"])
        let socks = parseNetstat(ns.lines, udp: false)
        if !socks.isEmpty { return TCPRead(sockets: socks) }
        let nsWhy = ns.describe + (ns.error == nil && !ns.out.isEmpty ? ": " + String(ns.out.trimmingCharacters(in: .whitespacesAndNewlines).prefix(120)) : "")
        let lo = Shell.exec("/usr/sbin/lsof", ["-nP", "+c", "0", "-iTCP"])
        let lsocks = parseLsof(lo.lines, udp: false)
        if !lsocks.isEmpty { return TCPRead(sockets: lsocks, diag: "netstat gave nothing (\(nsWhy)); showing lsof, your own apps only (nettop: \(nt.describe))") }
        return TCPRead(diag: "nettop: \(nt.describe); netstat: \(nsWhy); lsof: \(lo.describe)")
    }
    static func tcpSockets() -> [Socket] { tcpRead().sockets }
    static func udpSockets() -> [Socket] {
        let s = parseNetstat(Shell.lines("/usr/sbin/netstat", ["-an", "-p", "udp"]), udp: true)
        return s.isEmpty ? parseLsof(Shell.lines("/usr/sbin/lsof", ["-nP", "+c", "0", "-iUDP"]), udp: true) : s
    }

    /// nettop's CSV: a "name.pid" row per process, followed by its sockets as
    /// "tcp4 10.0.0.5:52344<->1.2.3.4:443,en0,Established,..." (tcp6 puts a
    /// dot before the port).
    static func parseNettop(_ lines: [String]) -> [Socket] {
        var app = ""
        var out: [Socket] = []
        for line in lines {
            let f = line.split(separator: ",", omittingEmptySubsequences: false).map(String.init)
            guard f.count > 3 else { continue }
            let name = f[1]
            guard name.hasPrefix("tcp4 ") || name.hasPrefix("tcp6 ") else {
                app = name                  // "Mail.706"
                continue
            }
            if app.hasSuffix(".\(getpid())") { continue }   // our own sockets
            let proto = String(name.prefix(4))
            let ends = String(name.dropFirst(5)).components(separatedBy: "<->")
            func endpoint(_ e: String) -> (String, Int)? {
                guard let c = e.lastIndex(of: proto == "tcp4" ? ":" : ".") else { return nil }
                let port = String(e[e.index(after: c)...])
                if port == "*" { return (String(e[..<c]), 0) }
                guard let p = Int(port) else { return nil }
                return (String(e[..<c]), p)
            }
            guard ends.count == 2, let l = endpoint(ends[0]), let rem = endpoint(ends[1]) else { continue }
            let state = f[3] == "Listen" ? "LISTEN" : f[3].uppercased()
            out.append(Socket(proto: proto, localHost: l.0, localPort: l.1,
                              remoteHost: rem.0, remotePort: rem.1, state: state, app: app))
        }
        return out
    }

    /// nettop cuts names short ("com.apple.WebKi.810"): look the pid up in ps.
    static func fullNames(_ sockets: [Socket]) -> [Socket] {
        var names: [String: String] = [:]
        for line in Shell.lines("/bin/ps", ["-axo", "pid=,comm="]) {
            let f = line.split(separator: " ", maxSplits: 1).map(String.init)
            if f.count == 2 { names[f[0]] = (f[1] as NSString).lastPathComponent }
        }
        return sockets.map { sock in
            var x = sock
            if let dot = x.app.lastIndex(of: ".") {
                x.app = names[String(x.app[x.app.index(after: dot)...])] ?? String(x.app[..<dot])
            }
            return x
        }
    }

    /// Local port -> names, from sockets that carry them.
    static func appNames(_ sockets: [Socket]) -> [Int: Set<String>] {
        var out: [Int: Set<String>] = [:]
        for s in sockets where !s.app.isEmpty { out[s.localPort, default: []].insert(s.app) }
        return out
    }

    /// lsof -nP -iTCP: COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME [(STATE)],
    /// NAME "*:22", "[::1]:631" or "10.0.0.5:52344->1.2.3.4:443".
    static func parseLsof(_ lines: [String], udp: Bool) -> [Socket] {
        func endpoint(_ s: Substring) -> (String, Int)? {
            guard let c = s.lastIndex(of: ":") else { return nil }
            let host = String(s[..<c]).trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            let port = String(s[s.index(after: c)...])
            if port == "*" { return (host, 0) }
            guard let p = Int(port) else { return nil }
            return (host, p)
        }
        return lines.dropFirst().compactMap { line in
            let f = line.split(separator: " ", omittingEmptySubsequences: true).map(String.init)
            let want = udp ? "UDP" : "TCP"
            guard f.count >= 9, f[7] == want, f[1] != String(getpid()) else { return nil }
            let ends = f[8].components(separatedBy: "->")
            guard let l = endpoint(Substring(ends[0])) else { return nil }
            var rem: (String, Int) = ("*", 0)
            if ends.count > 1 {
                guard let r = endpoint(Substring(ends[1])) else { return nil }
                rem = r
            }
            let state = f.count > 9 ? f[9].trimmingCharacters(in: CharacterSet(charactersIn: "()")) : ""
            let fam = f[4] == "IPv6" ? "6" : "4"
            return Socket(proto: (udp ? "udp" : "tcp") + fam, localHost: l.0, localPort: l.1,
                          remoteHost: rem.0, remotePort: rem.1, state: udp ? "" : state)
        }
    }

    static func parseNetstat(_ lines: [String], udp: Bool) -> [Socket] {
        lines.compactMap { line in
            let f = line.split(separator: " ", omittingEmptySubsequences: true).map(String.init)
            guard f.count >= 5, f[0].hasPrefix(udp ? "udp" : "tcp"),
                  let l = Socket.split(f[3]), let r = Socket.split(f[4]) else { return nil }
            return Socket(proto: f[0], localHost: l.0, localPort: l.1, remoteHost: r.0, remotePort: r.1,
                          state: udp ? "" : (f.count > 5 ? f[5] : ""))
        }
    }

    /// Port -> process names, from lsof. Without root lsof sees only this
    /// user's processes; system services show as "(system)".
    static func processNames(_ args: [String]) -> [Int: Set<String>] {
        var out: [Int: Set<String>] = [:]
        for line in Shell.lines("/usr/sbin/lsof", ["-nP", "+c", "0"] + args).dropFirst() {
            let f = line.split(separator: " ", omittingEmptySubsequences: true).map(String.init)
            guard f.count >= 9 else { continue }
            // NAME is "*:7000 (LISTEN)" or "192.168.1.23:52344->1.2.3.4:443 (ESTABLISHED)"
            let name = f[8].split(separator: "-").first.map(String.init) ?? f[8]
            if let c = name.lastIndex(of: ":"), let port = Int(name[name.index(after: c)...]) {
                out[port, default: []].insert(f[0].replacingOccurrences(of: "\\x20", with: " "))
            }
        }
        return out
    }

    // MARK: users

    /// `who`: console and terminal sessions; remote ones end in "(host)".
    static func sessions() -> [(line: String, remote: String?)] {
        Shell.lines("/usr/bin/who").map { l in
            if let o = l.lastIndex(of: "("), l.hasSuffix(")") {
                let host = String(l[l.index(after: o)..<l.index(before: l.endIndex)])
                return (l, host.isEmpty ? nil : host)
            }
            return (l, nil)
        }
    }

    // MARK: network / router

    struct Link {
        var interface = ""      // en0
        var port = ""           // Wi-Fi, iPhone USB, Thunderbolt Ethernet
        var ip = ""
        var gateway = ""
        var gatewayMAC = ""
        var dhcpServer = ""
        var dns: [String] = []
        var domain = ""
        var leaseSeconds = 0
        var routerTitle = ""    // <title> of the router's web page
        var publicIP = ""      // through the system proxy settings
        var directIP = ""      // bypassing any proxy
        var homeIP = ""        // direct is blocked: what 1.1.1.1 sees, asked through the proxy

        /// One line when both ways agree, else one for each.
        var publicIPLines: [String] {
            if publicIP.isEmpty && directIP.isEmpty { return ["Public IP: unknown"] }
            if publicIP == directIP { return ["Public IP: \(publicIP)"] }
            if directIP.isEmpty && !homeIP.isEmpty && homeIP != publicIP {
                return ["Public IP (home, via proxy): \(homeIP)", "Public IP (via proxy): \(publicIP)"]
            }
            return ["Public IP (direct): \(directIP.isEmpty ? "no answer (blocked?)" : directIP)",
                    "Public IP (via proxy): \(publicIP.isEmpty ? "no answer" : publicIP)"]
        }

        var summary: String {
            guard !ip.isEmpty else { return "No network" }
            return "\(port.isEmpty ? interface : port) · \(ip) via \(gateway.isEmpty ? "?" : gateway)"
        }
        var routerName: String {
            if !routerTitle.isEmpty { return routerTitle }
            if !domain.isEmpty { return domain }
            return gateway.isEmpty ? "unknown" : gateway
        }
        /// "name (ip)", or just the ip when there's no name.
        var routerLabel: String {
            gateway.isEmpty || routerName == gateway ? routerName : "\(routerName) (\(gateway))"
        }
        var isLikelyHotspot: Bool {
            let t = (routerTitle + " " + domain + " " + port).lowercased()
            return ["mifi", "hotspot", "jetpack", "inseego", "iphone", "android", "nighthawk m", "orbic"].contains { t.contains($0) }
        }
    }

    static func link(fetchRouter: Bool, fetchPublicIP: Bool) -> Link {
        var k = Link()
        for l in Shell.lines("/sbin/route", ["-n", "get", "default"]) {
            if l.hasPrefix("gateway:") { k.gateway = l.dropFirst(8).trimmingCharacters(in: .whitespaces) }
            if l.hasPrefix("interface:") { k.interface = l.dropFirst(10).trimmingCharacters(in: .whitespaces) }
        }
        guard !k.interface.isEmpty else { return k }
        k.ip = Shell.run("/usr/sbin/ipconfig", ["getifaddr", k.interface]).trimmingCharacters(in: .whitespacesAndNewlines)

        // "Hardware Port: Wi-Fi" is followed by "Device: en0"
        var lastPort = ""
        for l in Shell.lines("/usr/sbin/networksetup", ["-listallhardwareports"]) {
            if l.hasPrefix("Hardware Port:") { lastPort = l.dropFirst(14).trimmingCharacters(in: .whitespaces) }
            if l == "Device: \(k.interface)" { k.port = lastPort }
        }
        if k.port.isEmpty && k.interface.hasPrefix("utun") { k.port = "VPN tunnel" }

        for l in Shell.lines("/usr/sbin/ipconfig", ["getpacket", k.interface]) {
            func val() -> String { l.split(separator: ":", maxSplits: 1).last.map { $0.trimmingCharacters(in: .whitespaces) } ?? "" }
            if l.hasPrefix("server_identifier") { k.dhcpServer = val() }
            if l.hasPrefix("domain_name_server") { k.dns = val().trimmingCharacters(in: CharacterSet(charactersIn: "{}")).components(separatedBy: ", ") }
            if l.hasPrefix("domain_name (") { k.domain = val() }
            if l.hasPrefix("lease_time") { k.leaseSeconds = Int(val().replacingOccurrences(of: "0x", with: ""), radix: 16) ?? 0 }
        }
        if !k.gateway.isEmpty {
            // "? (192.168.1.1) at aa:bb:cc:dd:ee:ff on en0 ifscope [ethernet]"
            let a = Shell.run("/usr/sbin/arp", ["-n", k.gateway]).split(separator: " ").map(String.init)
            if let i = a.firstIndex(of: "at"), i + 1 < a.count { k.gatewayMAC = a[i + 1] }
        }
        if fetchRouter && !k.gateway.isEmpty { k.routerTitle = routerTitle(k.gateway) }
        if fetchPublicIP {
            k.publicIP = publicIP()
            k.directIP = directPublicIP()
            if k.directIP.isEmpty && !k.publicIP.isEmpty { k.homeIP = traceIP() }
        }
        return k
    }

    /// The router's own web page title (e.g. "Verizon MiFi"). Direct, no
    /// proxy; needs Local Network permission on macOS 15+.
    static func routerTitle(_ gw: String) -> String {
        guard let url = URL(string: "http://\(gw)/") else { return "" }
        let cfg = URLSessionConfiguration.ephemeral
        cfg.connectionProxyDictionary = [:]
        cfg.timeoutIntervalForRequest = 3
        var title = ""
        let sem = DispatchSemaphore(value: 0)
        URLSession(configuration: cfg).dataTask(with: url) { data, _, _ in
            defer { sem.signal() }
            guard let d = data, let html = String(data: d.prefix(65536), encoding: .utf8) ?? String(data: d.prefix(65536), encoding: .isoLatin1),
                  let a = html.range(of: "<title>", options: .caseInsensitive),
                  let b = html.range(of: "</title>", options: .caseInsensitive, range: a.upperBound..<html.endIndex) else { return }
            title = html[a.upperBound..<b.lowerBound].trimmingCharacters(in: .whitespacesAndNewlines)
        }.resume()
        _ = sem.wait(timeout: .now() + 5)
        return String(title.prefix(80))
    }

    static let publicIPURL = URL(string: "https://myip.baldwinsung.com/")!

    /// Public IP as the internet sees this Mac (system proxy settings apply).
    static func publicIP() -> String {
        var ip = ""
        let sem = DispatchSemaphore(value: 0)
        var req = URLRequest(url: publicIPURL, timeoutInterval: 6)
        req.setValue("MacSecMenuBar", forHTTPHeaderField: "User-Agent")
        URLSession.shared.dataTask(with: req) { data, _, _ in
            defer { sem.signal() }
            if let d = data { ip = String(decoding: d.prefix(64), as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines) }
        }.resume()
        _ = sem.wait(timeout: .now() + 8)
        return ip
    }

    /// Some proxies send 1.1.1.1 straight out their own connection while
    /// everything else leaves elsewhere; then this is the network's address.
    /// Uses the system proxy settings. The reply is "key=value" lines.
    static func traceIP() -> String {
        var ip = ""
        let sem = DispatchSemaphore(value: 0)
        var req = URLRequest(url: URL(string: "https://1.1.1.1/cdn-cgi/trace")!, timeoutInterval: 6)
        req.setValue("MacSecMenuBar", forHTTPHeaderField: "User-Agent")
        URLSession.shared.dataTask(with: req) { data, _, _ in
            defer { sem.signal() }
            guard let d = data else { return }
            for line in String(decoding: d.prefix(2048), as: UTF8.self).split(separator: "\n") where line.hasPrefix("ip=") {
                ip = String(line.dropFirst(3))
            }
        }.resume()
        _ = sem.wait(timeout: .now() + 8)
        return ip
    }

    /// curl ignores the macOS proxy settings, so with --noproxy this is the
    /// address of the network itself. "" when direct traffic is blocked.
    static func directPublicIP() -> String {
        let r = Shell.exec("/usr/bin/curl", ["-fs", "-m", "6", "--noproxy", "*", "-A", "MacSecMenuBar", publicIPURL.absoluteString])
        let ip = r.out.trimmingCharacters(in: .whitespacesAndNewlines)
        let ok = r.error == nil && r.status == 0 && !ip.isEmpty && ip.count <= 45 && ip.allSatisfy { $0.isHexDigit || $0 == "." || $0 == ":" }
        return ok ? ip : ""
    }

    /// Other devices this Mac has talked to on the local network (ARP cache).
    static func neighbors(interface: String, excluding: Set<String>) -> [(ip: String, mac: String)] {
        Shell.lines("/usr/sbin/arp", ["-an"]).compactMap { l in
            let a = l.split(separator: " ").map(String.init)
            guard a.count >= 6, let i = a.firstIndex(of: "at"), i + 1 < a.count, a.contains("on"),
                  let on = a.firstIndex(of: "on"), on + 1 < a.count, a[on + 1] == interface else { return nil }
            let ip = a[1].trimmingCharacters(in: CharacterSet(charactersIn: "()"))
            let mac = a[i + 1]
            if mac.contains("incomplete") || mac == "ff:ff:ff:ff:ff:ff" || ip.hasSuffix(".255")
                || ip.hasPrefix("224.") || ip.hasPrefix("239.") || ip.hasPrefix("169.254.") || excluding.contains(ip) { return nil }
            return (ip, mac)
        }
    }

    /// Connected VPNs configured in System Settings.
    static func vpns() -> [String] {
        Shell.lines("/usr/sbin/scutil", ["--nc", "list"]).filter { $0.contains("(Connected)") }.map { l in
            if let q = l.firstIndex(of: "\""), let e = l[l.index(after: q)...].firstIndex(of: "\"") {
                return String(l[l.index(after: q)..<e])
            }
            return l
        }
    }
}

/// The quick snapshot behind the menu (no router or web fetch unless asked).
struct Snapshot {
    var link = Net.Link()
    var listeningOpen: [Socket] = []     // TCP LISTEN not on loopback
    var listeningLocal = 0
    var inbound: [Socket] = []           // ESTABLISHED to one of our listening ports, from off-host
    var outbound: [Socket] = []          // the other ESTABLISHED, to other machines
    var outboundApps: [Int: Set<String>] = [:]  // local port -> app
    var listenApps: [Int: Set<String>] = [:]
    var outboundCount: Int { outbound.count }

    /// "Safari → 1.2.3.4:443", sorted by app; repeats become one line with "×5".
    var outboundLines: [String] {
        let each = outbound.map { c in
            let app = outboundApps[c.localPort]?.sorted().joined(separator: ", ") ?? "(system service)"
            let host = c.remoteHost.contains(":") ? "[\(c.remoteHost)]" : c.remoteHost
            return "\(app) → \(host):\(c.remotePort)"
        }
        return Dictionary(each.map { ($0, 1) }, uniquingKeysWith: +)
            .sorted { $0.key.localizedCaseInsensitiveCompare($1.key) == .orderedAscending }
            .map { $0.value > 1 ? "\($0.key) ×\($0.value)" : $0.key }
    }
    var tcpDiag = ""                     // non-empty when only lsof (or nothing) could list sockets
    var remoteSessions: [String] = []
    var firewallOn: Bool?
    var stealthOn: Bool?

    var problems: Int {
        (firewallOn == false ? 1 : 0) + inbound.count + remoteSessions.count
    }

    static func take(fetchRouter: Bool, fetchPublicIP: Bool) -> Snapshot {
        var s = Snapshot()
        s.link = Net.link(fetchRouter: fetchRouter, fetchPublicIP: fetchPublicIP)
        let read = Net.tcpRead()
        s.tcpDiag = read.diag
        let tcp = read.sockets
        let listen = tcp.filter { $0.state == "LISTEN" }
        s.listeningOpen = Array(Set(listen.filter { !$0.isLoopback }.map { Socket(proto: "tcp", localHost: $0.localHost, localPort: $0.localPort, remoteHost: "*", remotePort: 0, state: "LISTEN") }))
            .sorted { $0.localPort < $1.localPort }
        s.listeningLocal = Set(listen.filter { $0.isLoopback }.map(\.localPort)).count
        let ports = Set(listen.map(\.localPort))
        let est = tcp.filter { $0.state == "ESTABLISHED" && !Socket.loopback($0.remoteHost) }
        s.inbound = est.filter { ports.contains($0.localPort) && !ports.contains($0.remotePort) }
        let incoming = Set(s.inbound)
        s.outbound = est.filter { !incoming.contains($0) }
        s.listenApps = Net.appNames(listen)
        if s.listenApps.isEmpty { s.listenApps = Net.processNames(["-iTCP", "-sTCP:LISTEN"]) }
        s.outboundApps = Net.appNames(s.outbound)
        if s.outboundApps.isEmpty && !s.outbound.isEmpty { s.outboundApps = Net.processNames(["-iTCP", "-sTCP:ESTABLISHED"]) }
        s.remoteSessions = Net.sessions().compactMap { sess in
            sess.remote.map { r in "\(sess.line.split(separator: " ").first ?? "?") from \(r)" }
        }
        let fw = Security.firewall()
        s.firewallOn = fw.on
        s.stealthOn = fw.stealth
        return s
    }
}
