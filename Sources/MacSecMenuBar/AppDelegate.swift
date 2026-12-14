// MacSecMenuBar
// Created with assistance from Claude (https://claude.ai) by Anthropic.
// MIT License — see LICENSE file for details.

import Cocoa
import ServiceManagement

/// Menu: a live summary (network, router, public IP, listening, connected,
/// firewall), Run Security Check…, Preferences, Help, Quit.
class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate {
    var statusItem: NSStatusItem!
    var snapshot: Snapshot?
    var lastReport: Report?
    var refreshing = false
    var reportWindow: ReportWindowController?
    var timer: Timer?
    var updateTitle = "Check for Updates…"
    var pendingRelease: Updater.Release?
    static let repoURL = "https://github.com/baldwinsung/macsec-menubar"

    /// Router title and public IP need the network, so they are fetched only
    /// when the network changes (gateway or IP), not on every refresh.
    var linkKey = ""
    var routerTitle = ""
    var publicIP = ""
    var directIP = ""
    var homeIP = ""

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.accessory)
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        setIcon(problems: 0)
        let menu = NSMenu()
        menu.delegate = self
        statusItem.menu = menu

        refresh()
        timer = Timer.scheduledTimer(withTimeInterval: 60, repeats: true) { [weak self] _ in self?.refresh() }
        DispatchQueue.main.asyncAfter(deadline: .now() + 10) { self.runUpdateCheck(quiet: true) }
    }

    func setIcon(problems: Int) {
        let name = problems > 0 ? "exclamationmark.shield" : "lock.shield"
        if let img = NSImage(systemSymbolName: name, accessibilityDescription: "Mac Security") {
            img.isTemplate = true
            statusItem.button?.image = img
        } else {
            statusItem.button?.title = problems > 0 ? "⚠︎" : "🔒"
        }
    }

    /// Takes a quick snapshot off the main thread; the menu shows the last one.
    func refresh() {
        guard !refreshing else { return }
        refreshing = true
        DispatchQueue.global(qos: .utility).async {
            var s = Snapshot.take(fetchRouter: false, fetchPublicIP: false)
            let key = s.link.gateway + "|" + s.link.ip + "|" + s.link.interface
            if key != self.linkKey {
                self.linkKey = key
                self.routerTitle = s.link.gateway.isEmpty ? "" : Net.routerTitle(s.link.gateway)
                self.publicIP = s.link.ip.isEmpty ? "" : Net.publicIP()
                self.directIP = s.link.ip.isEmpty ? "" : Net.directPublicIP()
                self.homeIP = self.directIP.isEmpty && !self.publicIP.isEmpty ? Net.traceIP() : ""
            }
            s.link.routerTitle = self.routerTitle
            s.link.publicIP = self.publicIP
            s.link.directIP = self.directIP
            s.link.homeIP = self.homeIP
            DispatchQueue.main.async {
                self.snapshot = s
                self.refreshing = false
                self.setIcon(problems: s.problems)
            }
        }
    }

    func info(_ menu: NSMenu, _ text: String) {
        let item = NSMenuItem(title: text, action: nil, keyEquivalent: "")
        item.isEnabled = false
        menu.addItem(item)
    }

    func menuNeedsUpdate(_ menu: NSMenu) {
        menu.removeAllItems()
        refresh()   // for next time; shows the last snapshot now

        if let s = snapshot {
            let k = s.link
            info(menu, "Network: \(k.summary)")
            if !k.gateway.isEmpty {
                info(menu, "Router: \(k.routerLabel)\(k.isLikelyHotspot ? " (hotspot)" : "")\(k.gatewayMAC.isEmpty ? "" : " · \(k.gatewayMAC)")")
            }
            for line in k.publicIPLines { info(menu, line) }
            menu.addItem(.separator())
            let open = s.listeningOpen.map { p in knownServices[p.localPort].map { "\(p.localPort) \($0)" } ?? "\(p.localPort)" }
            info(menu, "Listening on the network: \(open.isEmpty ? "nothing" : "\(open.count) port\(open.count == 1 ? "" : "s")")")
            for o in open.prefix(8) { info(menu, "    \(o)") }
            info(menu, s.inbound.isEmpty ? "Incoming connections: none" : "⚠︎ Incoming connections: \(s.inbound.count)")
            for c in s.inbound.prefix(5) { info(menu, "    \(c.remoteHost) → port \(c.localPort)") }
            for r in s.remoteSessions { info(menu, "⚠︎ Logged in remotely: \(r)") }
            info(menu, "Outgoing connections: \(s.outboundCount)")
            let out = s.outboundLines
            for o in out.prefix(25) { info(menu, "    \(o)") }
            if out.count > 25 { info(menu, "    … and \(out.count - 25) more") }
            if !s.tcpDiag.isEmpty { info(menu, "⚠︎ Connections: \(s.tcpDiag.prefix(70))") }
            switch (s.firewallOn, s.stealthOn) {
            case (false?, _): info(menu, "⚠︎ Firewall: OFF")
            case (true?, true?): info(menu, "Firewall: on, stealth on")
            case (true?, _): info(menu, "Firewall: on, stealth off")
            default: info(menu, "Firewall: unknown")
            }
        } else {
            info(menu, "Checking…")
        }
        if let r = lastReport {
            let f = DateFormatter()
            f.timeStyle = .short
            info(menu, "Last full check \(f.string(from: r.started)): \(r.summary)")
        }

        menu.addItem(.separator())
        let run = NSMenuItem(title: "Run Security Check…", action: #selector(runCheck), keyEquivalent: "r")
        run.target = self
        menu.addItem(run)
        let copy = NSMenuItem(title: "Copy Summary", action: #selector(copySummary), keyEquivalent: "c")
        copy.target = self
        copy.isEnabled = snapshot != nil
        menu.addItem(copy)

        menu.addItem(.separator())
        let prefsMenu = NSMenu()
        let login = NSMenuItem(title: "Open at Login", action: #selector(toggleLaunchAtLogin), keyEquivalent: "")
        login.target = self
        login.state = SMAppService.mainApp.status == .enabled ? .on : .off
        prefsMenu.addItem(login)
        let prefsItem = NSMenuItem(title: "Preferences", action: nil, keyEquivalent: "")
        prefsItem.submenu = prefsMenu
        menu.addItem(prefsItem)

        let helpMenu = NSMenu()
        let about = NSMenuItem(title: "About MacSecMenuBar", action: #selector(showAbout), keyEquivalent: "")
        about.target = self
        helpMenu.addItem(about)
        let update = NSMenuItem(title: updateTitle, action: #selector(checkForUpdates), keyEquivalent: "")
        update.target = self
        helpMenu.addItem(update)
        helpMenu.addItem(.separator())
        let github = NSMenuItem(title: "GitHub: baldwinsung", action: #selector(openGitHub), keyEquivalent: "")
        github.target = self
        helpMenu.addItem(github)
        let helpItem = NSMenuItem(title: "Help", action: nil, keyEquivalent: "")
        helpItem.submenu = helpMenu
        menu.addItem(helpItem)

        menu.addItem(.separator())
        menu.addItem(NSMenuItem(title: "Quit", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q"))
    }

    @objc func runCheck() {
        if reportWindow == nil {
            reportWindow = ReportWindowController()
            reportWindow?.onFinished = { [weak self] r in
                self?.lastReport = r
                self?.setIcon(problems: r.failures + (self?.snapshot?.problems ?? 0))
            }
        }
        reportWindow?.showAndRun()
    }

    @objc func copySummary() {
        guard let s = snapshot else { return }
        let k = s.link
        var t = "Network: \(k.summary)\nRouter: \(k.routerLabel)\(k.gatewayMAC.isEmpty ? "" : " · \(k.gatewayMAC)")\n\(k.publicIPLines.joined(separator: "\n"))\n"
        t += "Listening on the network: " + (s.listeningOpen.isEmpty ? "nothing" : s.listeningOpen.map { "\($0.localPort)" }.joined(separator: ", ")) + "\n"
        t += "Incoming connections: \(s.inbound.count)\nOutgoing connections: \(s.outboundCount)\n"
        for o in s.outboundLines { t += "    \(o)\n" }
        if !s.tcpDiag.isEmpty { t += "Connections note: \(s.tcpDiag)\n" }
        t += "Firewall: \(s.firewallOn.map { $0 ? "on" : "OFF" } ?? "unknown"), stealth \(s.stealthOn.map { $0 ? "on" : "off" } ?? "unknown")\n"
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(t, forType: .string)
    }

    // MARK: - Preferences

    @objc func toggleLaunchAtLogin() {
        do {
            if SMAppService.mainApp.status == .enabled { try SMAppService.mainApp.unregister() }
            else { try SMAppService.mainApp.register() }
        } catch {
            showAlert("Open at Login", message: "Could not update Login Items:\n\(error.localizedDescription)")
        }
    }

    // MARK: - Help

    @objc func showAbout() {
        let body = NSFont.systemFont(ofSize: NSFont.smallSystemFontSize)
        let bold = NSFont.boldSystemFont(ofSize: NSFont.smallSystemFontSize)
        let para = NSMutableParagraphStyle()
        para.alignment = .center
        para.paragraphSpacing = 4
        let credits = NSMutableAttributedString()
        func add(_ text: String, font: NSFont, link: String? = nil) {
            var attrs: [NSAttributedString.Key: Any] = [.font: font, .paragraphStyle: para, .foregroundColor: NSColor.labelColor]
            if let link = link, let url = URL(string: link) { attrs[.link] = url }
            credits.append(NSAttributedString(string: text, attributes: attrs))
        }
        add("Shows what your Mac is connected to (network, router, public IP), what listens on the network, who is connected, and checks macOS protections (firewall, FileVault, SIP, Gatekeeper, screen lock, AirDrop, sharing, launch agents).\n\n", font: body)
        add("Read-only\n", font: bold)
        add("It changes nothing and never asks for an admin password. Without admin rights it can name only your own apps' sockets; system services show as \"(system service)\".\n\n", font: body)
        add("Privacy\n", font: bold)
        add("No analytics. Network use: your router's web page title, your public IP from myip.baldwinsung.com (directly and through any proxy; from 1.1.1.1 if direct is blocked), and the update check against GitHub.\n\n", font: body)
        add("Source code (MIT License)", font: body, link: AppDelegate.repoURL)
        add("\nRequires macOS 13 or later.", font: body)
        AppDelegate.bringToFront()
        NSApp.orderFrontStandardAboutPanel(options: [.credits: credits])
    }

    @objc func openGitHub() {
        if let url = URL(string: "https://github.com/baldwinsung") { NSWorkspace.shared.open(url) }
    }

    @objc func checkForUpdates() {
        if let rel = pendingRelease { offerUpdate(rel) } else { runUpdateCheck(quiet: false) }
    }

    func runUpdateCheck(quiet: Bool) {
        if !quiet { updateTitle = "Checking for Updates…" }
        Updater.latest { [weak self] result in
            DispatchQueue.main.async {
                guard let self = self else { return }
                switch result {
                case .success(let rel) where rel.build > Updater.currentBuild:
                    self.pendingRelease = rel
                    self.updateTitle = "⬆︎ Update to \(rel.displayVersion)…"
                    if !quiet { self.offerUpdate(rel) }
                case .success:
                    self.updateTitle = "Check for Updates…"
                    if !quiet { self.showAlert("You're up to date", message: "MacSecMenuBar \(Updater.currentDisplayVersion) is the latest version.") }
                case .failure(let err):
                    self.updateTitle = "Check for Updates…"
                    if !quiet { self.showAlert("Update check failed", message: err.localizedDescription) }
                }
            }
        }
    }

    func offerUpdate(_ rel: Updater.Release) {
        AppDelegate.bringToFront()
        let alert = NSAlert()
        alert.window.level = .floating
        alert.messageText = "MacSecMenuBar \(rel.displayVersion) is available"
        alert.informativeText = "You have \(Updater.currentDisplayVersion).\n\n\(rel.notes)\n\nInstalling quits the app, replaces it in /Applications and reopens it."
        alert.addButton(withTitle: "Install & Relaunch")
        alert.addButton(withTitle: "Release Notes")
        alert.addButton(withTitle: "Later")
        switch alert.runModal() {
        case .alertFirstButtonReturn:
            updateTitle = "Downloading \(rel.displayVersion)…"
            Updater.install(rel) { [weak self] err in
                guard let err = err else { return }
                DispatchQueue.main.async {
                    self?.updateTitle = "⬆︎ Update to \(rel.displayVersion)…"
                    self?.showAlert("Update failed", message: err.localizedDescription)
                }
            }
        case .alertSecondButtonReturn:
            NSWorkspace.shared.open(rel.pageURL)
        default:
            break
        }
    }

    func showAlert(_ title: String, message: String) {
        AppDelegate.bringToFront()
        let alert = NSAlert()
        alert.window.level = .floating
        alert.messageText = title
        alert.informativeText = message
        alert.runModal()
    }

    /// A menu bar (accessory) app isn't active, so its windows can open behind others.
    static func bringToFront() {
        if #available(macOS 14.0, *) {
            NSApp.activate()
        } else {
            NSApp.activate(ignoringOtherApps: true)
        }
    }
}
