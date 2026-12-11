// MacSecMenuBar
// Created with assistance from Claude (https://claude.ai) by Anthropic.
// MIT License — see LICENSE file for details.

import Cocoa

/// The "Run Security Check" window: a monospaced report, Copy and Run Again.
final class ReportWindowController: NSWindowController {
    private let textView = NSTextView()
    private let statusLabel = NSTextField(labelWithString: "")
    private let runButton = NSButton(title: "Run Again", target: nil, action: nil)
    private let copyButton = NSButton(title: "Copy Report", target: nil, action: nil)
    private let sharingButton = NSButton(title: "Sharing Settings…", target: nil, action: nil)
    private var report: Report?
    var onFinished: ((Report) -> Void)?

    convenience init() {
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 780, height: 620),
                              styleMask: [.titled, .closable, .resizable, .miniaturizable],
                              backing: .buffered, defer: false)
        window.title = "Mac Security Check"
        window.isReleasedWhenClosed = false
        window.center()
        self.init(window: window)
        buildUI()
    }

    private func buildUI() {
        guard let content = window?.contentView else { return }
        let scroll = NSScrollView()
        scroll.hasVerticalScroller = true
        scroll.translatesAutoresizingMaskIntoConstraints = false
        textView.isEditable = false
        textView.font = NSFont.monospacedSystemFont(ofSize: 12, weight: .regular)
        textView.textContainerInset = NSSize(width: 8, height: 8)
        textView.autoresizingMask = [.width]
        textView.isVerticallyResizable = true
        textView.textContainer?.widthTracksTextView = true
        scroll.documentView = textView

        runButton.target = self
        runButton.action = #selector(runAgain)
        copyButton.target = self
        copyButton.action = #selector(copyReport)
        sharingButton.target = self
        sharingButton.action = #selector(openSharing)

        let buttons = NSStackView(views: [statusLabel, NSView(), sharingButton, copyButton, runButton])
        buttons.orientation = .horizontal
        buttons.translatesAutoresizingMaskIntoConstraints = false
        content.addSubview(scroll)
        content.addSubview(buttons)
        NSLayoutConstraint.activate([
            scroll.topAnchor.constraint(equalTo: content.topAnchor),
            scroll.leadingAnchor.constraint(equalTo: content.leadingAnchor),
            scroll.trailingAnchor.constraint(equalTo: content.trailingAnchor),
            scroll.bottomAnchor.constraint(equalTo: buttons.topAnchor, constant: -8),
            buttons.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 12),
            buttons.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -12),
            buttons.bottomAnchor.constraint(equalTo: content.bottomAnchor, constant: -10),
        ])
    }

    func showAndRun() {
        AppDelegate.bringToFront()
        showWindow(nil)
        window?.makeKeyAndOrderFront(nil)
        runAgain()
    }

    @objc func runAgain() {
        runButton.isEnabled = false
        copyButton.isEnabled = false
        statusLabel.stringValue = "Checking… (up to ~20 s)"
        textView.string = ""
        DispatchQueue.global(qos: .userInitiated).async {
            let r = Security.run()
            DispatchQueue.main.async {
                self.report = r
                self.textView.string = r.text
                self.statusLabel.stringValue = r.summary
                self.runButton.isEnabled = true
                self.copyButton.isEnabled = true
                self.onFinished?(r)
            }
        }
    }

    @objc func copyReport() {
        guard let r = report else { return }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(r.text, forType: .string)
        statusLabel.stringValue = "Copied to clipboard"
    }

    @objc func openSharing() {
        if let url = URL(string: "x-apple.systempreferences:com.apple.Sharing-Settings.extension") {
            NSWorkspace.shared.open(url)
        }
    }
}
