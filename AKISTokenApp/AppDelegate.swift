//
//  AppDelegate.swift
//  AKISTokenApp
//
//  Host application delegate for AKIS Token Extension
//

import Cocoa
import OSLog

class AppDelegate: NSObject, NSApplicationDelegate {

    private var window: NSWindow!
    private let logger = Logger(subsystem: "com.tubitak.akis.token.app", category: "App")

    func applicationDidFinishLaunching(_ notification: Notification) {
        logger.info("AKIS Token App launched")
        configureApplicationMenu()

        // Create main window
        let contentRect = NSRect(x: 0, y: 0, width: 540, height: 370)
        window = NSWindow(
            contentRect: contentRect,
            styleMask: [.titled, .closable, .miniaturizable],
            backing: .buffered,
            defer: false
        )

        window.title = "AKIS Smart Card"
        window.center()

        // Create main view
        let mainView = MainView(frame: contentRect)
        window.contentView = mainView

        window.makeKeyAndOrderFront(nil)

        NSApp.activate(ignoringOtherApps: true)
    }

    private func configureApplicationMenu() {
        let mainMenu = NSMenu()
        let applicationMenuItem = NSMenuItem()
        let applicationMenu = NSMenu(title: "AKIS Smart Card")

        let aboutItem = NSMenuItem(title: "AKIS Smart Card Hakkında", action: #selector(showAboutPanel), keyEquivalent: "")
        aboutItem.target = self
        applicationMenu.addItem(aboutItem)
        applicationMenu.addItem(.separator())
        applicationMenu.addItem(withTitle: "AKIS Smart Card'ı Gizle", action: #selector(NSApplication.hide(_:)), keyEquivalent: "h")
        applicationMenu.addItem(withTitle: "Diğerlerini Gizle", action: #selector(NSApplication.hideOtherApplications(_:)), keyEquivalent: "h").keyEquivalentModifierMask = [.command, .option]
        applicationMenu.addItem(withTitle: "Tümünü Göster", action: #selector(NSApplication.unhideAllApplications(_:)), keyEquivalent: "")
        applicationMenu.addItem(.separator())
        applicationMenu.addItem(withTitle: "AKIS Smart Card'dan Çık", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")

        applicationMenuItem.submenu = applicationMenu
        mainMenu.addItem(applicationMenuItem)
        NSApp.mainMenu = mainMenu
    }

    @objc private func showAboutPanel() {
        let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "1.0"
        let credits = NSMutableAttributedString(string: "Apple CryptoTokenKit sürücüsü\nAKIS akıllı kartlarını macOS ile kullanır.\n\nCisco Secure Client ile sertifika tabanlı\nVPN kimlik doğrulamasını destekler.\n\nGeliştirici\nAbdulhamit Maboçoğlu\n\nGNU General Public License v3.0")
        let paragraphStyle = NSMutableParagraphStyle()
        paragraphStyle.alignment = .center
        paragraphStyle.lineSpacing = 3
        credits.addAttribute(.paragraphStyle, value: paragraphStyle, range: NSRange(location: 0, length: credits.length))
        credits.addAttribute(.font, value: NSFont.systemFont(ofSize: 12), range: NSRange(location: 0, length: credits.length))

        NSApp.orderFrontStandardAboutPanel(options: [
            .applicationName: "AKIS Smart Card",
            .applicationVersion: version,
            .applicationIcon: NSApp.applicationIconImage ?? NSImage(),
            .credits: credits
        ])
        NSApp.activate(ignoringOtherApps: true)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        return true
    }
}
