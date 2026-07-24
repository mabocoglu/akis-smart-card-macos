//
//  MainView.swift
//  AKISTokenApp
//
//  Host application UI — shows token status, extension registration, and certificate info.
//

import Cocoa
import Darwin
import OSLog
import CryptoTokenKit
import Security

class MainView: NSView {

    private let logger = Logger(subsystem: "com.mabocoglu.akis.token.AKISTokenApp", category: "MainView")
    private var statusLabel: NSTextField!
    private var detailLabel: NSTextField!
    private var actionButton: NSButton!
    private var cardButton: NSButton!
    private var certButton: NSButton!
    private var logButton: NSButton!
    private var smartCardIcon: SmartCardIconView!
    private let extensionIdentifier = "com.mabocoglu.akis.token.AKISTokenApp.AKISToken"
    private let tokenWatcher = TKTokenWatcher()
    private var isRefreshingCardDetails = false
    private var observedTokenIDs: Set<String>?
    private var tokenPollingTimer: Timer?

    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        setupUI()
    }

    required init?(coder: NSCoder) {
        super.init(coder: coder)
        setupUI()
    }

    deinit {
        tokenPollingTimer?.invalidate()
    }

    private func setupUI() {
        wantsLayer = true

        smartCardIcon = SmartCardIconView(frame: NSRect(x: 220, y: 278, width: 100, height: 64))
        addSubview(smartCardIcon)

        let titleLabel = NSTextField(frame: NSRect(x: 90, y: 240, width: 360, height: 28))
        titleLabel.stringValue = "AKIS Smart Card"
        titleLabel.isEditable = false
        titleLabel.isBordered = false
        titleLabel.backgroundColor = .clear
        titleLabel.alignment = .center
        titleLabel.font = NSFont.systemFont(ofSize: 20, weight: .semibold)
        addSubview(titleLabel)

        statusLabel = NSTextField(frame: NSRect(x: 20, y: 210, width: 500, height: 20))
        statusLabel.stringValue = "AKIS kartı aranıyor..."
        statusLabel.isEditable = false
        statusLabel.isBordered = false
        statusLabel.backgroundColor = .clear
        statusLabel.alignment = .center
        statusLabel.font = NSFont.systemFont(ofSize: 13)
        statusLabel.textColor = .secondaryLabelColor
        addSubview(statusLabel)

        detailLabel = NSTextField(frame: NSRect(x: 42, y: 97, width: 456, height: 100))
        detailLabel.stringValue = "Kart algılandığında seri numarası, okuyucu ve sertifika bilgisi burada gösterilir."
        detailLabel.isEditable = false
        detailLabel.isBordered = false
        detailLabel.backgroundColor = .clear
        detailLabel.alignment = .left
        detailLabel.font = NSFont.monospacedSystemFont(ofSize: 11, weight: .regular)
        detailLabel.textColor = .tertiaryLabelColor
        detailLabel.maximumNumberOfLines = 6
        addSubview(detailLabel)

        cardButton = NSButton(frame: NSRect(x: 20, y: 42, width: 145, height: 32))
        cardButton.title = "Kart Bilgilerini Yenile"
        cardButton.bezelStyle = .rounded
        cardButton.target = self
        cardButton.action = #selector(refreshCardDetails)
        addSubview(cardButton)

        actionButton = NSButton(frame: NSRect(x: 175, y: 42, width: 120, height: 32))
        actionButton.title = "Sürücüyü Doğrula"
        actionButton.bezelStyle = .rounded
        actionButton.target = self
        actionButton.action = #selector(checkExtension)
        addSubview(actionButton)

        certButton = NSButton(frame: NSRect(x: 305, y: 42, width: 135, height: 32))
        certButton.title = "PKCS#11 Kontrolü"
        certButton.bezelStyle = .rounded
        certButton.target = self
        certButton.action = #selector(checkPKCS11)
        addSubview(certButton)

        logButton = NSButton(frame: NSRect(x: 450, y: 42, width: 70, height: 32))
        logButton.title = "Günlükler"
        logButton.bezelStyle = .rounded
        logButton.target = self
        logButton.action = #selector(viewLog)
        addSubview(logButton)

        DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) { [weak self] in
            self?.observeTokens()
        }
    }

    private func observeTokens() {
        tokenWatcher.setInsertionHandler { [weak self] _ in
            DispatchQueue.main.async {
                self?.refreshForTokenChanges()
            }
        }

        refreshForTokenChanges()
        tokenPollingTimer = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] _ in
            self?.refreshForTokenChanges()
        }
        tokenPollingTimer?.tolerance = 0.5
    }

    private func refreshForTokenChanges() {
        let tokenIDs = Set(tokenWatcher.tokenIDs.filter { $0.hasPrefix("\(extensionIdentifier):") })
        guard observedTokenIDs != tokenIDs else {
            return
        }
        observedTokenIDs = tokenIDs
        refreshCardDetails()
    }

    @objc private func refreshCardDetails() {
        statusLabel.stringValue = "AKIS kartı aranıyor..."
        statusLabel.textColor = .secondaryLabelColor

        let tokenIDs = tokenWatcher.tokenIDs.filter { $0.hasPrefix("\(extensionIdentifier):") }
        guard let tokenID = tokenIDs.first else {
            smartCardIcon.isCardPresent = false
            statusLabel.stringValue = "AKIS kartı bulunamadı"
            statusLabel.textColor = .secondaryLabelColor
            detailLabel.stringValue = "Kartı okuyucuya takın, ardından Kart Bilgilerini Yenile'yi seçin."
            return
        }

        smartCardIcon.isCardPresent = true
        tokenWatcher.addRemovalHandler({ [weak self] _ in
            DispatchQueue.main.async {
                self?.refreshForTokenChanges()
            }
        }, forTokenID: tokenID)

        // TokenWatcher can report the current card more than once while its
        // driver initializes. The PKCS#11 module only accepts one reader
        // session at a time, so coalesce overlapping refreshes.
        guard !isRefreshingCardDetails else {
            return
        }
        isRefreshingCardDetails = true

        let slotName: String
        let driverName: String
        if #available(macOS 12.0, *) {
            let tokenInfo = tokenWatcher.tokenInfo(forTokenID: tokenID)
            slotName = tokenInfo?.slotName ?? "Bilinmiyor"
            driverName = tokenInfo?.driverName ?? "AKIS Token Extension"
        } else {
            slotName = "Bilinmiyor"
            driverName = "AKIS Token Extension"
        }
        let fallbackSerial = serial(from: tokenID)

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let bridge = AKISPKCS11Bridge.sharedInstance()
            do {
                if !bridge.isInitialized {
                    try bridge.initializeBridge()
                }
                if !bridge.isSessionOpen {
                    try bridge.openBridgeSession()
                }

                var certificateError: NSError?
                let certificates = bridge.findCertificatesWithError(&certificateError)
                let certificateNames = certificates.map { certificate in
                    guard let secCertificate = SecCertificateCreateWithData(nil, certificate.certData as CFData),
                          let summary = SecCertificateCopySubjectSummary(secCertificate) as String? else {
                        return certificate.label
                    }
                    return summary
                }
                let label = bridge.tokenLabel?.isEmpty == false ? bridge.tokenLabel! : "AKIS"
                let serial = bridge.tokenSerial?.isEmpty == false ? bridge.tokenSerial! : fallbackSerial
                bridge.closeSession()

                DispatchQueue.main.async {
                    self?.isRefreshingCardDetails = false
                    self?.showCardDetails(label: label,
                                          serial: serial,
                                          slotName: slotName,
                                          driverName: driverName,
                                          certificates: certificateNames,
                                          certificateError: certificateError)
                }
            } catch {
                bridge.closeSession()
                DispatchQueue.main.async {
                    self?.isRefreshingCardDetails = false
                    self?.showCardReadError(error.localizedDescription)
                }
            }
        }
    }

    private func showCardDetails(label: String,
                                 serial: String,
                                 slotName: String,
                                 driverName: String,
                                 certificates: [String],
                                 certificateError: NSError?) {
        statusLabel.stringValue = "Kart hazır"
        statusLabel.textColor = .systemGreen

        var lines = [
            "Kart: \(label)",
            "Seri No: \(serial.uppercased())",
            "Okuyucu: \(slotName)",
            "Sürücü: \(driverName)"
        ]
        if certificates.isEmpty {
            lines.append(certificateError.map { "Sertifika: \($0.localizedDescription)" } ?? "Sertifika: bulunamadı")
        } else {
            lines.append("Sertifika (\(certificates.count)): \(certificates.joined(separator: ", "))")
        }
        detailLabel.stringValue = lines.joined(separator: "\n")
    }

    private func showCardReadError(_ message: String) {
        smartCardIcon.isCardPresent = false
        statusLabel.stringValue = "Kart bilgileri okunamadı"
        statusLabel.textColor = .systemRed
        detailLabel.stringValue = message
        logger.error("Card details could not be read: \(message, privacy: .public)")
    }

    private func serial(from tokenID: String) -> String {
        guard let separator = tokenID.lastIndex(of: ":") else {
            return tokenID
        }
        let instanceID = tokenID[tokenID.index(after: separator)...]
        return instanceID.replacingOccurrences(of: "akis-", with: "")
    }

    @objc private func checkExtension() {
        statusLabel.stringValue = "Checking token driver..."
        statusLabel.textColor = .secondaryLabelColor
        detailLabel.stringValue = ""

        // A sandboxed host app cannot reliably query PlugInKit's global
        // registry. Validate the signed driver's declared extension point
        // instead; build-local.sh performs the actual PlugInKit registration.
        guard let extensionURL = tokenExtensionURL,
              let extensionBundle = Bundle(url: extensionURL),
              let extensionInfo = extensionBundle.object(forInfoDictionaryKey: "NSExtension") as? [String: Any],
              extensionInfo["NSExtensionPointIdentifier"] as? String == "com.apple.ctk-tokens",
              let attributes = extensionInfo["NSExtensionAttributes"] as? [String: Any],
              attributes["com.apple.ctk.class-id"] as? String == extensionIdentifier else {
            statusLabel.stringValue = "Token sürücüsü geçersiz"
            statusLabel.textColor = .systemRed
            detailLabel.stringValue = "Rebuild and register the app with build-local.sh."
            return
        }

        statusLabel.stringValue = "Token sürücüsü hazır"
        statusLabel.textColor = .systemGreen
        detailLabel.stringValue = "The signed CryptoTokenKit driver is packaged.\nRemove and reinsert the AKIS card to activate it."
    }

    @objc private func checkPKCS11() {
        statusLabel.stringValue = "Checking bundled PKCS#11 library..."
        statusLabel.textColor = .secondaryLabelColor

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let libraryURL = self?.pkcs11LibraryURL else {
                DispatchQueue.main.async {
                    self?.statusLabel.stringValue = "✗ Bundled PKCS#11 library missing"
                    self?.statusLabel.textColor = .systemRed
                    self?.detailLabel.stringValue = "Rebuild the app with build-local.sh."
                }
                return
            }

            guard FileManager.default.fileExists(atPath: libraryURL.path) else {
                DispatchQueue.main.async {
                    self?.statusLabel.stringValue = "✗ Bundled PKCS#11 library missing"
                    self?.statusLabel.textColor = .systemRed
                    self?.detailLabel.stringValue = libraryURL.path
                }
                return
            }

            guard let handle = dlopen(libraryURL.path, RTLD_NOW | RTLD_LOCAL) else {
                let message = dlerror().map { String(cString: $0) } ?? "Unknown loader error"
                DispatchQueue.main.async {
                    self?.statusLabel.stringValue = "✗ PKCS#11 library could not load"
                    self?.statusLabel.textColor = .systemRed
                    self?.detailLabel.stringValue = message
                }
                return
            }

            dlclose(handle)
            DispatchQueue.main.async {
                self?.statusLabel.stringValue = "✓ Bundled PKCS#11 library loaded"
                self?.statusLabel.textColor = .systemGreen
                self?.detailLabel.stringValue = "libakisp11.dylib is signed inside the token extension.\nInsert the AKIS card to enumerate certificates."
            }
        }
    }

    private var pkcs11LibraryURL: URL? {
        tokenExtensionURL?
            .appendingPathComponent("Contents/Frameworks/libakisp11.dylib")
    }

    private var tokenExtensionURL: URL? {
        Bundle.main.builtInPlugInsURL?.appendingPathComponent("AKISToken.appex")
    }

    @objc private func viewLog() {
        // Open Console.app with a filter
        let task = Process()
        task.executableURL = URL(fileURLWithPath: "/usr/bin/open")
        task.arguments = ["-a", "Console"]
        try? task.run()

        let alert = NSAlert()
        alert.messageText = "Log İzleme"
        alert.informativeText = """
        Console.app açıldı. Arama kutusuna yazın:
        
        • subsystem:com.mabocoglu.akis.token
        • veya: AKIS
        
        Sonra AKIS kartınızı takın ve logları izleyin.
        """
        alert.alertStyle = .informational
        alert.addButton(withTitle: "Tamam")
        alert.runModal()
    }
}

private final class SmartCardIconView: NSView {
    var isCardPresent = false {
        didSet {
            needsDisplay = true
        }
    }

    override func draw(_ dirtyRect: NSRect) {
        super.draw(dirtyRect)

        let cardRect = bounds.insetBy(dx: 3, dy: 4)
        let cardPath = NSBezierPath(roundedRect: cardRect, xRadius: 12, yRadius: 12)
        let cardColors: [NSColor] = isCardPresent
            ? [NSColor(calibratedRed: 0.08, green: 0.42, blue: 0.82, alpha: 1), NSColor(calibratedRed: 0.13, green: 0.67, blue: 0.73, alpha: 1)]
            : [NSColor.tertiaryLabelColor.withAlphaComponent(0.55), NSColor.secondaryLabelColor.withAlphaComponent(0.55)]
        NSGradient(colors: cardColors)?.draw(in: cardPath, angle: -25)

        NSColor.white.withAlphaComponent(0.35).setStroke()
        cardPath.lineWidth = 1
        cardPath.stroke()

        let chipRect = NSRect(x: cardRect.minX + 17, y: cardRect.midY - 15, width: 28, height: 30)
        let chipPath = NSBezierPath(roundedRect: chipRect, xRadius: 5, yRadius: 5)
        NSColor(calibratedRed: 0.94, green: 0.72, blue: 0.25, alpha: 1).setFill()
        chipPath.fill()
        NSColor(calibratedRed: 0.55, green: 0.36, blue: 0.08, alpha: 0.75).setStroke()
        chipPath.lineWidth = 1
        chipPath.stroke()

        for offset in [9.0, 18.0] {
            let line = NSBezierPath()
            line.move(to: NSPoint(x: chipRect.minX + offset, y: chipRect.minY + 3))
            line.line(to: NSPoint(x: chipRect.minX + offset, y: chipRect.maxY - 3))
            line.move(to: NSPoint(x: chipRect.minX + 3, y: chipRect.minY + offset))
            line.line(to: NSPoint(x: chipRect.maxX - 3, y: chipRect.minY + offset))
            NSColor(calibratedRed: 0.55, green: 0.36, blue: 0.08, alpha: 0.55).setStroke()
            line.lineWidth = 0.8
            line.stroke()
        }

        let signalPath = NSBezierPath()
        signalPath.move(to: NSPoint(x: cardRect.maxX - 27, y: cardRect.midY + 11))
        signalPath.curve(to: NSPoint(x: cardRect.maxX - 14, y: cardRect.midY), controlPoint1: NSPoint(x: cardRect.maxX - 18, y: cardRect.midY + 9), controlPoint2: NSPoint(x: cardRect.maxX - 15, y: cardRect.midY + 4))
        signalPath.curve(to: NSPoint(x: cardRect.maxX - 27, y: cardRect.midY - 11), controlPoint1: NSPoint(x: cardRect.maxX - 15, y: cardRect.midY - 4), controlPoint2: NSPoint(x: cardRect.maxX - 18, y: cardRect.midY - 9))
        NSColor.white.withAlphaComponent(0.85).setStroke()
        signalPath.lineWidth = 2
        signalPath.lineCapStyle = .round
        signalPath.stroke()
    }
}
