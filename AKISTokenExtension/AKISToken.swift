// AKISToken.swift
// CryptoTokenKit token representing an AKIS smart card
//
// Reads certificates from the card via PKCS#11, populates keychainContents
// so that macOS Keychain, Cisco Secure Client, and Safari can see the certificates.

import Foundation
import CryptoTokenKit
import OSLog
import Security

class AKISToken: TKSmartCardToken, TKTokenDelegate {

    private let logger = Logger(subsystem: "com.mabocoglu.akis.token", category: "Token")

    /// Maps key objectID (String) → CKA_ID (Data) for PKCS#11 signing
    var objectIDToKeyID: [String: Data] = [:]

    /// Tracks the public-key type so sessions only advertise valid algorithms.
    var objectIDIsRSA: [String: Bool] = [:]

    // MARK: - Initialization

    init(smartCard: TKSmartCard, AID: Data?, tokenDriver: TKSmartCardTokenDriver) throws {
        // Generate a unique instance ID from token serial
        let bridge = AKISPKCS11Bridge.sharedInstance()
        let instanceID: String

        // Initialize PKCS#11 early to get serial
        if !bridge.isInitialized {
            try? bridge.initializeBridge()
        }

        if let serial = bridge.tokenSerial, !serial.isEmpty {
            instanceID = "akis-\(serial)"
        } else {
            instanceID = "akis-\(UUID().uuidString)"
        }

        logger.info("Initializing AKISToken instanceID=\(instanceID)")

        // Call designated initializer — use lowercase aid: label
        super.init(smartCard: smartCard, aid: AID, instanceID: instanceID, tokenDriver: tokenDriver)

        // Set ourselves as token delegate
        self.delegate = self

        // Populate keychain contents via PKCS#11
        populateKeychainContents()
    }

    // MARK: - TKTokenDelegate

    func createSession(_ token: TKToken) throws -> TKTokenSession {
        logger.info("Creating new AKISTokenSession")
        return AKISTokenSession(token: self)
    }

    // MARK: - Keychain Population

    private func populateKeychainContents() {
        let bridge = AKISPKCS11Bridge.sharedInstance()

        // Ensure PKCS#11 is initialized
        if !bridge.isInitialized {
            do {
                try bridge.initializeBridge()
            } catch {
                logger.error("PKCS#11 init failed: \(error.localizedDescription)")
                return
            }
        }

        // Open session
        if !bridge.isSessionOpen {
            do {
                try bridge.openBridgeSession()
            } catch {
                logger.error("PKCS#11 session failed: \(error.localizedDescription)")
                return
            }
        }

        // Discover certificates
        var certError: NSError?
        let certs = bridge.findCertificatesWithError(&certError)
        if certs.isEmpty {
            logger.warning("No certificates found on token")
            return
        }
        logger.info("Found \(certs.count) certificate(s)")

        // Discover private keys
        var keyError: NSError?
        let keys = bridge.findPrivateKeysWithError(&keyError)
        logger.info("Found \(keys.count) private key(s)")

        // Build keychain items array
        var keychainItems: [TKTokenKeychainItem] = []

        for certInfo in certs {
            guard let secCert = SecCertificateCreateWithData(nil, certInfo.certData as CFData) else {
                logger.warning("Cannot parse certificate: \(certInfo.label)")
                continue
            }

            // Object IDs — use hex string of CKA_ID
            let idHex = certInfo.certID.map { String(format: "%02x", $0) }.joined()
            let certObjID = idHex as NSString       // cert object ID
            let keyObjID = "key-\(idHex)" as NSString  // key object ID

            logger.info("Adding cert: \(certInfo.label) id=\(idHex)")

            // Create certificate keychain item
            guard let keychainCert = TKTokenKeychainCertificate(certificate: secCert, objectID: certObjID) else {
                logger.warning("Failed to create keychain certificate item")
                continue
            }
            keychainCert.label = certInfo.label
            keychainItems.append(keychainCert)

            // Create key keychain item
            guard let keychainKey = TKTokenKeychainKey(certificate: secCert, objectID: keyObjID) else {
                logger.warning("Failed to create keychain key item")
                continue
            }
            keychainKey.label = certInfo.label
            keychainKey.canSign = true
            keychainKey.isSuitableForLogin = false

            // Check matching private key attributes
            if let matchKey = keys.first(where: { $0.keyID == certInfo.certID }) {
                keychainKey.canSign = matchKey.canSign
                keychainKey.canDecrypt = matchKey.canDecrypt
                logger.info("Matched private key: type=\(matchKey.keyType) sign=\(matchKey.canSign) decrypt=\(matchKey.canDecrypt)")
            }

            // Set constraint — require PIN for all sign operations
            keychainKey.constraints = [
                NSNumber(value: TKTokenOperation.signData.rawValue): "PIN" as Any
            ]

            keychainItems.append(keychainKey)

            // Store objectID → PKCS#11 key ID mapping
            objectIDToKeyID[keyObjID as String] = certInfo.certID
            objectIDIsRSA[keyObjID as String] = certificateUsesRSA(secCert)
        }

        // Fill keychain contents with all items
        keychainContents?.fill(with: keychainItems)
        logger.info("keychainContents populated with \(keychainItems.count) items")
    }

    private func certificateUsesRSA(_ certificate: SecCertificate) -> Bool {
        guard let publicKey = SecCertificateCopyKey(certificate),
              let attributes = SecKeyCopyAttributes(publicKey) as? [CFString: Any],
              let keyType = attributes[kSecAttrKeyType] as? String else {
            return false
        }
        return keyType == (kSecAttrKeyTypeRSA as String)
    }
}
