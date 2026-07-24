// AKISTokenSession.swift
// CryptoTokenKit session for AKIS smart card operations
//
// Implements TKTokenSessionDelegate:
//   - beginAuthForOperation   → returns AKISPINAuthOperation (password-based)
//   - signData                → signs hash via PKCS#11 C_Sign (CKM_ECDSA)
//   - supportsOperation       → reports supported algorithms

import Foundation
import CryptoTokenKit
import OSLog
import Security

class AKISTokenSession: TKSmartCardTokenSession, TKTokenSessionDelegate {

    private let logger = Logger(subsystem: "com.mabocoglu.akis.token", category: "Session")
    fileprivate var isAuthenticated = false

    // MARK: - Initialization

    override init(token: TKToken) {
        super.init(token: token)
        self.delegate = self
        logger.info("AKISTokenSession initialized")
    }

    // MARK: - TKTokenSessionDelegate — Authentication

    func tokenSession(
        _ session: TKTokenSession,
        beginAuthFor operation: TKTokenOperation,
        constraint: Any
    ) throws -> TKTokenAuthOperation {
        logger.info("beginAuthFor operation=\(operation.rawValue)")

        // Return our custom password auth operation.
        // macOS will show the PIN dialog and set the `password` property,
        // then call `finish()` which we override to do PKCS#11 C_Login.
        return AKISPINAuthOperation(session: self)
    }

    // MARK: - TKTokenSessionDelegate — Algorithm Support

    func tokenSession(
        _ session: TKTokenSession,
        supports operation: TKTokenOperation,
        keyObjectID: TKToken.ObjectID,
        algorithm: TKTokenKeyAlgorithm
    ) -> Bool {
        guard let akisToken = self.token as? AKISToken,
              let keyID = keyObjectID as? String,
              let isRSA = akisToken.objectIDIsRSA[keyID] else {
            return false
        }

        switch operation {
        case .signData:
            if !isRSA && (algorithm.isAlgorithm(.ecdsaSignatureDigestX962SHA384)
                || algorithm.isAlgorithm(.ecdsaSignatureDigestX962SHA256)
                || algorithm.isAlgorithm(.ecdsaSignatureDigestX962SHA512)
                || algorithm.isAlgorithm(.ecdsaSignatureDigestX962SHA1)
                || algorithm.isAlgorithm(.ecdsaSignatureDigestX962)) {
                return true
            }
            if isRSA && (algorithm.isAlgorithm(.rsaSignatureDigestPKCS1v15SHA256)
                || algorithm.isAlgorithm(.rsaSignatureDigestPKCS1v15SHA384)
                || algorithm.isAlgorithm(.rsaSignatureDigestPKCS1v15SHA512)
                || algorithm.isAlgorithm(.rsaSignatureDigestPKCS1v15SHA1)) {
                return true
            }
            return false
        case .decryptData:
            return false
        default:
            return false
        }
    }

    // MARK: - TKTokenSessionDelegate — Signing

    func tokenSession(
        _ session: TKTokenSession,
        sign dataToSign: Data,
        keyObjectID: TKToken.ObjectID,
        algorithm: TKTokenKeyAlgorithm
    ) throws -> Data {
        let keyStr = keyObjectID as? String ?? "?"
        logger.info("sign: key=\(keyStr) dataSize=\(dataToSign.count)")

        let bridge = AKISPKCS11Bridge.sharedInstance()

        // Get PKCS#11 key ID from token mapping
        guard let akisToken = self.token as? AKISToken,
              let keyIDStr = keyObjectID as? String,
              let keyID = akisToken.objectIDToKeyID[keyIDStr] else {
            logger.error("Key ID mapping not found")
            throw NSError(domain: TKErrorDomain, code: TKError.Code.objectNotFound.rawValue)
        }

        // Check login
        if !isAuthenticated || !bridge.isLoggedIn {
            logger.error("Not logged in — PIN required")
            throw NSError(domain: TKErrorDomain, code: TKError.Code.authenticationNeeded.rawValue)
        }

        // Cisco reuses its CryptoTokenKit session after disconnecting. Do not
        // let its next connection reuse this card authentication.
        defer {
            isAuthenticated = false
            bridge.logout()
        }

        let isRSA = akisToken.objectIDIsRSA[keyIDStr] == true
        let signatureInput = try isRSA ? rsaPKCS1DigestInfo(dataToSign, algorithm: algorithm) : dataToSign

        // Sign via PKCS#11
        let rawSig: Data
        do {
            rawSig = try bridge.sign(signatureInput, withKeyID: keyID)
        } catch {
            logger.error("Sign failed: \(error.localizedDescription)")
            throw NSError(domain: TKErrorDomain, code: TKError.Code.corruptedData.rawValue)
        }

        logger.info("Raw signature: \(rawSig.count) bytes")

        // ECDSA: convert raw (r||s) → DER X9.62
        let isECDSA = !isRSA && (algorithm.isAlgorithm(.ecdsaSignatureDigestX962SHA384)
                   || algorithm.isAlgorithm(.ecdsaSignatureDigestX962SHA256)
                   || algorithm.isAlgorithm(.ecdsaSignatureDigestX962SHA512)
                   || algorithm.isAlgorithm(.ecdsaSignatureDigestX962SHA1)
                   || algorithm.isAlgorithm(.ecdsaSignatureDigestX962))

        if isECDSA {
            let derSig = AKISPKCS11Bridge.rawECDSA(toDER: rawSig)
            logger.info("DER signature: \(derSig.count) bytes")
            return derSig
        }

        return rawSig
    }

    private func rsaPKCS1DigestInfo(_ digest: Data, algorithm: TKTokenKeyAlgorithm) throws -> Data {
        let prefix: [UInt8]
        let digestLength: Int

        if algorithm.isAlgorithm(.rsaSignatureDigestPKCS1v15SHA1) {
            prefix = [0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2B, 0x0E, 0x03, 0x02, 0x1A, 0x05, 0x00, 0x04, 0x14]
            digestLength = 20
        } else if algorithm.isAlgorithm(.rsaSignatureDigestPKCS1v15SHA256) {
            prefix = [0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20]
            digestLength = 32
        } else if algorithm.isAlgorithm(.rsaSignatureDigestPKCS1v15SHA384) {
            prefix = [0x30, 0x41, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30]
            digestLength = 48
        } else if algorithm.isAlgorithm(.rsaSignatureDigestPKCS1v15SHA512) {
            prefix = [0x30, 0x51, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40]
            digestLength = 64
        } else {
            throw NSError(domain: TKErrorDomain, code: TKError.Code.notImplemented.rawValue)
        }

        guard digest.count == digestLength else {
            throw NSError(domain: TKErrorDomain, code: TKError.Code.corruptedData.rawValue)
        }
        return Data(prefix) + digest
    }

    // MARK: - TKTokenSessionDelegate — Decryption

    func tokenSession(
        _ session: TKTokenSession,
        decrypt ciphertext: Data,
        keyObjectID: TKToken.ObjectID,
        algorithm: TKTokenKeyAlgorithm
    ) throws -> Data {
        throw NSError(domain: TKErrorDomain, code: TKError.Code.notImplemented.rawValue)
    }
}

// MARK: - Custom PIN Auth Operation

/// Subclass of TKTokenPasswordAuthOperation.
/// macOS sets `password` from the PIN dialog, then calls `finish()`.
/// We override `finish()` to verify the PIN via PKCS#11 C_Login.
class AKISPINAuthOperation: TKTokenPasswordAuthOperation {

    private let logger = Logger(subsystem: "com.mabocoglu.akis.token", category: "PINAuth")
    private weak var session: AKISTokenSession?

    init(session: AKISTokenSession) {
        self.session = session
        super.init()
    }

    required init?(coder: NSCoder) {
        super.init(coder: coder)
    }

    override func finish() throws {
        logger.info("finish() called — verifying PIN via PKCS#11")

        let bridge = AKISPKCS11Bridge.sharedInstance()

        // `password` is set by macOS from the user's PIN dialog input
        guard let pin = self.password, !pin.isEmpty else {
            logger.error("No PIN provided")
            throw NSError(domain: TKErrorDomain,
                         code: TKError.Code.authenticationFailed.rawValue,
                         userInfo: [NSLocalizedDescriptionKey: "PIN not provided"])
        }

        // Ensure PKCS#11 session is open
        if !bridge.isSessionOpen {
            do {
                try bridge.openBridgeSession()
            } catch {
                logger.error("Cannot open session: \(error.localizedDescription)")
                throw NSError(domain: TKErrorDomain,
                             code: TKError.Code.communicationError.rawValue)
            }
        }

        // Login via PKCS#11 C_Login
        do {
            try bridge.login(withPIN: pin)
        } catch {
            logger.error("PIN verification failed: \(error.localizedDescription)")
            throw NSError(domain: TKErrorDomain,
                         code: TKError.Code.authenticationFailed.rawValue,
                         userInfo: [NSLocalizedDescriptionKey: "PIN incorrect"])
        }

        session?.isAuthenticated = true
        logger.info("PIN verified successfully")
    }
}
