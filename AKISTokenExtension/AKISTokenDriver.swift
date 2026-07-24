// AKISTokenDriver.swift
// CryptoTokenKit smart card driver entry point for AKIS tokens
//
// Uses TKSmartCardTokenDriverDelegate pattern.
// The CryptoTokenKit registration has no AID, so the driver verifies the ATR
// before creating an AKIS token.

import Foundation
import CryptoTokenKit
import OSLog

class AKISTokenDriver: TKSmartCardTokenDriver, TKSmartCardTokenDriverDelegate {

    private let logger = Logger(subsystem: "com.mabocoglu.akis.token", category: "Driver")
    private let supportedATRs: Set<Data> = [
        Data(base64Encoded: "O5+XgTH+RYBlVEPTIwIxwHP2IYCBBVI=")!,
        Data(base64Encoded: "O5+XgTH+RYBlVEPTIoIxwHP2IYCBBdM=")!
    ]

    override init() {
        super.init()
        // Set ourselves as the delegate so the system calls our createToken method
        self.delegate = self
        logger.info("AKISTokenDriver initialized")
    }

    // MARK: - TKSmartCardTokenDriverDelegate

    /// Called by CryptoTokenKit for the generic smart-card driver registration.
    func tokenDriver(
        _ driver: TKSmartCardTokenDriver,
        createTokenFor smartCard: TKSmartCard,
        aid AID: Data?
    ) throws -> TKSmartCardToken {
        guard let atr = smartCard.slot.atr?.bytes, supportedATRs.contains(atr) else {
            logger.debug("Ignoring non-AKIS smart card")
            throw NSError(domain: TKErrorDomain, code: TKError.Code.objectNotFound.rawValue)
        }

        logger.info("createTokenForSmartCard called — AKIS ATR matched")

        logger.info("Card ATR: \(atr.map { String(format: "%02X", $0) }.joined())")

        // Create and return the token
        let token = try AKISToken(smartCard: smartCard, AID: AID, tokenDriver: self)
        logger.info("AKISToken created successfully")
        return token
    }
}
