import Foundation
import CryptoTokenKit
import OSLog
import Security

// MARK: - AKIS Card Driver

/// AKIS Smart Card Driver - wraps TKSmartCard for AKIS-specific operations
class AKISCardDriver {
    
    // MARK: - Properties
    
    private let smartCard: TKSmartCard
    private let logger = Logger(subsystem: "com.mabocoglu.akis.token", category: "CardDriver")
    private var isConnected: Bool = false
    private var isAuthenticated: Bool = false
    
    // Known AKIS File IDs for V2.5
    private let knownFileIDs: [UInt16] = [
        0x3F00, // MF
        0x2F00, // EF_DIR
        0x5000, // DF_SIGNATURE
        0x6000, // DF_ENCRYPTION
        0x5A00, // Alternate for signature
        0x6A00, // Alternate for encryption
        0x0001, // PrKDF
        0x0002, // PuKDF
        0x0003, // CDF
        0x0101, // Certificate file
        0x0102, // Another certificate
        0x0100, // Container
    ]
    
    // MARK: - Initialization
    
    init(smartCard: TKSmartCard) {
        self.smartCard = smartCard
    }
    
    deinit {
        disconnect()
    }
    
    // MARK: - Connection
    
    func connect() throws {
        logger.info("Connecting to AKIS smart card...")
        
        let semaphore = DispatchSemaphore(value: 0)
        var sessionStarted = false
        
        smartCard.beginSession() { success, error in
            sessionStarted = success
            semaphore.signal()
        }
        
        semaphore.wait()
        
        guard sessionStarted else {
            throw AKISError.connectionFailed
        }
        
        isConnected = true
        logger.info("Connected to smart card successfully")
    }
    
    func disconnect() {
        if isConnected {
            smartCard.endSession()
            isConnected = false
            isAuthenticated = false
            logger.info("Disconnected from smart card")
        }
    }
    
    // MARK: - APDU Transmission
    
    func transmit(_ apdu: Data) throws -> Data {
        guard isConnected else {
            throw AKISError.sessionNotOpen
        }
        
        logger.debug("APDU: \(apdu.hexString)")
        
        var responseData: Data?
        var transmitError: Error?
        let semaphore = DispatchSemaphore(value: 0)
        
        smartCard.transmit(apdu) { response, error in
            if let error = error {
                transmitError = error
            } else if let response = response {
                responseData = response
            }
            semaphore.signal()
        }
        
        let result = semaphore.wait(timeout: .now() + 30)
        
        if result == .timedOut {
            throw AKISError.transmissionFailed("Timeout")
        }
        
        if let error = transmitError {
            throw AKISError.transmissionFailed(error.localizedDescription)
        }
        
        guard let response = responseData else {
            throw AKISError.noResponse
        }
        
        logger.debug("Response: \(response.hexString)")
        
        let (data, sw) = AKISAPDUCommands.parseResponse(response)
        
        if let error = AKISError.fromStatusWord(sw) {
            logger.error("Status: \(String(format: "0x%04X", sw))")
            throw error
        }
        
        return data
    }
    
    // MARK: - File Operations
    
    func selectFile(fid: UInt16) throws -> Data {
        let apdu = AKISAPDUCommands.selectFile(fid: fid)
        return try transmit(apdu)
    }
    
    func selectMF() throws -> Data {
        return try selectFile(fid: AKISConstants.MF)
    }
    
    func readBinary(offset: UInt16 = 0, length: UInt8 = 0xFF) throws -> Data {
        let apdu = AKISAPDUCommands.readBinary(offset: offset, length: length)
        return try transmit(apdu)
    }
    
    // MARK: - PIN Operations
    
    func verifyPIN(_ pin: String) throws {
        guard pin.count >= 4 && pin.count <= 12 else {
            throw AKISError.invalidData
        }
        
        let apdu = AKISAPDUCommands.verifyPIN(pin)
        _ = try transmit(apdu)
        
        isAuthenticated = true
        logger.info("PIN verified")
    }
    
    // MARK: - Cryptographic Operations
    
    func sign(data: Data) throws -> Data {
        guard isAuthenticated else {
            throw AKISError.securityNotSatisfied
        }
        
        let initApdu = AKISAPDUCommands.signInit()
        _ = try transmit(initApdu)
        
        let signApdu = AKISAPDUCommands.signComplete(hash: data)
        return try transmit(signApdu)
    }
    
    func decrypt(data: Data) throws -> Data {
        guard isAuthenticated else {
            throw AKISError.securityNotSatisfied
        }
        
        let initApdu = AKISAPDUCommands.decipherInit()
        _ = try transmit(initApdu)
        
        let decryptApdu = AKISAPDUCommands.decipherComplete(encryptedData: data)
        return try transmit(decryptApdu)
    }
    
    // MARK: - Certificate Discovery
    
    /// Discover and read all certificates from the card
    func getAllCertificates() throws -> [Data] {
        logger.info("Starting certificate discovery...")
        
        var allCerts: [Data] = []
        
        // Try to select MF first
        do {
            _ = try selectMF()
            logger.debug("MF selected")
        } catch {
            logger.warning("Could not select MF: \(error.localizedDescription)")
            return allCerts
        }
        
        // Try EF_DIR to get file list
        let dirEntries = try readDirectory()
        logger.info("Found \(dirEntries.count) entries in EF_DIR")
        
        for entry in dirEntries {
            logger.debug("Entry: FID=0x\(String(format: "%04X", entry.fid)), size=\(entry.size)")
            
            // Try to read each file as a certificate
            do {
                _ = try selectFile(fid: entry.fid)
                let data = try readBinary(offset: 0, length: 0xFF)
                
                if isCertificate(data) {
                    logger.info("Found certificate at FID 0x\(String(format: "%04X", entry.fid)), size: \(data.count)")
                    allCerts.append(data)
                }
            } catch {
                logger.debug("Could not read FID 0x\(String(format: "%04X", entry.fid)): \(error.localizedDescription)")
            }
        }
        
        // If no certs found, try known certificate file IDs
        if allCerts.isEmpty {
            logger.info("Trying known certificate file IDs...")
            allCerts = try readKnownCertificateFiles()
        }
        
        logger.info("Total certificates found: \(allCerts.count)")
        return allCerts
    }
    
    /// Read EF_DIR to get list of files
    private func readDirectory() throws -> [(fid: UInt16, size: Int)] {
        var entries: [(UInt16, Int)] = []
        
        // Try to select EF_DIR
        do {
            _ = try selectFile(fid: AKISConstants.EF_DIR)
            let data = try readBinary()
            
            // Parse directory entries
            // EF_DIR format: each entry is 4 bytes (FID + size)
            var offset = 0
            while offset + 4 <= data.count {
                let fid = UInt16(data[offset]) << 8 | UInt16(data[offset + 1])
                let size = Int(data[offset + 2]) << 8 | Int(data[offset + 3])
                
                if fid != 0 {
                    entries.append((fid, size))
                }
                offset += 4
            }
        } catch {
            logger.debug("Could not read EF_DIR: \(error.localizedDescription)")
        }
        
        return entries
    }
    
    /// Try reading from known certificate file IDs
    private func readKnownCertificateFiles() throws -> [Data] {
        var certs: [Data] = []
        
        // Select MF again
        _ = try selectMF()
        
        // Try different DF structures
        let dfIDs: [UInt16] = [0x5000, 0x6000, 0x5A00, 0x6A00, 0x5010, 0x6010]
        
        for dfID in dfIDs {
            logger.debug("Trying DF: 0x\(String(format: "%04X", dfID))")
            
            do {
                _ = try selectFile(fid: dfID)
                
                // Try to read certificate files
                let certFIDs: [UInt16] = [0x0001, 0x0002, 0x0003, 0x0100, 0x0101, 0x0102, 0x0103]
                
                for certFID in certFIDs {
                    do {
                        _ = try selectFile(fid: certFID)
                        let data = try readBinary()
                        
                        if isCertificate(data) {
                            logger.info("Found cert at DF 0x\(String(format: "%04X", dfID))/FID 0x\(String(format: "%04X", certFID))")
                            certs.append(data)
                        }
                    } catch {
                        // Continue to next
                    }
                }
            } catch {
                // Continue to next DF
            }
        }
        
        return certs
    }
    
    /// Check if data looks like an X.509 certificate
    private func isCertificate(_ data: Data) -> Bool {
        guard data.count > 4 else { return false }
        
        // Check for ASN.1 SEQUENCE (0x30) followed by length
        if data[0] == 0x30 {
            // Try to create SecCertificate
            if let cert = SecCertificateCreateWithData(nil, data as CFData) {
                // Verify it's a valid certificate
                if let summary = SecCertificateCopySubjectSummary(cert) {
                    logger.debug("Valid certificate found: \(summary)")
                    return true
                }
            }
        }
        
        return false
    }
    
    // MARK: - Legacy Methods
    
    func getSignatureCertificates() throws -> [Data] {
        return try getAllCertificates()
    }
    
    func getEncryptionCertificates() throws -> [Data] {
        return try getAllCertificates()
    }
    
    // MARK: - Utility
    
    var atr: Data? {
        if let atr = smartCard.slot.atr {
            return atr.bytes
        }
        return nil
    }
    
    var isCardPresent: Bool {
        return isConnected
    }
}
