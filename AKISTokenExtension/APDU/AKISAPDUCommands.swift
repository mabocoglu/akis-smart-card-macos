import Foundation

// MARK: - AKIS APDU Commands

struct AKISAPDUCommands {
    
    // MARK: - Select File
    
    /// Select a file by File ID (FID)
    /// - Parameter fid: 2-byte File ID (e.g., 0x3F00 for MF)
    /// - Returns: APDU command data
    static func selectFile(fid: UInt16) -> Data {
        var apdu = Data()
        
        // CLA: 0x00 (ISO)
        apdu.append(AKISConstants.CLA_ISO)
        
        // INS: 0xA4 (SELECT)
        apdu.append(AKISConstants.INS_SELECT)
        
        // P1: 0x02 = Select by file ID
        apdu.append(AKISConstants.SELECT_BY_FID)
        
        // P2: 0x00
        apdu.append(0x00)
        
        // Lc: 2 bytes (FID length)
        apdu.append(UInt8(2))
        
        // Data: FID (high byte first)
        apdu.append(UInt8((fid >> 8) & 0xFF))
        apdu.append(UInt8(fid & 0xFF))
        
        // Le: 0x00 (expect response)
        apdu.append(0x00)
        
        return apdu
    }
    
    /// Select Master File (MF)
    static func selectMF() -> Data {
        return selectFile(fid: AKISConstants.MF)
    }
    
    /// Select by AID (Application Identifier)
    static func selectByAID(_ aid: Data) -> Data {
        var apdu = Data()
        
        apdu.append(AKISConstants.CLA_ISO)
        apdu.append(AKISConstants.INS_SELECT)
        apdu.append(AKISConstants.SELECT_BY_NAME)
        apdu.append(0x00)
        apdu.append(UInt8(aid.count))
        apdu.append(contentsOf: aid)
        apdu.append(0x00) // Le
        
        return apdu
    }
    
    // MARK: - Read Binary
    
    /// Read binary data from selected EF
    /// - Parameters:
    ///   - offset: Byte offset to start reading from
    ///   - length: Number of bytes to read (0xFF = 255 max)
    /// - Returns: APDU command data
    static func readBinary(offset: UInt16, length: UInt8 = 0xFF) -> Data {
        var apdu = Data()
        
        apdu.append(AKISConstants.CLA_ISO)
        apdu.append(AKISConstants.INS_READ_BINARY)
        
        // P1: Offset high byte
        apdu.append(UInt8((offset >> 8) & 0xFF))
        
        // P2: Offset low byte
        apdu.append(UInt8(offset & 0xFF))
        
        // Le: Expected length
        apdu.append(length)
        
        return apdu
    }
    
    /// Read first 256 bytes (common size)
    static func readBinary256(offset: UInt16 = 0) -> Data {
        return readBinary(offset: offset, length: 0xFF)
    }
    
    // MARK: - Write Binary
    
    /// Write binary data to selected EF
    static func writeBinary(offset: UInt16, data: Data) -> Data {
        var apdu = Data()
        
        apdu.append(AKISConstants.CLA_ISO)
        apdu.append(AKISConstants.INS_WRITE_BINARY)
        
        apdu.append(UInt8((offset >> 8) & 0xFF))
        apdu.append(UInt8(offset & 0xFF))
        
        apdu.append(UInt8(data.count))
        apdu.append(contentsOf: data)
        
        return apdu
    }
    
    // MARK: - Verify PIN
    
    /// Verify PIN
    /// - Parameter pin: PIN string (typically 4-12 digits)
    /// - Returns: APDU command data
    static func verifyPIN(_ pin: String) -> Data {
        guard let pinData = pin.data(using: .utf8) else {
            return Data()
        }
        
        var apdu = Data()
        
        apdu.append(AKISConstants.CLA_ISO)
        apdu.append(AKISConstants.INS_VERIFY)
        
        // P1: 0x00
        apdu.append(0x00)
        
        // P2: 0x01 = User PIN
        apdu.append(AKISConstants.VERIFY_USER_PIN)
        
        // Lc: PIN length
        apdu.append(UInt8(pinData.count))
        
        // Data: PIN bytes
        apdu.append(contentsOf: pinData)
        
        return apdu
    }
    
    /// Verify Admin/PUK PIN
    static func verifyAdminPIN(_ pin: String) -> Data {
        guard let pinData = pin.data(using: .utf8) else {
            return Data()
        }
        
        var apdu = Data()
        
        apdu.append(AKISConstants.CLA_ISO)
        apdu.append(AKISConstants.INS_VERIFY)
        apdu.append(0x00)
        apdu.append(AKISConstants.PIN_ADMIN)
        apdu.append(UInt8(pinData.count))
        apdu.append(contentsOf: pinData)
        
        return apdu
    }
    
    // MARK: - Change PIN
    
    /// Change PIN
    /// - Parameters:
    ///   - oldPIN: Current PIN
    ///   - newPIN: New PIN
    /// - Returns: APDU command data
    static func changePIN(oldPIN: String, newPIN: String) -> Data {
        guard let oldData = oldPIN.data(using: .utf8),
              let newData = newPIN.data(using: .utf8) else {
            return Data()
        }
        
        var apdu = Data()
        
        apdu.append(AKISConstants.CLA_ISO)
        apdu.append(AKISConstants.INS_CHANGE_PIN)
        
        // P1: 0x00
        apdu.append(0x00)
        
        // P2: 0x01 = User PIN
        apdu.append(AKISConstants.VERIFY_USER_PIN)
        
        // Lc: oldPIN + newPIN length
        apdu.append(UInt8(oldData.count + newData.count))
        
        // Data: oldPIN + newPIN
        apdu.append(contentsOf: oldData)
        apdu.append(contentsOf: newData)
        
        return apdu
    }
    
    // MARK: - PSO (Perform Security Operation)
    
    /// PSO: Digital Signature - Initialize
    /// - Parameter algorithm: Algorithm identifier
    /// - Returns: APDU command data
    static func signInit(algorithm: UInt8 = AKISConstants.PSO_DIGITAL_SIGNATURE) -> Data {
        var apdu = Data()
        
        apdu.append(AKISConstants.CLA_ISO)
        apdu.append(AKISConstants.INS_PSO)
        
        // P1: 0x9E = Digital Signature
        apdu.append(algorithm)
        
        // P2: 0x00
        apdu.append(0x00)
        
        // Lc: 0x00 (no data yet)
        apdu.append(0x00)
        
        return apdu
    }
    
    /// PSO: Digital Signature - Complete with hash
    /// - Parameter hash: Hash data to sign
    /// - Returns: APDU command data
    static func signComplete(hash: Data) -> Data {
        var apdu = Data()
        
        apdu.append(AKISConstants.CLA_ISO)
        apdu.append(AKISConstants.INS_PSO)
        
        // P1: 0x00 = Hash
        apdu.append(0x00)
        
        // P2: 0xB0 (Le = hash length?)
        apdu.append(0xB0)
        
        // Lc: hash length
        apdu.append(UInt8(hash.count))
        
        // Data: hash
        apdu.append(contentsOf: hash)
        
        // Le: expect signature
        apdu.append(0x00)
        
        return apdu
    }
    
    /// PSO: Decipher - Initialize
    static func decipherInit() -> Data {
        var apdu = Data()
        
        apdu.append(AKISConstants.CLA_ISO)
        apdu.append(AKISConstants.INS_PSO)
        
        // P1: 0x80 = Decipher
        apdu.append(AKISConstants.PSO_DECIPHER)
        
        // P2: 0x00
        apdu.append(0x00)
        
        // Lc: 0x00
        apdu.append(0x00)
        
        return apdu
    }
    
    /// PSO: Decipher - Complete with encrypted data
    static func decipherComplete(encryptedData: Data) -> Data {
        var apdu = Data()
        
        apdu.append(AKISConstants.CLA_ISO)
        apdu.append(AKISConstants.INS_PSO)
        
        // P1: 0x00
        apdu.append(0x00)
        
        // P2: 0x00
        apdu.append(0x00)
        
        // Lc: data length
        apdu.append(UInt8(encryptedData.count))
        
        // Data
        apdu.append(contentsOf: encryptedData)
        
        // Le: expect decrypted data
        apdu.append(0x00)
        
        return apdu
    }
    
    // MARK: - Get Response
    
    /// Get response from card (for extended length responses)
    static func getResponse(length: UInt8 = 0xFF) -> Data {
        var apdu = Data()
        
        apdu.append(AKISConstants.CLA_ISO)
        apdu.append(AKISConstants.INS_GET_RESPONSE)
        apdu.append(0x00) // P1
        apdu.append(0x00) // P2
        apdu.append(length) // Le
        
        return apdu
    }
    
    // MARK: - Utility
    
    /// Parse response and extract data + SW
    static func parseResponse(_ response: Data) -> (data: Data, sw: UInt16) {
        var data = response
        var sw: UInt16 = 0
        
        if response.count >= 2 {
            sw = UInt16(response[response.count - 2]) << 8 | UInt16(response[response.count - 1])
            data = response.prefix(response.count - 2)
        }
        
        return (Data(data), sw)
    }
}
