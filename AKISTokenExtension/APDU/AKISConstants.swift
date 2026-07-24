import Foundation

// MARK: - Data Hex Extension

extension Data {
    init?(hex: String) {
        let hex = hex.replacingOccurrences(of: " ", with: "")
        var data = Data()
        var index = hex.startIndex
        while index < hex.endIndex {
            let nextIndex = hex.index(index, offsetBy: 2, limitedBy: hex.endIndex) ?? hex.endIndex
            if let byte = UInt8(hex[index..<nextIndex], radix: 16) {
                data.append(byte)
            } else {
                return nil
            }
            index = nextIndex
        }
        self = data
    }
    
    var hexString: String {
        return map { String(format: "%02X", $0) }.joined()
    }
}

struct AKISConstants {
    
    // MARK: - ATR (Answer To Reset)
    
    static let ATR = Data(hex: "3B9F978131FE4580655443D3230231C073F62180810552")
    static let ATRBase64 = "O5+XgTH+RYBlVEPTIwIxwHP2IYCBBVI="
    
    // MARK: - File IDs (PKCS#15 Structure)
    
    static let MF: UInt16 = 0x3F00          // Master File
    static let EF_DIR: UInt16 = 0x2F00      // Directory
    static let DF_SIGNATURE: UInt16 = 0x5000 // Signature DF
    static let DF_ENCRYPTION: UInt16 = 0x6000 // Encryption DF
    
    // PKCS#15 DF/EF IDs
    static let PrKDF: UInt16 = 0x0001       // Private Key Directory
    static let PuKDF: UInt16 = 0x0002       // Public Key Directory
    static let CDF: UInt16 = 0x0003          // Certificate Directory
    
    // Certificate EF IDs
    static let EF_CERT_SIGN: UInt16 = 0x0101 // Signature Certificate
    static let EF_CERT_ENC: UInt16 = 0x0102  // Encryption Certificate
    
    // MARK: - PIN References
    
    static let PIN_USER: UInt8 = 0x01       // User PIN
    static let PIN_ADMIN: UInt8 = 0x02       // Admin PIN
    
    // MARK: - APDU Commands
    
    static let CLA_ISO: UInt8 = 0x00        // ISO class
    
    // Instruction codes
    static let INS_SELECT: UInt8 = 0xA4      // Select file
    static let INS_READ_BINARY: UInt8 = 0xB0 // Read binary
    static let INS_WRITE_BINARY: UInt8 = 0xD6 // Write binary
    static let INS_VERIFY: UInt8 = 0x20       // Verify
    static let INS_CHANGE_PIN: UInt8 = 0x24   // Change PIN
    static let INS_PSO: UInt8 = 0x2A         // Perform Security Operation
    static let INS_GET_RESPONSE: UInt8 = 0xC0 // Get Response
    
    // P1/P2 for SELECT
    static let SELECT_BY_FID: UInt8 = 0x02   // Select by file ID
    static let SELECT_BY_NAME: UInt8 = 0x04  // Select by name (AID)
    static let SELECT_MF: UInt8 = 0x00       // Select MF
    
    // P1/P2 for VERIFY
    static let VERIFY_USER_PIN: UInt8 = 0x01 // Verify user PIN
    
    // P1/P2 for PSO
    static let PSO_DIGITAL_SIGNATURE: UInt8 = 0x9E // Digital signature
    static let PSO_DECIPHER: UInt8 = 0x80          // Decipher/decrypt
    static let PSO_HASH: UInt8 = 0x90              // Hash
    
    // MARK: - Status Words (SW)
    
    static let SW_SUCCESS: UInt16 = 0x9000
    static let SW_PIN_FAILED: UInt16 = 0x63C0      // Verify error, retries left in lower nibble
    static let SW_PIN_BLOCKED: UInt16 = 0x6983     // Authentication method blocked
    static let SW_FILE_NOT_FOUND: UInt16 = 0x6A82   // File not found
    static let SW_SECURITY_NOT_SATISFIED: UInt16 = 0x6982 // Security status not satisfied
    static let SW_DATA_INVALID: UInt16 = 0x6A80    // Incorrect parameters in data field
    static let SW_INS_INVALID: UInt16 = 0x6D00      // Invalid instruction
    static let SW_CLA_INVALID: UInt16 = 0x6E00      // Invalid class
    
    // MARK: - Algorithm OIDs (PKCS#1)
    
    static let OID_RSA: [UInt8] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01] // RSA
    static let OID_SHA256: [UInt8] = [0x2B, 0x0E, 0x03, 0x02, 0x1D] // SHA-256
    static let OID_SHA1: [UInt8] = [0x2B, 0x0E, 0x03, 0x02, 0x05]   // SHA-1
}
