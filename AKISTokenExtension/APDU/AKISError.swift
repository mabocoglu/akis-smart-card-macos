import Foundation

// MARK: - AKIS Errors

enum AKISError: Error, LocalizedError {
    case connectionFailed
    case sessionNotOpen
    case transmissionFailed(String)
    case noResponse
    case pinFailed(retriesLeft: Int)
    case pinBlocked
    case pinCancelled
    case fileNotFound
    case securityNotSatisfied
    case invalidData
    case unknownStatus(UInt16)
    case parseError(String)
    case algorithmNotSupported
    case cardNotPresent
    
    var errorDescription: String? {
        switch self {
        case .connectionFailed:
            return "Failed to connect to smart card"
        case .sessionNotOpen:
            return "No active session with smart card"
        case .transmissionFailed(let message):
            return "APDU transmission failed: \(message)"
        case .noResponse:
            return "No response from smart card"
        case .pinFailed(let retries):
            return "PIN verification failed. \(retries) retries left"
        case .pinBlocked:
            return "PIN is blocked"
        case .pinCancelled:
            return "PIN entry cancelled"
        case .fileNotFound:
            return "File not found on card"
        case .securityNotSatisfied:
            return "Security condition not satisfied"
        case .invalidData:
            return "Invalid data"
        case .unknownStatus(let sw):
            return String(format: "Unknown status word: 0x%04X", sw)
        case .parseError(let message):
            return "Parse error: \(message)"
        case .algorithmNotSupported:
            return "Algorithm not supported"
        case .cardNotPresent:
            return "Smart card not present"
        }
    }
    
    // Parse SW to extract retry count
    static func fromStatusWord(_ sw: UInt16) -> AKISError? {
        switch sw {
        case AKISConstants.SW_SUCCESS:
            return nil
        case AKISConstants.SW_PIN_BLOCKED:
            return .pinBlocked
        case AKISConstants.SW_FILE_NOT_FOUND:
            return .fileNotFound
        case AKISConstants.SW_SECURITY_NOT_SATISFIED:
            return .securityNotSatisfied
        case AKISConstants.SW_DATA_INVALID:
            return .invalidData
        default:
            // Check for PIN failed (63C0 - 63CF)
            if (sw & 0xFFF0) == 0x63C0 {
                let retries = Int(sw & 0x000F)
                return .pinFailed(retriesLeft: retries)
            }
            return .unknownStatus(sw)
        }
    }
}
