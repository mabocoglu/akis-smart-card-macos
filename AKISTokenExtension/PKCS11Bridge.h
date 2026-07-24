/**
 * PKCS11Bridge.h
 * Objective-C bridge to libakisp11.dylib for AKIS Token Extension
 */

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Represents a certificate found on the AKIS token
@interface AKISCertificateInfo : NSObject
@property (nonatomic, strong) NSData *certData;      // DER-encoded X.509 certificate
@property (nonatomic, strong) NSData *certID;         // CKA_ID
@property (nonatomic, strong) NSString *label;        // CKA_LABEL
@end

/// Represents a private key reference on the AKIS token
@interface AKISKeyInfo : NSObject
@property (nonatomic, strong) NSData *keyID;           // CKA_ID (matches certID)
@property (nonatomic, strong) NSString *label;         // CKA_LABEL
@property (nonatomic, assign) unsigned long keyType;   // CKK_EC, CKK_RSA
@property (nonatomic, assign) BOOL canSign;
@property (nonatomic, assign) BOOL canDecrypt;
@end

/// PKCS#11 bridge to libakisp11.dylib
@interface AKISPKCS11Bridge : NSObject

@property (nonatomic, readonly) BOOL isInitialized;
@property (nonatomic, readonly) BOOL isSessionOpen;
@property (nonatomic, readonly) BOOL isLoggedIn;
@property (nonatomic, readonly, nullable) NSString *tokenLabel;
@property (nonatomic, readonly, nullable) NSString *tokenSerial;

+ (instancetype)sharedInstance;

#pragma mark - Lifecycle

/// Initialize the PKCS#11 library (dlopen + C_Initialize)
- (BOOL)initializeBridge:(NSError * _Nullable *)error NS_SWIFT_NAME(initializeBridge());

/// Finalize and unload the PKCS#11 library
- (void)cleanup;

#pragma mark - Session Management

/// Open a PKCS#11 session to the first available slot with a token
- (BOOL)openBridgeSession:(NSError * _Nullable *)error NS_SWIFT_NAME(openBridgeSession());

/// Close the active session
- (void)closeSession;

#pragma mark - Authentication

/// Login with user PIN
- (BOOL)loginWithPIN:(NSString *)pin error:(NSError * _Nullable *)error;

/// Logout from the session
- (void)logout;

#pragma mark - Certificate Discovery

/// Find all X.509 certificates on the token
- (NSArray<AKISCertificateInfo *> *)findCertificatesWithError:(NSError * _Nullable *)error;

/// Find all private key references on the token
- (NSArray<AKISKeyInfo *> *)findPrivateKeysWithError:(NSError * _Nullable *)error;

#pragma mark - Cryptographic Operations

/// Sign data using the private key matching keyID.
/// EC keys use CKM_ECDSA and return r || s; RSA keys use CKM_RSA_PKCS.
- (nullable NSData *)signData:(NSData *)hash
                    withKeyID:(NSData *)keyID
                        error:(NSError * _Nullable *)error;

/// Convert raw ECDSA signature (r || s) to DER-encoded X9.62 format
+ (NSData *)rawECDSAToDER:(NSData *)rawSignature;

/// Convert DER-encoded X9.62 ECDSA signature to raw (r || s) format
+ (nullable NSData *)derECDSAToRaw:(NSData *)derSignature keySize:(NSUInteger)keyByteSize;

@end

/// Error domain for PKCS#11 bridge errors
extern NSString *const AKISBridgeErrorDomain;

typedef NS_ENUM(NSInteger, AKISBridgeErrorCode) {
    AKISBridgeErrorLibraryNotFound = 1,
    AKISBridgeErrorInitFailed,
    AKISBridgeErrorNoSlot,
    AKISBridgeErrorSessionFailed,
    AKISBridgeErrorLoginFailed,
    AKISBridgeErrorPINIncorrect,
    AKISBridgeErrorPINLocked,
    AKISBridgeErrorObjectNotFound,
    AKISBridgeErrorSignFailed,
    AKISBridgeErrorDecryptFailed,
    AKISBridgeErrorNotInitialized,
    AKISBridgeErrorNotLoggedIn,
};

NS_ASSUME_NONNULL_END
