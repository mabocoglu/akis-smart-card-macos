/**
 * PKCS11Bridge.m
 * Objective-C implementation — loads libakisp11.dylib and wraps PKCS#11 calls
 */

#import "PKCS11Bridge.h"
#import "pkcs11_types.h"
#import <dlfcn.h>
#import <os/log.h>

NSString *const AKISBridgeErrorDomain = @"com.mabocoglu.akis.token.bridge";

static os_log_t akisLog(void) {
    static os_log_t log;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        log = os_log_create("com.mabocoglu.akis.token", "PKCS11Bridge");
    });
    return log;
}

#pragma mark - AKISCertificateInfo

@implementation AKISCertificateInfo
- (NSString *)description {
    return [NSString stringWithFormat:@"<AKISCertificateInfo label=%@ certSize=%lu idHex=%@>",
            _label, (unsigned long)_certData.length, [self hexStringFromData:_certID]];
}
- (NSString *)hexStringFromData:(NSData *)data {
    const unsigned char *bytes = data.bytes;
    NSMutableString *hex = [NSMutableString stringWithCapacity:data.length * 2];
    for (NSUInteger i = 0; i < data.length; i++) {
        [hex appendFormat:@"%02x", bytes[i]];
    }
    return hex;
}
@end

#pragma mark - AKISKeyInfo

@implementation AKISKeyInfo
- (NSString *)description {
    return [NSString stringWithFormat:@"<AKISKeyInfo label=%@ keyType=%lu sign=%d decrypt=%d>",
            _label, _keyType, _canSign, _canDecrypt];
}
@end

#pragma mark - AKISPKCS11Bridge

@interface AKISPKCS11Bridge () {
    void *_libraryHandle;
    CK_FUNCTION_LIST_PTR _fn;
    CK_SLOT_ID _slotID;
    CK_SESSION_HANDLE _session;
}
@end

@implementation AKISPKCS11Bridge

+ (instancetype)sharedInstance {
    static AKISPKCS11Bridge *instance;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        instance = [[AKISPKCS11Bridge alloc] init];
    });
    return instance;
}

- (instancetype)init {
    self = [super init];
    if (self) {
        _libraryHandle = NULL;
        _fn = NULL;
        _slotID = 0;
        _session = 0;
        _isInitialized = NO;
        _isSessionOpen = NO;
        _isLoggedIn = NO;
    }
    return self;
}

- (void)dealloc {
    [self cleanup];
}

#pragma mark - Error Helpers

- (NSError *)errorWithCode:(AKISBridgeErrorCode)code
                   message:(NSString *)message
                    ckError:(CK_RV)rv {
    NSString *desc = [NSString stringWithFormat:@"%@ (CKR=0x%08lX)", message, (unsigned long)rv];
    return [NSError errorWithDomain:AKISBridgeErrorDomain
                               code:code
                           userInfo:@{NSLocalizedDescriptionKey: desc}];
}

- (NSError *)errorWithCode:(AKISBridgeErrorCode)code
                   message:(NSString *)message {
    return [NSError errorWithDomain:AKISBridgeErrorDomain
                               code:code
                           userInfo:@{NSLocalizedDescriptionKey: message}];
}

#pragma mark - Lifecycle

- (BOOL)initializeBridge:(NSError **)error {
    if (_isInitialized) {
        os_log(akisLog(), "Already initialized");
        return YES;
    }
    
    os_log(akisLog(), "Initializing PKCS#11 bridge...");
    
    NSString *embeddedLibraryPath = [[NSBundle mainBundle].bundlePath
        stringByAppendingPathComponent:@"Contents/Frameworks/libakisp11.dylib"];
    NSString *hostExtensionLibraryPath = [[[[NSBundle mainBundle] builtInPlugInsPath]
        stringByAppendingPathComponent:@"AKISToken.appex"]
        stringByAppendingPathComponent:@"Contents/Frameworks/libakisp11.dylib"];

    // The host app reads public card metadata through its embedded extension;
    // the remaining paths preserve a useful diagnostic for local development.
    const char *paths[] = {
        embeddedLibraryPath.fileSystemRepresentation,
        hostExtensionLibraryPath.fileSystemRepresentation,
        "/usr/local/lib/libakisp11.dylib",
        "/Library/Frameworks/libakisp11.dylib",
        "libakisp11.dylib",
        NULL
    };
    
    for (int i = 0; paths[i] != NULL; i++) {
        _libraryHandle = dlopen(paths[i], RTLD_NOW);
        if (_libraryHandle) {
            os_log(akisLog(), "Loaded library: %{public}s", paths[i]);
            break;
        }
        os_log(akisLog(), "Could not load %{public}s: %{public}s", paths[i], dlerror());
    }
    
    if (!_libraryHandle) {
        if (error) {
            *error = [self errorWithCode:AKISBridgeErrorLibraryNotFound
                                message:@"libakisp11.dylib not found"];
        }
        return NO;
    }
    
    // Get C_GetFunctionList entry point
    CK_C_GetFunctionList_t getFuncList = (CK_C_GetFunctionList_t)dlsym(_libraryHandle, "C_GetFunctionList");
    if (!getFuncList) {
        os_log_error(akisLog(), "C_GetFunctionList not found in library");
        dlclose(_libraryHandle);
        _libraryHandle = NULL;
        if (error) {
            *error = [self errorWithCode:AKISBridgeErrorLibraryNotFound
                                message:@"C_GetFunctionList not found"];
        }
        return NO;
    }
    
    CK_RV rv = getFuncList(&_fn);
    if (rv != CKR_OK || !_fn) {
        os_log_error(akisLog(), "C_GetFunctionList failed: 0x%08lX", (unsigned long)rv);
        dlclose(_libraryHandle);
        _libraryHandle = NULL;
        if (error) {
            *error = [self errorWithCode:AKISBridgeErrorInitFailed message:@"GetFunctionList failed" ckError:rv];
        }
        return NO;
    }
    
    // Initialize PKCS#11
    CK_C_INITIALIZE_ARGS initArgs;
    memset(&initArgs, 0, sizeof(initArgs));
    initArgs.flags = 0x02; // CKF_OS_LOCKING_OK
    
    rv = _fn->C_Initialize(&initArgs);
    if (rv != CKR_OK && rv != CKR_CRYPTOKI_ALREADY_INITIALIZED) {
        os_log_error(akisLog(), "C_Initialize failed: 0x%08lX", (unsigned long)rv);
        dlclose(_libraryHandle);
        _libraryHandle = NULL;
        _fn = NULL;
        if (error) {
            *error = [self errorWithCode:AKISBridgeErrorInitFailed message:@"C_Initialize failed" ckError:rv];
        }
        return NO;
    }
    
    // Find first slot with a token
    CK_ULONG slotCount = 0;
    rv = _fn->C_GetSlotList(CK_TRUE, NULL, &slotCount);
    if (rv != CKR_OK || slotCount == 0) {
        os_log_error(akisLog(), "No slots with tokens found (rv=0x%08lX, count=%lu)",
                     (unsigned long)rv, (unsigned long)slotCount);
        _fn->C_Finalize(NULL);
        dlclose(_libraryHandle);
        _libraryHandle = NULL;
        _fn = NULL;
        if (error) {
            *error = [self errorWithCode:AKISBridgeErrorNoSlot message:@"No token found"];
        }
        return NO;
    }
    
    CK_SLOT_ID *slots = (CK_SLOT_ID *)malloc(sizeof(CK_SLOT_ID) * slotCount);
    rv = _fn->C_GetSlotList(CK_TRUE, slots, &slotCount);
    if (rv != CKR_OK) {
        free(slots);
        _fn->C_Finalize(NULL);
        dlclose(_libraryHandle);
        _libraryHandle = NULL;
        _fn = NULL;
        if (error) {
            *error = [self errorWithCode:AKISBridgeErrorNoSlot message:@"GetSlotList failed" ckError:rv];
        }
        return NO;
    }
    
    _slotID = slots[0];
    free(slots);
    
    // Read token info
    CK_TOKEN_INFO tokenInfo;
    rv = _fn->C_GetTokenInfo(_slotID, &tokenInfo);
    if (rv == CKR_OK) {
        _tokenLabel = [[NSString alloc] initWithBytes:tokenInfo.label
                                               length:sizeof(tokenInfo.label)
                                             encoding:NSUTF8StringEncoding];
        _tokenLabel = [_tokenLabel stringByTrimmingCharactersInSet:
                       [NSCharacterSet whitespaceAndNewlineCharacterSet]];
        
        _tokenSerial = [[NSString alloc] initWithBytes:tokenInfo.serialNumber
                                                length:sizeof(tokenInfo.serialNumber)
                                              encoding:NSUTF8StringEncoding];
        _tokenSerial = [_tokenSerial stringByTrimmingCharactersInSet:
                        [NSCharacterSet whitespaceAndNewlineCharacterSet]];
        
        os_log(akisLog(), "Token: %{public}@ Serial: %{public}@", _tokenLabel, _tokenSerial);
    }
    
    _isInitialized = YES;
    os_log(akisLog(), "PKCS#11 bridge initialized successfully");
    return YES;
}

- (void)cleanup {
    if (_isLoggedIn) {
        [self logout];
    }
    if (_isSessionOpen) {
        [self closeSession];
    }
    if (_isInitialized && _fn) {
        _fn->C_Finalize(NULL);
        os_log(akisLog(), "C_Finalize called");
    }
    if (_libraryHandle) {
        dlclose(_libraryHandle);
        _libraryHandle = NULL;
    }
    _fn = NULL;
    _isInitialized = NO;
    os_log(akisLog(), "PKCS#11 bridge cleaned up");
}

#pragma mark - Session Management

- (BOOL)openBridgeSession:(NSError **)error {
    if (!_isInitialized) {
        if (error) *error = [self errorWithCode:AKISBridgeErrorNotInitialized message:@"Not initialized"];
        return NO;
    }
    if (_isSessionOpen) {
        return YES;
    }
    
    CK_FLAGS flags = CKF_SERIAL_SESSION;
    CK_RV rv = _fn->C_OpenSession(_slotID, flags, NULL, NULL, &_session);
    if (rv != CKR_OK) {
        os_log_error(akisLog(), "C_OpenSession failed: 0x%08lX", (unsigned long)rv);
        if (error) *error = [self errorWithCode:AKISBridgeErrorSessionFailed message:@"OpenSession failed" ckError:rv];
        return NO;
    }
    
    _isSessionOpen = YES;
    os_log(akisLog(), "Session opened (handle=%lu)", (unsigned long)_session);
    return YES;
}

- (void)closeSession {
    if (_isSessionOpen && _fn) {
        if (_isLoggedIn) {
            [self logout];
        }
        _fn->C_CloseSession(_session);
        _isSessionOpen = NO;
        _session = 0;
        os_log(akisLog(), "Session closed");
    }
}

- (void)invalidateSession {
    _session = 0;
    _isSessionOpen = NO;
    _isLoggedIn = NO;
}

#pragma mark - Authentication

- (BOOL)loginWithPIN:(NSString *)pin error:(NSError **)error {
    if (!_isSessionOpen) {
        if (error) *error = [self errorWithCode:AKISBridgeErrorNotInitialized message:@"Session not open"];
        return NO;
    }
    
    if (_isLoggedIn) {
        // Already logged in — logout first then re-login
        [self logout];
    }
    
    const char *pinUTF8 = [pin UTF8String];
    CK_ULONG pinLen = (CK_ULONG)strlen(pinUTF8);
    
    CK_RV rv = _fn->C_Login(_session, CKU_USER, (CK_UTF8CHAR_PTR)pinUTF8, pinLen);
    
    if (rv == CKR_USER_ALREADY_LOGGED_IN) {
        _isLoggedIn = YES;
        os_log(akisLog(), "Already logged in");
        return YES;
    }
    
    if (rv == CKR_PIN_INCORRECT) {
        os_log_error(akisLog(), "PIN incorrect");
        if (error) *error = [self errorWithCode:AKISBridgeErrorPINIncorrect message:@"PIN incorrect"];
        return NO;
    }
    
    if (rv == CKR_PIN_LOCKED) {
        os_log_error(akisLog(), "PIN locked!");
        if (error) *error = [self errorWithCode:AKISBridgeErrorPINLocked message:@"PIN locked"];
        return NO;
    }
    
    if (rv != CKR_OK) {
        os_log_error(akisLog(), "C_Login failed: 0x%08lX", (unsigned long)rv);
        if (error) *error = [self errorWithCode:AKISBridgeErrorLoginFailed message:@"Login failed" ckError:rv];
        return NO;
    }
    
    _isLoggedIn = YES;
    os_log(akisLog(), "Logged in successfully");
    return YES;
}

- (void)logout {
    if (_isLoggedIn && _fn && _isSessionOpen) {
        _fn->C_Logout(_session);
        _isLoggedIn = NO;
        os_log(akisLog(), "Logged out");
    }
}

#pragma mark - Certificate Discovery

- (NSArray<AKISCertificateInfo *> *)findCertificatesWithError:(NSError **)error {
    if (!_isSessionOpen) {
        if (![self openBridgeSession:error]) {
            return @[];
        }
    }
    
    NSMutableArray<AKISCertificateInfo *> *results = [NSMutableArray array];
    
    // Search for X.509 certificate objects
    CK_OBJECT_CLASS certClass = CKO_CERTIFICATE;
    CK_CERTIFICATE_TYPE certType = CKC_X_509;
    
    CK_ATTRIBUTE searchTemplate[] = {
        { CKA_CLASS, &certClass, sizeof(certClass) },
        { CKA_CERTIFICATE_TYPE, &certType, sizeof(certType) }
    };
    
    CK_RV rv = _fn->C_FindObjectsInit(_session, searchTemplate, 2);
    if (rv == CKR_SESSION_HANDLE_INVALID) {
        // ctkd can recreate a token while the module has discarded our old
        // session. Reopen it before repopulating the new token's contents.
        [self invalidateSession];
        if (![self openBridgeSession:error]) {
            return @[];
        }
        rv = _fn->C_FindObjectsInit(_session, searchTemplate, 2);
    }
    if (rv != CKR_OK) {
        os_log_error(akisLog(), "C_FindObjectsInit failed: 0x%08lX", (unsigned long)rv);
        if (error) *error = [self errorWithCode:AKISBridgeErrorObjectNotFound message:@"FindObjectsInit failed" ckError:rv];
        return @[];
    }
    
    while (YES) {
        CK_OBJECT_HANDLE objects[16];
        CK_ULONG objectCount = 0;
        rv = _fn->C_FindObjects(_session, objects, 16, &objectCount);
        if (rv != CKR_OK) {
            _fn->C_FindObjectsFinal(_session);
            os_log_error(akisLog(), "C_FindObjects failed: 0x%08lX", (unsigned long)rv);
            return @[];
        }

        for (CK_ULONG i = 0; i < objectCount; i++) {
            AKISCertificateInfo *info = [self readCertificateObject:objects[i]];
            if (info) {
                [results addObject:info];
                os_log(akisLog(), "Certificate: %{public}@", info.label);
            }
        }

        if (objectCount < 16) {
            break;
        }
    }
    _fn->C_FindObjectsFinal(_session);
    os_log(akisLog(), "Found %lu certificate objects", (unsigned long)results.count);
    
    return results;
}

- (nullable AKISCertificateInfo *)readCertificateObject:(CK_OBJECT_HANDLE)handle {
    // First pass: get sizes
    CK_ATTRIBUTE attrs[] = {
        { CKA_VALUE, NULL, 0 },
        { CKA_ID,    NULL, 0 },
        { CKA_LABEL, NULL, 0 }
    };
    
    CK_RV rv = _fn->C_GetAttributeValue(_session, handle, attrs, 3);
    if (rv != CKR_OK) {
        os_log_error(akisLog(), "GetAttributeValue (sizes) failed: 0x%08lX", (unsigned long)rv);
        return nil;
    }
    
    // Allocate buffers
    CK_BYTE *valueBuf = (CK_BYTE *)malloc(attrs[0].ulValueLen);
    CK_BYTE *idBuf    = (CK_BYTE *)malloc(attrs[1].ulValueLen);
    CK_BYTE *labelBuf = (CK_BYTE *)malloc(attrs[2].ulValueLen);
    
    attrs[0].pValue = valueBuf;
    attrs[1].pValue = idBuf;
    attrs[2].pValue = labelBuf;
    
    // Second pass: get data
    rv = _fn->C_GetAttributeValue(_session, handle, attrs, 3);
    
    AKISCertificateInfo *info = nil;
    
    if (rv == CKR_OK) {
        info = [[AKISCertificateInfo alloc] init];
        info.certData = [NSData dataWithBytes:valueBuf length:attrs[0].ulValueLen];
        info.certID   = [NSData dataWithBytes:idBuf    length:attrs[1].ulValueLen];
        info.label    = [[NSString alloc] initWithBytes:labelBuf
                                                 length:attrs[2].ulValueLen
                                               encoding:NSUTF8StringEncoding];
    }
    
    free(valueBuf);
    free(idBuf);
    free(labelBuf);
    
    return info;
}

#pragma mark - Private Key Discovery

- (NSArray<AKISKeyInfo *> *)findPrivateKeysWithError:(NSError **)error {
    if (!_isSessionOpen) {
        if (![self openBridgeSession:error]) {
            return @[];
        }
    }
    
    NSMutableArray<AKISKeyInfo *> *results = [NSMutableArray array];
    
    CK_OBJECT_CLASS keyClass = CKO_PRIVATE_KEY;
    CK_ATTRIBUTE searchTemplate[] = {
        { CKA_CLASS, &keyClass, sizeof(keyClass) }
    };
    
    CK_RV rv = _fn->C_FindObjectsInit(_session, searchTemplate, 1);
    if (rv != CKR_OK) {
        os_log(akisLog(), "FindObjectsInit for private keys failed: 0x%08lX", (unsigned long)rv);
        return @[];
    }
    
    while (YES) {
        CK_OBJECT_HANDLE objects[16];
        CK_ULONG objectCount = 0;
        rv = _fn->C_FindObjects(_session, objects, 16, &objectCount);
        if (rv != CKR_OK) {
            _fn->C_FindObjectsFinal(_session);
            return @[];
        }

        for (CK_ULONG i = 0; i < objectCount; i++) {
            AKISKeyInfo *info = [self readKeyObject:objects[i]];
            if (info) {
                [results addObject:info];
            }
        }

        if (objectCount < 16) {
            break;
        }
    }
    _fn->C_FindObjectsFinal(_session);
    os_log(akisLog(), "Found %lu private key objects", (unsigned long)results.count);
    
    return results;
}

- (nullable AKISKeyInfo *)readKeyObject:(CK_OBJECT_HANDLE)handle {
    CK_KEY_TYPE keyType = 0;
    CK_BBOOL canSign = CK_FALSE;
    CK_BBOOL canDecrypt = CK_FALSE;
    
    CK_ATTRIBUTE attrs[] = {
        { CKA_ID,       NULL,       0 },
        { CKA_LABEL,    NULL,       0 },
        { CKA_KEY_TYPE, &keyType,   sizeof(keyType) },
        { CKA_SIGN,     &canSign,   sizeof(canSign) },
        { CKA_DECRYPT,  &canDecrypt, sizeof(canDecrypt) }
    };
    
    // First pass: get sizes for variable-length attrs
    CK_RV rv = _fn->C_GetAttributeValue(_session, handle, attrs, 5);
    if (rv != CKR_OK) {
        return nil;
    }
    
    CK_BYTE *idBuf    = (CK_BYTE *)malloc(attrs[0].ulValueLen);
    CK_BYTE *labelBuf = (CK_BYTE *)malloc(attrs[1].ulValueLen);
    
    attrs[0].pValue = idBuf;
    attrs[1].pValue = labelBuf;
    
    rv = _fn->C_GetAttributeValue(_session, handle, attrs, 5);
    
    AKISKeyInfo *info = nil;
    
    if (rv == CKR_OK) {
        info = [[AKISKeyInfo alloc] init];
        info.keyID      = [NSData dataWithBytes:idBuf length:attrs[0].ulValueLen];
        info.label      = [[NSString alloc] initWithBytes:labelBuf
                                                   length:attrs[1].ulValueLen
                                                 encoding:NSUTF8StringEncoding];
        info.keyType    = keyType;
        info.canSign    = canSign;
        info.canDecrypt = canDecrypt;
    }
    
    free(idBuf);
    free(labelBuf);
    
    return info;
}

#pragma mark - Cryptographic Operations

- (nullable NSData *)signData:(NSData *)hash
                    withKeyID:(NSData *)keyID
                        error:(NSError **)error {
    if (!_isLoggedIn) {
        os_log_error(akisLog(), "Cannot sign: not logged in");
        if (error) *error = [self errorWithCode:AKISBridgeErrorNotLoggedIn message:@"Not logged in"];
        return nil;
    }
    
    // Find the private key by CKA_ID
    CK_OBJECT_CLASS keyClass = CKO_PRIVATE_KEY;
    CK_ATTRIBUTE searchTemplate[] = {
        { CKA_CLASS, &keyClass, sizeof(keyClass) },
        { CKA_ID,    (CK_VOID_PTR)keyID.bytes, (CK_ULONG)keyID.length }
    };
    
    CK_RV rv = _fn->C_FindObjectsInit(_session, searchTemplate, 2);
    if (rv != CKR_OK) {
        if (error) *error = [self errorWithCode:AKISBridgeErrorObjectNotFound message:@"FindObjectsInit failed" ckError:rv];
        return nil;
    }
    
    CK_OBJECT_HANDLE keyHandle;
    CK_ULONG count = 0;
    rv = _fn->C_FindObjects(_session, &keyHandle, 1, &count);
    _fn->C_FindObjectsFinal(_session);
    
    if (rv != CKR_OK || count == 0) {
        os_log_error(akisLog(), "Private key not found for signing");
        if (error) *error = [self errorWithCode:AKISBridgeErrorObjectNotFound message:@"Private key not found"];
        return nil;
    }
    
    CK_KEY_TYPE keyType = 0;
    CK_ATTRIBUTE keyTypeAttribute = { CKA_KEY_TYPE, &keyType, sizeof(keyType) };
    rv = _fn->C_GetAttributeValue(_session, keyHandle, &keyTypeAttribute, 1);
    if (rv != CKR_OK) {
        if (error) *error = [self errorWithCode:AKISBridgeErrorSignFailed message:@"Cannot read private key type" ckError:rv];
        return nil;
    }

    CK_MECHANISM_TYPE mechanismType;
    if (keyType == CKK_EC) {
        mechanismType = CKM_ECDSA;
    } else if (keyType == CKK_RSA) {
        mechanismType = CKM_RSA_PKCS;
    } else {
        if (error) *error = [self errorWithCode:AKISBridgeErrorSignFailed message:@"Unsupported private key type"];
        return nil;
    }

    CK_MECHANISM mechanism = { mechanismType, NULL, 0 };
    
    rv = _fn->C_SignInit(_session, &mechanism, keyHandle);
    if (rv != CKR_OK) {
        os_log_error(akisLog(), "C_SignInit failed: 0x%08lX", (unsigned long)rv);
        if (error) *error = [self errorWithCode:AKISBridgeErrorSignFailed message:@"SignInit failed" ckError:rv];
        return nil;
    }
    
    // Sign — first call to get output size
    CK_ULONG sigLen = 0;
    rv = _fn->C_Sign(_session, (CK_BYTE_PTR)hash.bytes, (CK_ULONG)hash.length, NULL, &sigLen);
    if (rv != CKR_OK) {
        // Some implementations don't support NULL output for size query;
        // assume max ECDSA P-384 sig size (96 bytes = 2 * 48)
        sigLen = 128;
    }
    
    CK_BYTE *sigBuf = (CK_BYTE *)malloc(sigLen);
    rv = _fn->C_Sign(_session, (CK_BYTE_PTR)hash.bytes, (CK_ULONG)hash.length, sigBuf, &sigLen);
    
    if (rv != CKR_OK) {
        free(sigBuf);
        os_log_error(akisLog(), "C_Sign failed: 0x%08lX", (unsigned long)rv);
        if (error) *error = [self errorWithCode:AKISBridgeErrorSignFailed message:@"Sign failed" ckError:rv];
        return nil;
    }
    
    NSData *signature = [NSData dataWithBytes:sigBuf length:sigLen];
    free(sigBuf);
    
    os_log(akisLog(), "Sign successful, signature length: %lu", (unsigned long)sigLen);
    return signature;
}

#pragma mark - ECDSA Signature Format Conversion

+ (NSData *)rawECDSAToDER:(NSData *)rawSignature {
    /*
     * Convert raw ECDSA signature (r || s) to DER-encoded X9.62 format:
     * SEQUENCE {
     *   INTEGER r
     *   INTEGER s
     * }
     */
    NSUInteger halfLen = rawSignature.length / 2;
    const uint8_t *bytes = rawSignature.bytes;
    
    NSData *rData = [self derIntegerFromBytes:bytes length:halfLen];
    NSData *sData = [self derIntegerFromBytes:bytes + halfLen length:halfLen];
    
    // Build SEQUENCE
    NSUInteger contentLen = rData.length + sData.length;
    NSMutableData *der = [NSMutableData data];
    
    // SEQUENCE tag
    uint8_t seqTag = 0x30;
    [der appendBytes:&seqTag length:1];
    
    // SEQUENCE length
    [self appendDERLength:contentLen toData:der];
    
    // r and s
    [der appendData:rData];
    [der appendData:sData];
    
    return der;
}

+ (NSData *)derIntegerFromBytes:(const uint8_t *)bytes length:(NSUInteger)length {
    // Skip leading zeros
    NSUInteger start = 0;
    while (start < length - 1 && bytes[start] == 0) {
        start++;
    }
    
    // Add leading zero if high bit is set (for positive integer)
    BOOL needsLeadingZero = (bytes[start] & 0x80) != 0;
    
    NSMutableData *data = [NSMutableData data];
    uint8_t intTag = 0x02; // INTEGER
    [data appendBytes:&intTag length:1];
    
    NSUInteger valueLen = (length - start) + (needsLeadingZero ? 1 : 0);
    [self appendDERLength:valueLen toData:data];
    
    if (needsLeadingZero) {
        uint8_t zero = 0;
        [data appendBytes:&zero length:1];
    }
    
    [data appendBytes:bytes + start length:length - start];
    return data;
}

+ (void)appendDERLength:(NSUInteger)length toData:(NSMutableData *)data {
    if (length < 0x80) {
        uint8_t len = (uint8_t)length;
        [data appendBytes:&len length:1];
    } else if (length < 0x100) {
        uint8_t header[2] = { 0x81, (uint8_t)length };
        [data appendBytes:header length:2];
    } else {
        uint8_t header[3] = { 0x82, (uint8_t)(length >> 8), (uint8_t)(length & 0xFF) };
        [data appendBytes:header length:3];
    }
}

+ (nullable NSData *)derECDSAToRaw:(NSData *)derSignature keySize:(NSUInteger)keyByteSize {
    /*
     * Convert DER-encoded X9.62 ECDSA signature to raw (r || s) format.
     * keyByteSize = 48 for P-384, 32 for P-256
     */
    const uint8_t *p = derSignature.bytes;
    NSUInteger len = derSignature.length;
    
    if (len < 6 || p[0] != 0x30) return nil;
    
    NSUInteger offset = 1;
    // Skip SEQUENCE length
    if (p[offset] & 0x80) {
        offset += (p[offset] & 0x7F) + 1;
    } else {
        offset += 1;
    }
    
    // Parse r INTEGER
    if (p[offset] != 0x02) return nil;
    offset++;
    NSUInteger rLen = p[offset]; offset++;
    const uint8_t *rBytes = p + offset;
    offset += rLen;
    
    // Parse s INTEGER
    if (offset >= len || p[offset] != 0x02) return nil;
    offset++;
    NSUInteger sLen = p[offset]; offset++;
    const uint8_t *sBytes = p + offset;
    
    // Convert to fixed-size raw format
    NSMutableData *raw = [NSMutableData dataWithLength:keyByteSize * 2];
    uint8_t *rawBytes = raw.mutableBytes;
    
    // Copy r (right-aligned, skip leading zero)
    NSUInteger rStart = 0;
    while (rStart < rLen && rBytes[rStart] == 0) rStart++;
    NSUInteger rActual = rLen - rStart;
    memcpy(rawBytes + (keyByteSize - rActual), rBytes + rStart, rActual);
    
    // Copy s (right-aligned, skip leading zero)
    NSUInteger sStart = 0;
    while (sStart < sLen && sBytes[sStart] == 0) sStart++;
    NSUInteger sActual = sLen - sStart;
    memcpy(rawBytes + keyByteSize + (keyByteSize - sActual), sBytes + sStart, sActual);
    
    return raw;
}

@end
