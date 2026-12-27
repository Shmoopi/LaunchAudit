import Foundation
import Security

/// Verifies code signatures. NOT an actor — verification is CPU-bound and
/// safe to call from multiple tasks concurrently. The in-memory cache is
/// protected by NSCache's internal thread-safety.
///
/// # Trust model
///
/// Trust decisions are made **only** by asking Security.framework to evaluate a
/// code requirement. Certificate subject strings (`signingAuthority`) are
/// captured for *display* and are never used to decide anything, because the
/// subject Common Name is chosen by whoever issued the certificate and is
/// therefore attacker-controlled.
///
/// Results are deliberately **not** persisted to disk. A cache in a location the
/// audited user can write is a forgery primitive: malware running as that user
/// could pre-seed "Apple-signed, notarized" verdicts for its own payload and the
/// verifier would return them without ever consulting Security.framework.
public final class SigningVerifier: Sendable {

    private let cache = InMemoryCache()

    public init() {}

    /// Verify the code signature of a binary at the given path.
    ///
    /// Safe to call from any task, but it blocks: call it from a background
    /// thread you own, never from the main thread or a cooperative task.
    public func verify(path: String) -> SigningInfo {
        // Look at the file before Security.framework does. It opens whatever it is
        // given, and opening a FIFO blocks until someone writes to it, so one
        // `mkfifo` at an executable's path used to hang the scan for good.
        let fingerprint: FileFingerprint
        switch Self.inspect(path) {
        case .failure(let status, let code):
            return .failure(status, code: code)
        case .code(let value):
            fingerprint = value
        }

        let key = path as NSString
        if let cached = cache.object(forKey: key), cached.fingerprint == fingerprint {
            return cached.info
        }

        let info = performVerification(path: path)
        cache.setObject(CacheEntry(fingerprint: fingerprint, info: info), forKey: key)
        return info
    }

    /// Forget every cached verdict. Called at the start of each scan: a bundle's
    /// resources can change without its executable changing.
    public func clearCache() {
        cache.removeAll()
    }

    // MARK: - File inspection

    /// Identity of a file's contents, as far as the filesystem can vouch for it.
    /// Unlike the modification time, the change time cannot be set by a program.
    struct FileFingerprint: Equatable {
        let device: dev_t
        let inode: ino_t
        let size: off_t
        let modified: timespec
        let changed: timespec

        init(_ st: stat) {
            device = st.st_dev
            inode = st.st_ino
            size = st.st_size
            modified = st.st_mtimespec
            changed = st.st_ctimespec
        }

        static func == (a: Self, b: Self) -> Bool {
            a.device == b.device && a.inode == b.inode && a.size == b.size
                && a.modified.tv_sec == b.modified.tv_sec
                && a.modified.tv_nsec == b.modified.tv_nsec
                && a.changed.tv_sec == b.changed.tv_sec
                && a.changed.tv_nsec == b.changed.tv_nsec
        }
    }

    private enum Inspection {
        case code(FileFingerprint)
        case failure(SignatureStatus, Int32?)
    }

    private static func inspect(_ path: String) -> Inspection {
        var st = stat()
        guard stat(path, &st) == 0 else {
            let code = errno
            return .failure(code == ENOENT || code == ENOTDIR ? .notFound : .unreadable, code)
        }
        switch st.st_mode & S_IFMT {
        case S_IFREG:
            guard access(path, R_OK) == 0 else { return .failure(.unreadable, errno) }
            return .code(FileFingerprint(st))
        case S_IFDIR:
            // A bundle. A plain directory is not code, and calling it "unsigned"
            // would be an answer to a question nobody asked.
            let base = path as NSString
            let isBundle = !base.pathExtension.isEmpty
                || ["Contents", "Info.plist", "Versions", "_CodeSignature"].contains {
                    PathUtilities.exists(base.appendingPathComponent($0))
                }
            return isBundle ? .code(FileFingerprint(st)) : .failure(.notRegularFile, nil)
        default:
            return .failure(.notRegularFile, nil)
        }
    }

    // MARK: - Internal verification

    private func performVerification(path: String) -> SigningInfo {
        // NOTE: stderr is deliberately left alone.
        //
        // This used to `dup2` /dev/null over fd 2 to hide Security.framework's
        // validation chatter, saving and restoring the descriptor per call. Under
        // the coordinator's 12-way concurrency that races: a later caller can
        // snapshot fd 2 while it already points at /dev/null and then "restore"
        // that, permanently discarding the process's stderr — which is where the
        // CLI writes its banner, progress and "written to <path>" confirmation, and
        // where a test harness collects results. Reference-counting fixed the race
        // but not the fact that a library should not redirect a process-global
        // descriptor at all. The chatter is cosmetic; losing stderr is not.

        // Resolve links first. Given a link to an app's executable, such as the one
        // Epson installs in `/usr/libexec/cups/backend`, Security.framework looks for
        // the bundle around the *link*, does not find the sealed Info.plist, and
        // reports a valid signature as modified.
        let realPath = realpath(path, nil).map { resolved in
            defer { free(resolved) }
            return String(cString: resolved)
        } ?? path
        let url = URL(fileURLWithPath: realPath) as CFURL
        var staticCode: SecStaticCode?

        let createStatus = SecStaticCodeCreateWithPath(url, SecCSFlags(), &staticCode)
        guard createStatus == errSecSuccess, let code = staticCode else {
            return .failure(Self.status(for: createStatus), code: createStatus)
        }

        // Validate the signature itself. Stronger than a basic check:
        //   - kSecCSCheckAllArchitectures: validate every slice of a universal
        //     binary, not just the host-native one. Without it, a fat Mach-O
        //     with a good arm64 slice and a tampered x86_64 slice verifies clean
        //     on Apple Silicon while Rosetta happily runs the bad slice.
        //   - kSecCSStrictValidate: catch resource-envelope tricks.
        // kSecCSCheckNestedCode is deliberately omitted — it is very slow on
        // large app bundles and we verify nested helpers as their own items.
        var flags = Self.validationFlags
        let validityStatus = SecStaticCodeCheckValidity(code, flags, nil)
        if validityStatus == errSecCSWeakResourceRules {
            // A valid signature whose resource envelope uses legacy custom omit
            // rules. XProtect ships this way (it updates its own definitions in
            // place), and was reported as *unsigned*, which also kept it visible
            // with Apple items hidden. Re-check with the main executable still
            // under strict validation, so appended or altered code is caught
            // exactly as before, but without the resource envelope; and accept
            // it only as Apple's own platform signature.
            flags = Self.weakResourceRulesValidationFlags
            guard Self.satisfies(code, Requirements.shared.appleAnchor, flags: flags) else {
                return .failure(.untrusted, code: validityStatus)
            }
        } else if validityStatus != errSecSuccess {
            var status = Self.status(for: validityStatus)
            if status == .untrusted {
                // Strict validation stops at the first objection. Ask again
                // without it, so an obsolete seal does not mask altered code.
                let relaxed = SecStaticCodeCheckValidity(
                    code, SecCSFlags(rawValue: kSecCSCheckAllArchitectures), nil
                )
                if relaxed != errSecSuccess { status = Self.status(for: relaxed) }
            }
            return .failure(status, code: validityStatus)
        }

        var cfInfo: CFDictionary?
        let infoStatus = SecCodeCopySigningInformation(
            code, SecCSFlags(rawValue: kSecCSSigningInformation), &cfInfo
        )

        guard infoStatus == errSecSuccess, let info = cfInfo as? [String: Any] else {
            return SigningInfo(isSigned: true, status: .untrusted, statusCode: infoStatus)
        }

        let claimedTeamID = info[kSecCodeInfoTeamIdentifier as String] as? String

        // Display-only. Never used for a trust decision — see the type doc.
        var authorities: [String] = []
        if let certs = info[kSecCodeInfoCertificates as String] as? [Any] {
            for element in certs {
                let ref = element as CFTypeRef
                guard CFGetTypeID(ref) == SecCertificateGetTypeID() else { continue }
                let cert = unsafeDowncast(ref as AnyObject, to: SecCertificate.self)
                if let name = SecCertificateCopySubjectSummary(cert) as? String {
                    authorities.append(name)
                }
            }
        }

        // The authoritative trust checks, evaluated by Security.framework.
        //
        //   "anchor apple"         → signed by Apple itself (platform binaries).
        //   "anchor apple generic" → chains to an Apple root, i.e. Developer ID.
        //   "notarized"            → carries a valid notarization ticket.
        //
        // Apple platform binaries are signed, not notarized — notarization is
        // for third-party software — so `anchor apple` implies trusted without
        // implying a notarization ticket exists.
        let isAppleSigned = Self.satisfies(code, Requirements.shared.appleAnchor, flags: flags)
        let isAppleIssued = Self.satisfies(code, Requirements.shared.appleGenericAnchor, flags: flags)
        let isNotarized = Self.satisfies(code, Requirements.shared.notarized, flags: flags)

        // Ad-hoc: a valid signature with no identity behind it at all. Read from the
        // signature's own flag. The previous test ("not Apple-issued, and no team
        // identifier") was defeated by `codesign -s - --team-identifier X`, which
        // then displayed as "Signed by team X".
        let signatureFlags = (info[kSecCodeInfoFlags as String] as? NSNumber)?.uint32Value ?? 0
        let isAdHoc = signatureFlags & Self.adHocFlag != 0

        // The team identifier is just a string in the signature. It means something
        // only when Apple issued the certificate that signed it.
        let isIdentityProven = !isAdHoc && (isAppleSigned || isAppleIssued)
        let teamID = isIdentityProven ? claimedTeamID : nil

        let status: SignatureStatus = isAdHoc ? .adHoc : (isIdentityProven ? .valid : .untrusted)

        let notarization: NotarizationStatus = {
            if isNotarized { return .notarized }
            if isAppleSigned || !isIdentityProven { return .notApplicable }
            if Self.satisfies(code, Requirements.shared.macAppStore, flags: flags) {
                return .appStore
            }
            // A ticket can be stapled to a bundle but not to a bare executable, so
            // for the latter "no ticket here" says nothing about notarization.
            let format = info[kSecCodeInfoFormat as String] as? String ?? ""
            if format.hasPrefix("Mach-O"),
               Self.satisfies(code, Requirements.shared.developerID, flags: flags) {
                return .unknownOffline
            }
            return .notNotarized
        }()

        let bundleID = info[kSecCodeInfoIdentifier as String] as? String

        var cdHash: String?
        if let uniqueID = info[kSecCodeInfoUnique as String] as? Data {
            cdHash = uniqueID.map { String(format: "%02x", $0) }.joined()
        }

        return SigningInfo(
            isSigned: true,
            isAppleSigned: isAppleSigned,
            isNotarized: isNotarized,
            isAdHocSigned: isAdHoc,
            teamIdentifier: teamID,
            signingAuthority: authorities,
            bundleIdentifier: bundleID,
            cdHash: cdHash,
            entitlements: Self.riskyEntitlements(in: info),
            status: status,
            notarization: notarization,
            claimedTeamIdentifier: teamID == nil ? claimedTeamID : nil
        )
    }

    /// `kSecCodeSignatureAdhoc`.
    private static let adHocFlag: UInt32 = 0x0002

    /// Sort a Security.framework failure into the question it answers.
    static func status(for code: OSStatus) -> SignatureStatus {
        switch code {
        case errSecSuccess:
            return .valid
        case errSecCSUnsigned:
            return .unsigned
        case -2_147_409_652, // CSSMERR_TP_CERT_REVOKED
             -66_992:        // errSecCSRevokedNotarization
            return .revoked
        case errSecCSSignatureNotVerifiable, errSecCSInternalError:
            return .unreadable
        case errSecCSStaticCodeNotFound:
            return .notFound
        case errSecCSWeakResourceRules, errSecCSWeakResourceEnvelope,
             errSecCSUnsealedAppRoot, errSecCSUnsealedFrameworkRoot,
             errSecCSAmbiguousBundleFormat, errSecCSInvalidAssociatedFileData,
             errSecCSDSStoreSymlink, errSecCSInvalidSymlink,
             errSecCSSignatureUnsupported, errSecCSUnsupportedDigestAlgorithm,
             errSecCSSignatureUntrusted,
             -2_147_409_655,  // CSSMERR_TP_CERTIFICATE_CANT_OPERATE
             -2_147_409_654,  // CSSMERR_TP_CERT_EXPIRED
             -2_147_409_653,  // CSSMERR_TP_CERT_NOT_VALID_YET
             -2_147_409_646,  // CSSMERR_TP_INVALID_ANCHOR_CERT
             -2_147_409_622:  // CSSMERR_TP_NOT_TRUSTED
            return .untrusted
        case errSecCSBadObjectFormat, errSecCSBadBundleFormat, errSecCSNoMainExecutable,
             errSecCSNotSupported:
            // Not something that can carry a signature at all.
            return .unsigned
        case 100_002, 100_020: // ENOENT, ENOTDIR as errSecErrnoBase + errno
            return .notFound
        case 100_000...100_255:
            return .unreadable
        default:
            // A signature exists and the code does not match it.
            return .invalid
        }
    }

    private static let validationFlags = SecCSFlags(
        rawValue: kSecCSCheckAllArchitectures | kSecCSStrictValidate
    )

    /// Strict validation of every slice of the executable, without the resource
    /// envelope. Used only for Apple code reporting `errSecCSWeakResourceRules`.
    private static let weakResourceRulesValidationFlags = SecCSFlags(
        rawValue: kSecCSCheckAllArchitectures | kSecCSStrictValidate | kSecCSDoNotValidateResources
    )

    /// Evaluate a pre-built code requirement against the binary.
    private static func satisfies(
        _ code: SecStaticCode,
        _ requirement: SecRequirement?,
        flags: SecCSFlags
    ) -> Bool {
        guard let requirement else { return false }
        return SecStaticCodeCheckValidity(code, flags, requirement) == errSecSuccess
    }

    /// Entitlements that materially widen a binary's attack surface. A notarized
    /// binary carrying these is a legitimate injection target, so the risk model
    /// must be able to see them rather than capping on notarization alone.
    private static let dangerousEntitlements: Set<String> = [
        "com.apple.security.cs.disable-library-validation",
        "com.apple.security.cs.allow-dyld-environment-variables",
        "com.apple.security.cs.allow-unsigned-executable-memory",
        "com.apple.security.cs.disable-executable-page-protection",
        "com.apple.security.cs.allow-jit",
        "com.apple.security.get-task-allow",
        "com.apple.security.cs.debugger",
    ]

    private static func riskyEntitlements(in info: [String: Any]) -> [String] {
        guard let data = info[kSecCodeInfoEntitlementsDict as String] as? [String: Any] else {
            return []
        }
        var found: [String] = []
        for (key, value) in data {
            let isEnabled = (value as? Bool) ?? ((value as? NSNumber)?.boolValue ?? false)
            guard isEnabled else { continue }
            if dangerousEntitlements.contains(key) || key.hasPrefix("com.apple.private.") {
                found.append(key)
            }
        }
        return found.sorted()
    }
}

// MARK: - Requirement cache

/// Code requirements are immutable once built and safe to evaluate concurrently,
/// so build each one once for the process lifetime.
private final class Requirements: @unchecked Sendable {
    static let shared = Requirements()

    let appleAnchor: SecRequirement?
    let appleGenericAnchor: SecRequirement?
    let notarized: SecRequirement?
    let developerID: SecRequirement?
    let macAppStore: SecRequirement?

    private init() {
        appleAnchor = Self.make("anchor apple")
        appleGenericAnchor = Self.make("anchor apple generic")
        notarized = Self.make("notarized")
        // Apple's documented certificate markers: the Developer ID CA and
        // Developer ID Application leaf, and the Mac App Store signing leaf.
        developerID = Self.make(
            "anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] "
                + "and certificate leaf[field.1.2.840.113635.100.6.1.13]"
        )
        macAppStore = Self.make(
            "anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.9]"
        )
    }

    private static func make(_ text: String) -> SecRequirement? {
        var requirement: SecRequirement?
        guard SecRequirementCreateWithString(text as CFString, SecCSFlags(), &requirement)
            == errSecSuccess else { return nil }
        return requirement
    }
}

// MARK: - Cache types

private final class CacheEntry {
    let fingerprint: SigningVerifier.FileFingerprint
    let info: SigningInfo
    init(fingerprint: SigningVerifier.FileFingerprint, info: SigningInfo) {
        self.fingerprint = fingerprint
        self.info = info
    }
}

/// Thread-safe wrapper for NSCache. NSCache is documented as thread-safe.
private final class InMemoryCache: @unchecked Sendable {
    private let storage = NSCache<NSString, CacheEntry>()

    func object(forKey key: NSString) -> CacheEntry? {
        storage.object(forKey: key)
    }

    func setObject(_ obj: CacheEntry, forKey key: NSString) {
        storage.setObject(obj, forKey: key)
    }

    func removeAll() {
        storage.removeAllObjects()
    }
}
