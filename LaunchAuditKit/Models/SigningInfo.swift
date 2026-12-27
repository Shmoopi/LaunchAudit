import Foundation

/// Outcome of checking a code signature.
///
/// `SigningInfo.isSigned` alone cannot tell "never signed" from "was signed, then
/// altered" or "could not be read", which call for very different reactions.
public enum SignatureStatus: String, Codable, Hashable, Sendable, CaseIterable {
    /// Valid, with an identity Apple issued (or Apple's own).
    case valid
    /// Valid, but anonymous.
    case adHoc
    /// No signature.
    case unsigned
    /// A signature is present and does not match the code: modified after signing.
    case invalid
    /// The certificate or notarization was revoked.
    case revoked
    /// Signed, but by something that does not establish who the author is: a
    /// self-made or expired certificate, or an obsolete seal that leaves parts of
    /// the bundle uncovered.
    case untrusted
    /// The file could not be read, so nothing is known.
    case unreadable
    /// A FIFO, socket, device or plain directory where code was expected.
    case notRegularFile
    /// Verification did not finish in the time allowed.
    case timedOut
    /// Nothing exists at the path.
    case notFound

    /// True when no verdict was reached, as opposed to a bad one.
    public var isUnverifiable: Bool {
        switch self {
        case .unreadable, .notRegularFile, .timedOut, .notFound: return true
        case .valid, .adHoc, .unsigned, .invalid, .revoked, .untrusted: return false
        }
    }

    public var displayName: String {
        switch self {
        case .valid: return "Valid"
        case .adHoc: return "Ad-hoc"
        case .unsigned: return "Unsigned"
        case .invalid: return "Modified after signing"
        case .revoked: return "Revoked"
        case .untrusted: return "Untrusted signer"
        case .unreadable: return "Could not be read"
        case .notRegularFile: return "Not a regular file"
        case .timedOut: return "Verification timed out"
        case .notFound: return "File not found"
        }
    }
}

/// What is known about notarization without going online.
public enum NotarizationStatus: String, Codable, Hashable, Sendable, CaseIterable {
    case notarized
    case notNotarized
    /// Signed with a Developer ID, but no ticket is available locally. A
    /// standalone executable cannot have a ticket stapled to it, so a properly
    /// notarized daemon looks like this until Gatekeeper has seen it. LaunchAudit
    /// makes no network requests, so it says so rather than guessing.
    case unknownOffline
    /// Distributed through the Mac App Store, which reviews and signs instead.
    case appStore
    /// Apple's own software, or nothing validly signed.
    case notApplicable

    public var displayName: String {
        switch self {
        case .notarized: return "Yes"
        case .notNotarized: return "No"
        case .unknownOffline: return "Not confirmed offline"
        case .appStore: return "Mac App Store"
        case .notApplicable: return "Not applicable"
        }
    }
}

public struct SigningInfo: Codable, Hashable, Sendable {
    public let isSigned: Bool
    /// Signed by Apple itself — satisfies the `anchor apple` code requirement.
    /// Never inferred from certificate subject strings.
    public let isAppleSigned: Bool
    /// True only for confirmed notarization. `false` also covers "unknown"; use
    /// `notarization` to tell them apart.
    public let isNotarized: Bool
    public let isAdHocSigned: Bool
    /// Team identifier, present only when Apple issued the signing certificate.
    /// Anyone can put any team identifier in a signature they make themselves;
    /// such a claim is kept in `claimedTeamIdentifier`.
    public let teamIdentifier: String?
    /// Certificate subject summaries, for display only. The subject Common Name
    /// is chosen by the certificate's issuer and must never drive a trust
    /// decision — see `SigningVerifier`.
    public let signingAuthority: [String]
    public let bundleIdentifier: String?
    public let cdHash: String?
    /// Entitlements that widen the binary's attack surface (library-validation
    /// disabled, dyld environment variables allowed, and similar).
    public let entitlements: [String]
    /// Why the signature is or is not acceptable.
    public let status: SignatureStatus
    public let notarization: NotarizationStatus
    /// A team identifier found in a signature that does not prove it.
    public let claimedTeamIdentifier: String?
    /// The Security.framework result behind a failed check, for diagnostics.
    public let statusCode: Int32?

    public init(
        isSigned: Bool,
        isAppleSigned: Bool = false,
        isNotarized: Bool = false,
        isAdHocSigned: Bool = false,
        teamIdentifier: String? = nil,
        signingAuthority: [String] = [],
        bundleIdentifier: String? = nil,
        cdHash: String? = nil,
        entitlements: [String] = [],
        status: SignatureStatus? = nil,
        notarization: NotarizationStatus? = nil,
        claimedTeamIdentifier: String? = nil,
        statusCode: Int32? = nil
    ) {
        self.isSigned = isSigned
        self.isAppleSigned = isAppleSigned
        self.isNotarized = isNotarized
        self.isAdHocSigned = isAdHocSigned
        self.teamIdentifier = teamIdentifier
        self.signingAuthority = signingAuthority
        self.bundleIdentifier = bundleIdentifier
        self.cdHash = cdHash
        self.entitlements = entitlements
        self.status = status ?? Self.inferredStatus(isSigned: isSigned, isAdHoc: isAdHocSigned)
        self.notarization = notarization ?? Self.inferredNotarization(
            isSigned: isSigned, isApple: isAppleSigned, isNotarized: isNotarized
        )
        self.claimedTeamIdentifier = claimedTeamIdentifier
        self.statusCode = statusCode
    }

    private static func inferredStatus(isSigned: Bool, isAdHoc: Bool) -> SignatureStatus {
        if isAdHoc { return .adHoc }
        return isSigned ? .valid : .unsigned
    }

    private static func inferredNotarization(
        isSigned: Bool, isApple: Bool, isNotarized: Bool
    ) -> NotarizationStatus {
        if isNotarized { return .notarized }
        return isSigned && !isApple ? .notNotarized : .notApplicable
    }

    public static let unsigned = SigningInfo(isSigned: false)

    /// A result carrying no identity, only the reason verification failed.
    public static func failure(_ status: SignatureStatus, code: Int32? = nil) -> SigningInfo {
        SigningInfo(isSigned: false, status: status, statusCode: code)
    }

    /// True when the signature is valid and backed by an identity we can trust:
    /// Apple, or an Apple-issued developer certificate.
    public var hasTrustedIdentity: Bool {
        isAppleSigned || teamIdentifier != nil
    }

    /// True when no verdict was reached. Not the same as unsigned.
    public var isUnverifiable: Bool { status.isUnverifiable }

    // Hand-written so reports produced by older versions (which had no
    // `entitlements` key) still decode through `launchaudit export`.
    private enum CodingKeys: String, CodingKey {
        case isSigned, isAppleSigned, isNotarized, isAdHocSigned
        case teamIdentifier, signingAuthority, bundleIdentifier, cdHash, entitlements
        case status, notarization, claimedTeamIdentifier, statusCode
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            isSigned: try c.decode(Bool.self, forKey: .isSigned),
            isAppleSigned: try c.decodeIfPresent(Bool.self, forKey: .isAppleSigned) ?? false,
            isNotarized: try c.decodeIfPresent(Bool.self, forKey: .isNotarized) ?? false,
            isAdHocSigned: try c.decodeIfPresent(Bool.self, forKey: .isAdHocSigned) ?? false,
            teamIdentifier: try c.decodeIfPresent(String.self, forKey: .teamIdentifier),
            signingAuthority: try c.decodeIfPresent([String].self, forKey: .signingAuthority) ?? [],
            bundleIdentifier: try c.decodeIfPresent(String.self, forKey: .bundleIdentifier),
            cdHash: try c.decodeIfPresent(String.self, forKey: .cdHash),
            entitlements: try c.decodeIfPresent([String].self, forKey: .entitlements) ?? [],
            // `try?`: a report from a newer version may use a state unknown here.
            status: try? c.decodeIfPresent(SignatureStatus.self, forKey: .status),
            notarization: try? c.decodeIfPresent(NotarizationStatus.self, forKey: .notarization),
            claimedTeamIdentifier: try c.decodeIfPresent(String.self, forKey: .claimedTeamIdentifier),
            statusCode: try c.decodeIfPresent(Int32.self, forKey: .statusCode)
        )
    }
}
