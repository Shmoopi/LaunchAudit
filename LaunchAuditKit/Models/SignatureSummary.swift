import Foundation

/// One verdict per item, from everything `SigningInfo` knows. The command line and
/// the exporters share it, so they cannot describe the same item differently.
public enum SignatureSummary: String, CaseIterable, Hashable, Sendable {
    case apple
    case notarized
    case appStore = "appstore"
    /// Developer ID, but no notarization ticket on this Mac.
    case notarizationUnconfirmed = "unconfirmed"
    case notNotarized = "notnotarized"
    /// Validly signed, and notarization does not apply.
    case signed
    case adHoc = "adhoc"
    case untrusted
    /// Modified after signing.
    case modified
    case revoked
    case unsigned
    /// No verdict. Never to be counted or described as unsigned.
    case unverified

    public init(_ info: SigningInfo?) {
        guard let info else { self = .unverified; return }
        switch info.status {
        case .invalid: self = .modified
        case .revoked: self = .revoked
        case .untrusted: self = .untrusted
        case .adHoc: self = .adHoc
        case .unsigned: self = .unsigned
        case .unreadable, .notRegularFile, .timedOut, .notFound: self = .unverified
        case .valid:
            if info.isAppleSigned { self = .apple; return }
            switch info.notarization {
            case .notarized: self = .notarized
            case .appStore: self = .appStore
            case .unknownOffline: self = .notarizationUnconfirmed
            case .notNotarized: self = .notNotarized
            case .notApplicable: self = .signed
            }
        }
    }

    /// A signature exists and must not be trusted.
    public var isFailedSignature: Bool {
        self == .modified || self == .revoked || self == .untrusted
    }

    /// Short name for a table cell.
    public var title: String {
        switch self {
        case .apple: return "Apple"
        case .notarized: return "Notarized"
        case .appStore: return "App Store"
        case .notarizationUnconfirmed: return "Signed*"
        case .signed: return "Signed"
        case .notNotarized: return "Not notarized"
        case .adHoc: return "Ad-hoc"
        case .untrusted: return "Untrusted"
        case .modified: return "Modified"
        case .revoked: return "Revoked"
        case .unsigned: return "Unsigned"
        case .unverified: return "Not verified"
        }
    }

    public var explanation: String {
        switch self {
        case .apple:
            return "Signed by Apple as part of macOS."
        case .notarized:
            return "Signed by an identified developer and notarized by Apple."
        case .appStore:
            return "Distributed through the Mac App Store, which reviews and signs it."
        case .notarizationUnconfirmed:
            return "Signed by an identified developer. Notarization was not confirmed offline: "
                + "there is no ticket on this Mac, and LaunchAudit does not go online to ask. "
                + "Notarized command-line tools and daemons normally look like this."
        case .notNotarized:
            return "Validly signed by a developer, but not notarized by Apple."
        case .signed:
            return "Validly signed. Notarization does not apply."
        case .adHoc:
            return "Has a signature, but no developer identity behind it."
        case .untrusted:
            return "Signed, but by something that does not prove who the author is, such as a "
                + "self-made or expired certificate."
        case .modified:
            return "The code was changed after it was signed. Treat this as tampering until "
                + "you know otherwise."
        case .revoked:
            return "Apple or the developer revoked this signature, which happens when "
                + "software is found to be malicious or a certificate is stolen."
        case .unsigned:
            return "No code signature."
        case .unverified:
            return "The signature could not be checked. This is not the same as being unsigned: "
                + "the file may be unreadable or missing, or may not be code."
        }
    }

    /// Least trustworthy first.
    public var sortOrder: Int {
        switch self {
        case .modified: return 0
        case .revoked: return 1
        case .untrusted: return 2
        case .unsigned: return 3
        case .adHoc: return 4
        case .unverified: return 5
        case .notNotarized: return 6
        case .notarizationUnconfirmed: return 7
        case .signed: return 8
        case .notarized: return 9
        case .appStore: return 10
        case .apple: return 11
        }
    }
}

extension PersistenceItem {
    public var signatureSummary: SignatureSummary { SignatureSummary(signingInfo) }
}
