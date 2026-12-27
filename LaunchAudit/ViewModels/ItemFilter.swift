import Foundation

/// The views use the same per-item signature verdict as the command line and the
/// exporters, so the table, inspector, dashboard and reports cannot disagree.
typealias SigningState = SignatureSummary

extension SignatureSummary {
    /// Order for the Signed column, least trustworthy first.
    var sortKey: Int { sortOrder }
}

extension PersistenceItem {
    var signingState: SigningState { signatureSummary }
}

enum RiskFilter: Hashable, Codable, Sendable {
    case any
    /// A floor, chosen from the Filter menu.
    case atLeast(RiskLevel)
    /// One level only, chosen by clicking that level on the dashboard. Using the
    /// floor there meant "High 5" opened a list of 8.
    case exactly(RiskLevel)

    func matches(_ level: RiskLevel) -> Bool {
        switch self {
        case .any: return true
        case .atLeast(let floor): return level >= floor
        case .exactly(let only): return level == only
        }
    }

    var description: String? {
        switch self {
        case .any: return nil
        case .atLeast(let level): return "\(level.displayName) risk and above"
        case .exactly(let level): return "\(level.displayName) risk only"
        }
    }
}

enum SigningFilter: String, Hashable, Codable, CaseIterable, Sendable {
    case any, unsigned, failed, adHoc, notNotarized, notarizationUnconfirmed, notVerified

    func matches(_ state: SigningState) -> Bool {
        switch self {
        case .any: return true
        case .unsigned: return state == .unsigned
        case .failed: return state.isFailedSignature
        case .adHoc: return state == .adHoc
        case .notNotarized: return state == .notNotarized
        case .notarizationUnconfirmed: return state == .notarizationUnconfirmed
        case .notVerified: return state == .unverified
        }
    }

    var displayName: String {
        switch self {
        case .any: return "Any Signature"
        case .unsigned: return "Unsigned"
        case .failed: return "Modified, Revoked, or Untrusted"
        case .adHoc: return "Ad-hoc"
        case .notNotarized: return "Not Notarized"
        case .notarizationUnconfirmed: return "Notarization Not Confirmed Offline"
        case .notVerified: return "Not Verified"
        }
    }
}

enum DeveloperFilter: String, Hashable, Codable, CaseIterable, Sendable {
    case any, thirdParty, unknown

    func matches(_ source: ItemSource) -> Bool {
        switch (self, source) {
        case (.any, _), (.thirdParty, .thirdParty), (.unknown, .unknown): return true
        default: return false
        }
    }

    var displayName: String {
        switch self {
        case .any: return "Any Developer"
        case .thirdParty: return "Identified Third Party"
        case .unknown: return "Unknown Developer"
        }
    }
}

/// Everything narrowing the lists. One value, so clearing or replacing the
/// filters is one change and one recomputation rather than five.
struct ItemFilter: Hashable, Codable, Sendable {
    var hideApple = true
    var risk: RiskFilter = .any
    var signing: SigningFilter = .any
    var developer: DeveloperFilter = .any
    var query = ""

    /// Not `query`: a search left over from last week is a surprise, not a setting.
    private enum CodingKeys: String, CodingKey {
        case hideApple, risk, signing, developer
    }

    /// Every active filter, in words.
    var descriptions: [String] {
        var parts: [String] = []
        if hideApple { parts.append("Apple system items hidden") }
        if let text = risk.description { parts.append(text) }
        if signing != .any { parts.append("Signature: \(signing.displayName)") }
        if developer != .any { parts.append("Developer: \(developer.displayName)") }
        if !query.isEmpty { parts.append("Search: “\(query)”") }
        return parts
    }

    /// Whether the filters below "hide Apple" pass this item.
    func matches(_ item: PersistenceItem, index: ItemIndex) -> Bool {
        risk.matches(item.riskLevel)
            && signing.matches(item.signingState)
            && developer.matches(item.source)
            && index.matches(item, query: ItemIndex.normalize(query))
    }

    /// Whether this item passes the Apple filter.
    ///
    /// A high or critical finding is never hidden: "hide Apple system items" means
    /// "hide the routine OS rows", not "suppress serious findings that happen to
    /// look Apple".
    func allowsApple(_ item: PersistenceItem, index: ItemIndex) -> Bool {
        !hideApple || item.riskLevel >= .high || !index.isApple(item)
    }
}

/// Per-item facts the filters need, worked out once per scan.
///
/// `isVerifiedAppleSoftware` can stat bundles, and matching a search used to
/// compare six fields of every item with a localized search, on each keystroke.
/// Building this blocks on the disk, so the view model does it off the main actor.
struct ItemIndex: Sendable {
    private let appleIDs: Set<PersistenceItem.ID>
    private let searchText: [PersistenceItem.ID: String]

    static let empty = ItemIndex(items: [])

    init(items: [PersistenceItem]) {
        appleIDs = Set(items.lazy.filter(\.isVerifiedAppleSoftware).map(\.id))
        searchText = Dictionary(
            items.map { ($0.id, Self.searchableText(of: $0)) },
            uniquingKeysWith: { first, _ in first }
        )
    }

    func isApple(_ item: PersistenceItem) -> Bool { appleIDs.contains(item.id) }

    /// `query` must already be normalized.
    func matches(_ item: PersistenceItem, query: String) -> Bool {
        query.isEmpty || (searchText[item.id]?.contains(query) ?? false)
    }

    static func normalize(_ text: String) -> String {
        text.trimmingCharacters(in: .whitespacesAndNewlines)
            .folding(options: [.caseInsensitive, .diacriticInsensitive], locale: .current)
    }

    static func searchableText(of item: PersistenceItem) -> String {
        var parts: [String?] = [
            item.name, item.label, item.configPath, item.executablePath,
            item.source.displayName, item.category.displayName,
            // Joined, so a search can span arguments the way they were typed.
            item.arguments.joined(separator: " "),
            item.signingInfo?.teamIdentifier,
            item.signingInfo?.claimedTeamIdentifier,
            item.signingInfo?.bundleIdentifier,
        ]
        parts += item.riskReasons
        for value in item.rawMetadata.values { value.collectStrings(into: &parts) }
        return normalize(parts.compactMap { $0 }.joined(separator: "\n"))
    }
}

private extension PlistValue {
    /// Every string inside, including nested dictionary keys: a Mach service's name
    /// is a key. Top-level keys are the caller's and are left out, or searching for
    /// "program" would match every launchd job.
    func collectStrings(into parts: inout [String?]) {
        switch self {
        case .string(let text): parts.append(text)
        case .array(let values): values.forEach { $0.collectStrings(into: &parts) }
        case .dictionary(let entries):
            for (key, value) in entries {
                parts.append(key)
                value.collectStrings(into: &parts)
            }
        default: break
        }
    }
}
