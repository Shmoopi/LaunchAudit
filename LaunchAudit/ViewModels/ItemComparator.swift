import Foundation

/// A `Sendable` sort comparator for the items table.
///
/// `KeyPathComparator` would be the obvious choice, but `KeyPath` does not conform
/// to `Sendable` (swiftlang/swift#69487), so storing one in main-actor state warns
/// today and fails to compile under the Swift 6 language mode. Selecting the field
/// with an enum keeps the comparator a plain value type, and lets it be saved.
struct ItemComparator: SortComparator, Hashable, Codable, Sendable {
    enum Field: String, Hashable, Codable, Sendable {
        case risk, category, name, status, signing, developer, path
    }

    var field: Field
    var order: SortOrder

    init(_ field: Field, order: SortOrder = .forward) {
        self.field = field
        self.order = order
    }

    /// Applied after the user's own order. Without them, rows of equal risk kept
    /// whatever order the scanners happened to finish in, and moved on every scan.
    static let tiebreakers = [
        ItemComparator(.name), ItemComparator(.path), ItemComparator(.category),
    ]

    func compare(_ lhs: PersistenceItem, _ rhs: PersistenceItem) -> ComparisonResult {
        let result: ComparisonResult
        switch field {
        case .risk:
            result = compareValues(lhs.riskLevel.sortOrder, rhs.riskLevel.sortOrder)
        case .status:
            result = compareValues(lhs.isEnabled ? 1 : 0, rhs.isEnabled ? 1 : 0)
        case .signing:
            result = compareValues(lhs.signingState.sortKey, rhs.signingState.sortKey)
        case .category:
            result = lhs.category.displayName.localizedStandardCompare(rhs.category.displayName)
        case .name:
            result = lhs.name.localizedStandardCompare(rhs.name)
        case .developer:
            result = lhs.source.displayName.localizedStandardCompare(rhs.source.displayName)
        case .path:
            result = (lhs.configPath ?? lhs.executablePath ?? "")
                .localizedStandardCompare(rhs.configPath ?? rhs.executablePath ?? "")
        }
        guard order == .reverse else { return result }
        switch result {
        case .orderedAscending: return .orderedDescending
        case .orderedDescending: return .orderedAscending
        case .orderedSame: return .orderedSame
        }
    }

    private func compareValues(_ lhs: Int, _ rhs: Int) -> ComparisonResult {
        if lhs == rhs { return .orderedSame }
        return lhs < rhs ? .orderedAscending : .orderedDescending
    }
}
