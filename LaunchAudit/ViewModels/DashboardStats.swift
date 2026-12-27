import Foundation

/// Everything the dashboard draws, computed in one pass when the results or the
/// Apple filter change.
struct DashboardStats {
    private(set) var total = 0
    /// No signature at all. Items that could not be checked, and signatures that
    /// failed, are counted separately.
    private(set) var unsigned = 0
    private(set) var notVerified = 0
    /// Modified after signing, revoked, or signed by someone unproven.
    private(set) var failedSignature = 0
    private(set) var thirdParty = 0
    private(set) var unknownDeveloper = 0
    private(set) var riskCounts: [RiskLevel: Int] = [:]
    /// The ten categories with the most items, largest first.
    private(set) var topCategories: [(category: PersistenceCategory, count: Int)] = []
    /// High and critical items, worst first, capped at twenty.
    private(set) var attentionItems: [PersistenceItem] = []

    init() {}

    init(items: [PersistenceItem]) {
        total = items.count
        var categoryCounts: [PersistenceCategory: Int] = [:]
        var attention: [PersistenceItem] = []
        for item in items {
            riskCounts[item.riskLevel, default: 0] += 1
            categoryCounts[item.category, default: 0] += 1
            // The same rules the filters use, so a card and the list it opens agree.
            let state = item.signingState
            if SigningFilter.unsigned.matches(state) { unsigned += 1 }
            if SigningFilter.notVerified.matches(state) { notVerified += 1 }
            if SigningFilter.failed.matches(state) { failedSignature += 1 }
            if DeveloperFilter.thirdParty.matches(item.source) { thirdParty += 1 }
            if DeveloperFilter.unknown.matches(item.source) { unknownDeveloper += 1 }
            if item.riskLevel >= .high { attention.append(item) }
        }
        topCategories = categoryCounts
            .map { (category: $0.key, count: $0.value) }
            .sorted { lhs, rhs in
                if lhs.count != rhs.count { return lhs.count > rhs.count }
                return lhs.category.displayName < rhs.category.displayName
            }
            .prefix(10)
            .map { $0 }
        attentionItems = attention
            .sorted { $0.riskLevel != $1.riskLevel ? $0.riskLevel > $1.riskLevel : $0.name < $1.name }
            .prefix(20)
            .map { $0 }
    }

    func count(_ level: RiskLevel) -> Int { riskCounts[level] ?? 0 }

    /// (level, count) pairs for the risk donut, without zero-count levels.
    var riskSlices: [(level: RiskLevel, count: Int)] {
        RiskLevel.allCases.compactMap { level in
            let count = count(level)
            return count > 0 ? (level, count) : nil
        }
    }
}
