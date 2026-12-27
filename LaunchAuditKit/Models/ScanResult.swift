import Foundation

public struct ScanResult: Codable, Sendable {
    /// Version of this report's structure, so a consumer can tell which fields to
    /// expect. Existing keys keep their meaning between versions.
    ///
    /// - 2: provenance (`toolVersion`, `ranAsRoot`, `scannedCategories`, filters).
    /// - 3: `isPartial`, `errors[].lostCoverage`, and per-item signature `status`,
    ///   `notarization` and `claimedTeamIdentifier`.
    public static let currentSchemaVersion = 3

    public let schemaVersion: Int
    /// Version of LaunchAudit that produced the report.
    public let toolVersion: String
    public let scanDate: Date
    public let hostname: String
    public let osVersion: String
    public let items: [PersistenceItem]
    public let errors: [ScanError]
    public let scanDuration: TimeInterval
    /// Whether the scan had root privileges. Without it, whole categories are
    /// skipped — a reader needs to know that before trusting "0 items".
    public let ranAsRoot: Bool
    /// Categories this scan actually covered.
    public let scannedCategories: Set<PersistenceCategory>
    /// Whether launchd's override database was readable, i.e. whether `isEnabled`
    /// reflects launchd's real state or just the plist key.
    public let hadAuthoritativeLaunchdState: Bool
    /// Filters applied to produce this report, if any. A filtered export is
    /// otherwise indistinguishable from a full clean scan.
    public let appliedFilters: [String]
    /// True when the scan was stopped before it finished. The items are real but
    /// the absence of one means nothing.
    public let isPartial: Bool

    public init(
        schemaVersion: Int = ScanResult.currentSchemaVersion,
        toolVersion: String = ToolVersion.current,
        scanDate: Date = Date(),
        hostname: String = LocalHost.name(),
        osVersion: String = ProcessInfo.processInfo.operatingSystemVersionString,
        items: [PersistenceItem],
        errors: [ScanError],
        scanDuration: TimeInterval,
        ranAsRoot: Bool = false,
        scannedCategories: Set<PersistenceCategory> = Set(PersistenceCategory.allCases),
        hadAuthoritativeLaunchdState: Bool = false,
        appliedFilters: [String] = [],
        isPartial: Bool = false
    ) {
        self.schemaVersion = schemaVersion
        self.toolVersion = toolVersion
        self.scanDate = scanDate
        self.hostname = hostname
        self.osVersion = osVersion
        self.items = items
        self.errors = errors
        self.scanDuration = scanDuration
        self.ranAsRoot = ranAsRoot
        self.scannedCategories = scannedCategories
        self.hadAuthoritativeLaunchdState = hadAuthoritativeLaunchdState
        self.appliedFilters = appliedFilters
        self.isPartial = isPartial
    }

    /// Copy with a different item set, preserving provenance and recording which
    /// filters produced it.
    public func filtered(
        items newItems: [PersistenceItem],
        describedBy filters: [String]
    ) -> ScanResult {
        ScanResult(
            schemaVersion: schemaVersion,
            toolVersion: toolVersion,
            scanDate: scanDate,
            hostname: hostname,
            osVersion: osVersion,
            items: newItems,
            errors: errors,
            scanDuration: scanDuration,
            ranAsRoot: ranAsRoot,
            scannedCategories: scannedCategories,
            hadAuthoritativeLaunchdState: hadAuthoritativeLaunchdState,
            appliedFilters: appliedFilters + filters,
            isPartial: isPartial
        )
    }

    // MARK: - Computed Summaries

    public var itemsByCategory: [PersistenceCategory: [PersistenceItem]] {
        Dictionary(grouping: items, by: \.category)
    }

    public var itemsByRisk: [RiskLevel: [PersistenceItem]] {
        Dictionary(grouping: items, by: \.riskLevel)
    }

    public func count(of level: RiskLevel) -> Int {
        items.filter { $0.riskLevel == level }.count
    }

    public var criticalCount: Int { count(of: .critical) }
    public var highCount: Int { count(of: .high) }
    public var mediumCount: Int { count(of: .medium) }
    public var lowCount: Int { count(of: .low) }

    public var thirdPartyItems: [PersistenceItem] {
        items.filter { !$0.source.isApple }
    }

    /// Items with no signature at all. A signature that failed its check and one that
    /// could not be checked are different facts, counted separately below.
    public var unsignedItems: [PersistenceItem] {
        items.filter { $0.signatureSummary == .unsigned }
    }

    /// Items whose signature is present but modified, revoked or untrusted.
    public var failedSignatureItems: [PersistenceItem] {
        items.filter { $0.signatureSummary.isFailedSignature }
    }

    /// Items whose signature could not be checked: nothing to check, or the check
    /// did not produce an answer (unreadable, timed out, not a regular file).
    public var unverifiedItems: [PersistenceItem] {
        items.filter { $0.signatureSummary == .unverified }
    }

    /// Categories that produced a permission error, so the reader knows which
    /// results are incomplete rather than clean.
    public var categoriesBlockedByPermissions: Set<PersistenceCategory> {
        Set(errors.filter(\.isPermissionDenied).compactMap(\.category))
    }

    /// Errors that left something unexamined, as opposed to one malformed file.
    public var coverageErrors: [ScanError] { errors.filter(\.lostCoverage) }

    /// True when anything prevented full coverage.
    public var hasCoverageGaps: Bool {
        isPartial || !coverageErrors.isEmpty || !ranAsRoot
    }

    // MARK: - Coding

    private enum CodingKeys: String, CodingKey {
        case schemaVersion, toolVersion, scanDate, hostname, osVersion
        case items, errors, scanDuration, ranAsRoot, scannedCategories
        case hadAuthoritativeLaunchdState, appliedFilters, isPartial
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        schemaVersion = try c.decodeIfPresent(Int.self, forKey: .schemaVersion) ?? 1
        toolVersion = try c.decodeIfPresent(String.self, forKey: .toolVersion) ?? "unknown"
        scanDate = try c.decode(Date.self, forKey: .scanDate)
        hostname = try c.decodeIfPresent(String.self, forKey: .hostname) ?? "unknown"
        osVersion = try c.decodeIfPresent(String.self, forKey: .osVersion) ?? "unknown"
        items = try c.decodeIfPresent([PersistenceItem].self, forKey: .items) ?? []
        errors = try c.decodeIfPresent([ScanError].self, forKey: .errors) ?? []
        scanDuration = try c.decodeIfPresent(TimeInterval.self, forKey: .scanDuration) ?? 0
        ranAsRoot = try c.decodeIfPresent(Bool.self, forKey: .ranAsRoot) ?? false
        scannedCategories = try c.decodeIfPresent(
            Set<PersistenceCategory>.self, forKey: .scannedCategories
        ) ?? Set(PersistenceCategory.allCases)
        hadAuthoritativeLaunchdState = try c.decodeIfPresent(
            Bool.self, forKey: .hadAuthoritativeLaunchdState
        ) ?? false
        appliedFilters = try c.decodeIfPresent([String].self, forKey: .appliedFilters) ?? []
        isPartial = try c.decodeIfPresent(Bool.self, forKey: .isPartial) ?? false
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(schemaVersion, forKey: .schemaVersion)
        try c.encode(toolVersion, forKey: .toolVersion)
        try c.encode(scanDate, forKey: .scanDate)
        try c.encode(hostname, forKey: .hostname)
        try c.encode(osVersion, forKey: .osVersion)
        try c.encode(items, forKey: .items)
        try c.encode(errors, forKey: .errors)
        try c.encode(scanDuration, forKey: .scanDuration)
        try c.encode(ranAsRoot, forKey: .ranAsRoot)
        // Sorted: a set's order changes from one run of the program to the next,
        // which made two exports of the same scan differ.
        try c.encode(
            scannedCategories.sorted { $0.rawValue < $1.rawValue }, forKey: .scannedCategories
        )
        try c.encode(hadAuthoritativeLaunchdState, forKey: .hadAuthoritativeLaunchdState)
        try c.encode(appliedFilters, forKey: .appliedFilters)
        try c.encode(isPartial, forKey: .isPartial)
    }
}

public struct ScanError: Codable, Sendable, Identifiable, Hashable {
    public let id: UUID
    /// `nil` for errors that are not attributable to one category.
    public let category: PersistenceCategory?
    public let path: String?
    public let message: String
    public let isPermissionDenied: Bool
    /// True when a category, or part of one, went unexamined because of this: no
    /// permission, a timeout, a tool that gave no answer, an unreadable directory, a
    /// file that was refused. False when the location was examined and one entry in
    /// it was merely broken, such as a malformed plist that launchd cannot load
    /// either.
    public let lostCoverage: Bool

    /// - Parameter lostCoverage: defaults to true, so a failure nobody classified
    ///   is never mistaken for a clean result.
    public init(
        id: UUID = UUID(),
        category: PersistenceCategory?,
        path: String? = nil,
        message: String,
        isPermissionDenied: Bool = false,
        lostCoverage: Bool = true
    ) {
        self.id = id
        self.category = category
        self.path = path
        self.message = message
        self.isPermissionDenied = isPermissionDenied
        self.lostCoverage = lostCoverage
    }

    private enum CodingKeys: String, CodingKey {
        case id, category, path, message, isPermissionDenied, lostCoverage
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decodeIfPresent(UUID.self, forKey: .id) ?? UUID()
        category = try c.decodeIfPresent(PersistenceCategory.self, forKey: .category)
        path = try c.decodeIfPresent(String.self, forKey: .path)
        message = try c.decode(String.self, forKey: .message)
        isPermissionDenied = try c.decodeIfPresent(
            Bool.self, forKey: .isPermissionDenied
        ) ?? false
        lostCoverage = try c.decodeIfPresent(Bool.self, forKey: .lostCoverage)
            ?? Self.inferredLostCoverage(
                path: path, message: message, isPermissionDenied: isPermissionDenied
            )
    }

    /// For reports written before the flag existed (schema 2 and older). A failure
    /// against one configuration file was a malformed file unless it was denied or
    /// refused; everything else left something unexamined.
    private static func inferredLostCoverage(
        path: String?, message: String, isPermissionDenied: Bool
    ) -> Bool {
        if isPermissionDenied || message.hasPrefix("Refused to") { return true }
        guard let path else { return true }
        return !["plist", "json"].contains((path as NSString).pathExtension)
    }
}
