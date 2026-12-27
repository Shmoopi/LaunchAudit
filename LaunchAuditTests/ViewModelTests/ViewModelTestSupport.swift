import ServiceManagement
import XCTest
@testable import LaunchAudit

/// Stands in for `PrivilegeBroker`, so no test registers a root daemon.
final class FakeHelper: HelperManaging, @unchecked Sendable {
    private let lock = NSLock()
    private var _status: SMAppService.Status
    private var _installs = 0
    private var _removals = 0
    private let statusAfterInstall: SMAppService.Status
    private let removalError: Error?

    init(
        status: SMAppService.Status = .notRegistered,
        statusAfterInstall: SMAppService.Status = .enabled,
        removalError: Error? = nil
    ) {
        _status = status
        self.statusAfterInstall = statusAfterInstall
        self.removalError = removalError
    }

    var installs: Int { lock.withLock { _installs } }
    var removals: Int { lock.withLock { _removals } }
    var status: SMAppService.Status {
        get { lock.withLock { _status } }
        set { lock.withLock { _status = newValue } }
    }

    func installHelperIfNeeded() async throws -> SMAppService.Status {
        lock.withLock {
            _installs += 1
            if _status != .enabled { _status = statusAfterInstall }
            return _status
        }
    }

    func currentStatus() async -> SMAppService.Status { status }

    func unregisterHelper() async throws -> SMAppService.Status {
        if let removalError { throw removalError }
        return lock.withLock {
            _removals += 1
            _status = .notRegistered
            return _status
        }
    }
}

struct FakeScanner: PersistenceScanner {
    let category: PersistenceCategory
    var displayName: String { category.displayName }
    var requiresPrivilege: Bool { false }
    var scanPaths: [String] { [] }
    var items: [PersistenceItem] = []
    /// Never finishes unless cancelled.
    var hangs = false

    func scan() async throws -> ScanOutcome {
        if hangs { try await Task.sleep(for: .seconds(60)) }
        return ScanOutcome(items: items)
    }
}

@MainActor
class ViewModelTestCase: XCTestCase {
    private var suiteName = ""
    private(set) var defaults = UserDefaults()

    override func setUp() async throws {
        suiteName = "LaunchAuditTests." + UUID().uuidString
        defaults = UserDefaults(suiteName: suiteName)!
    }

    override func tearDown() async throws {
        defaults.removePersistentDomain(forName: suiteName)
    }

    func makeViewModel(
        scanners: [any PersistenceScanner] = [], helper: FakeHelper = FakeHelper()
    ) -> ScanViewModel {
        ScanViewModel(
            coordinator: ScanCoordinator(
                scanners: scanners, hostname: { "test" }, verification: { _ in .unsigned }
            ),
            helper: helper,
            defaults: defaults
        )
    }

    nonisolated func item(
        _ name: String,
        category: PersistenceCategory = .launchAgents,
        label: String? = nil,
        config: String? = nil,
        executable: String? = nil,
        arguments: [String] = [],
        signing: SigningInfo? = nil,
        risk: RiskLevel = .low,
        reasons: [String] = [],
        source: ItemSource = .unknown,
        metadata: [String: PlistValue] = [:]
    ) -> PersistenceItem {
        PersistenceItem(
            category: category, name: name, label: label,
            configPath: config ?? "/Users/test/Library/LaunchAgents/\(name).plist",
            executablePath: executable, arguments: arguments, signingInfo: signing,
            riskLevel: risk, riskReasons: reasons, source: source, rawMetadata: metadata
        )
    }

    /// Something the "hide Apple" filter hides.
    nonisolated func appleItem(_ name: String, risk: RiskLevel = .informational) -> PersistenceItem {
        item(name, category: .launchDaemons,
             config: "/System/Library/LaunchDaemons/\(name).plist", risk: risk, source: .apple)
    }

    nonisolated func result(
        _ items: [PersistenceItem], errors: [ScanError] = [],
        scanned: Set<PersistenceCategory> = Set(PersistenceCategory.allCases),
        isPartial: Bool = false
    ) -> ScanResult {
        ScanResult(hostname: "test", items: items, errors: errors, scanDuration: 1,
                   scannedCategories: scanned, isPartial: isPartial)
    }
}
