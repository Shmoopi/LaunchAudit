import Accessibility
import Foundation
import Observation
import ServiceManagement

/// The part of `PrivilegeBroker` the view model uses, so tests can stand in for it
/// instead of registering a root daemon on the machine running them.
protocol HelperManaging: Sendable {
    func installHelperIfNeeded() async throws -> SMAppService.Status
    func currentStatus() async -> SMAppService.Status
    func unregisterHelper() async throws -> SMAppService.Status
}

extension PrivilegeBroker: HelperManaging {}

/// How completely the last scan looked at one category.
enum CategoryCoverage: Equatable {
    case complete
    /// Could not be read without administrator access or another permission.
    case blocked
    /// Something else went wrong, such as a timeout.
    case failed
    /// The scan was stopped before reaching it.
    case notScanned
}

@MainActor
@Observable
final class ScanViewModel {

    // MARK: Results

    private(set) var lastResult: ScanResult?
    private(set) var isScanning = false
    /// Stop was pressed and the scan has not finished winding down.
    private(set) var isCancelling = false
    /// Something about the results on screen that is worth saying but is not an
    /// error, such as "that scan was stopped; these are the previous results".
    var notice: String?
    /// Set when something the user asked for failed. Rendered as an alert.
    var alert: UserFacingAlert?

    /// Scan progress lives in its own object so the 10 Hz updates during a scan
    /// redraw only the progress indicator.
    let scanProgress = ScanProgressModel()

    // MARK: Derived results
    //
    // Stored rather than computed, so each is worked out once when an input
    // changes and views are invalidated only by the ones they read.

    /// Results after the Apple filter alone; what the dashboard describes.
    private(set) var displayItems: [PersistenceItem] = []
    /// Results after every filter, in the table's sort order.
    private(set) var filteredItems: [PersistenceItem] = []
    private(set) var dashboardStats = DashboardStats()
    /// How many items match the search text alone, ignoring the other filters.
    private(set) var searchMatchCount = 0
    private var filteredByCategory: [PersistenceCategory: [PersistenceItem]] = [:]
    private var unfilteredCountByCategory: [PersistenceCategory: Int] = [:]
    private var highestRiskByCategory: [PersistenceCategory: RiskLevel] = [:]
    private var coverageByCategory: [PersistenceCategory: CategoryCoverage] = [:]
    @ObservationIgnored private var itemsByID: [PersistenceItem.ID: PersistenceItem] = [:]
    @ObservationIgnored private var index = ItemIndex.empty

    // MARK: Filters and sorting

    var filter = ItemFilter() {
        didSet {
            guard filter != oldValue else { return }
            if filter.hideApple != oldValue.hideApple { recomputeDisplayItems() }
            recomputeFilteredItems()
            save(filter, forKey: Keys.filter)
        }
    }

    /// What is in the search field. Reaches `filter.query` after a short pause.
    var searchText = "" {
        didSet { if searchText != oldValue { searchTextDidChange() } }
    }

    var sortOrder = ScanViewModel.defaultSortOrder {
        didSet {
            guard sortOrder != oldValue else { return }
            recomputeFilteredItems()
            save(sortOrder, forKey: Keys.sortOrder)
        }
    }

    var hideEmptyCategories = true {
        didSet { defaults.set(hideEmptyCategories, forKey: Keys.hideEmptyCategories) }
    }

    static let defaultSortOrder = [ItemComparator(.risk, order: .reverse)]

    // MARK: Navigation

    var sidebarSelection: SidebarSelection? = .dashboard {
        didSet { if sidebarSelection != oldValue { dropHiddenSelection() } }
    }
    private(set) var selectedItemIDs: Set<PersistenceItem.ID> = []
    var isInspectorPresented = false
    /// A row the list should bring into view, then clear.
    var scrollTarget: PersistenceItem.ID?
    /// Incremented to ask the search field to take focus.
    private(set) var searchFocusRequests = 0

    // MARK: Presentation

    var isWelcomePresented = false
    var isExportPresented = false
    var isConfirmingHelperInstall = false
    var isConfirmingHelperRemoval = false
    var exportFormat: ExportFormat = .json
    var exportScope: ExportScope = .everything

    // MARK: Privileged helper

    var privilegeStatus: PrivilegeStatus = .unknown
    private var isPrivilegeBannerDismissed = false

    // MARK: Dependencies

    @ObservationIgnored private let coordinator: ScanCoordinator
    @ObservationIgnored private let helper: any HelperManaging
    @ObservationIgnored private let defaults: UserDefaults
    @ObservationIgnored private(set) var scanTask: Task<Void, Never>?
    @ObservationIgnored private var searchDebounce: Task<Void, Never>?

    private enum Keys {
        static let filter = "itemFilter"
        static let sortOrder = "itemSortOrder"
        static let hideEmptyCategories = "hideEmptyCategories"
        static let hasSeenWelcome = "hasSeenWelcome"
        static let helperOptIn = "privilegedHelperOptIn"
        static let helperOfferDismissed = "privilegedHelperOfferDismissed"
    }

    init(
        coordinator: ScanCoordinator = ScanCoordinator(),
        helper: any HelperManaging = PrivilegeBroker.shared,
        defaults: UserDefaults = .standard
    ) {
        self.coordinator = coordinator
        self.helper = helper
        self.defaults = defaults
        // Property observers do not run during initialization.
        filter = load(ItemFilter.self, forKey: Keys.filter) ?? ItemFilter()
        if let saved = load([ItemComparator].self, forKey: Keys.sortOrder), !saved.isEmpty {
            sortOrder = saved
        }
        hideEmptyCategories = defaults.object(forKey: Keys.hideEmptyCategories) as? Bool ?? true
    }

    private func save<T: Encodable>(_ value: T, forKey key: String) {
        if let data = try? JSONEncoder().encode(value) { defaults.set(data, forKey: key) }
    }

    private func load<T: Decodable>(_ type: T.Type, forKey key: String) -> T? {
        defaults.data(forKey: key).flatMap { try? JSONDecoder().decode(type, from: $0) }
    }

    // MARK: - Welcome

    /// Show the welcome sheet on the first launch only.
    func presentWelcomeIfNeeded() {
        if !defaults.bool(forKey: Keys.hasSeenWelcome) { isWelcomePresented = true }
    }

    func dismissWelcome() {
        defaults.set(true, forKey: Keys.hasSeenWelcome)
        isWelcomePresented = false
    }

    /// Start the first scan, installing the helper only if the user turned it on.
    func beginAudit(useHelper: Bool) {
        dismissWelcome()
        if useHelper { setHelperOptIn(true) }
        startScan()
    }

    // MARK: - Scanning

    /// Start a scan, unless one is running. The only way in, so that every scan
    /// can be stopped with `cancelScan()`.
    func startScan() {
        guard !isScanning else { return }
        // Set here rather than in the task, or a second click before the task's
        // first step would start another.
        isScanning = true
        isCancelling = false
        notice = nil
        scanProgress.reset()
        scanTask = Task { await runScan() }
    }

    func cancelScan() {
        guard isScanning, !isCancelling else { return }
        isCancelling = true
        scanProgress.markStopping()
        scanTask?.cancel()
    }

    private func runScan() async {
        defer {
            isScanning = false
            isCancelling = false
        }

        #if DEMO_MODE
        try? await Task.sleep(for: .seconds(1.5))
        let result = DemoDataProvider.makeScanResult()
        #else
        await prepareHelperForScan()

        // Mirror the coordinator's progress into the progress model.
        let mirror = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else { return }
                if !self.isCancelling { self.scanProgress.update(from: self.coordinator.progress) }
                try? await Task.sleep(for: .milliseconds(100))
            }
        }
        let result = await coordinator.performFullScan()
        mirror.cancel()
        #endif

        // Stats files, so not on the main actor.
        let index = await Task.detached { ItemIndex(items: result.items) }.value
        finishScan(with: result, index: index)
    }

    /// Adopt a finished scan's result, or keep the previous one if the scan was
    /// stopped and there is a complete one to keep.
    func finishScan(with result: ScanResult, index: ItemIndex? = nil) {
        if result.isPartial, let previous = lastResult, !previous.isPartial {
            let time = previous.scanDate.formatted(date: .abbreviated, time: .shortened)
            notice = "Scan stopped. Still showing the complete results from \(time)."
            announce("Scan stopped. Previous results kept.")
            return
        }
        show(result, index: index ?? ItemIndex(items: result.items))
        let count = result.items.count
        let items = count == 1 ? "1 item" : "\(count) items"
        announce(result.isPartial
                 ? "Scan stopped. Partial results: \(items) found."
                 : "Scan complete. \(items) found, \(dashboardStats.count(.critical)) critical, "
                    + "\(dashboardStats.count(.high)) high risk.")
    }

    private func show(_ result: ScanResult, index: ItemIndex) {
        let previouslySelected = selectedItems
        lastResult = result
        self.index = index
        itemsByID = Dictionary(result.items.map { ($0.id, $0) }, uniquingKeysWith: { a, _ in a })
        unfilteredCountByCategory = result.items.reduce(into: [:]) { $0[$1.category, default: 0] += 1 }
        coverageByCategory = Self.coverage(of: result)
        // Every item has a new ID, so carry the selection over by what it refers to.
        selectedItemIDs = Self.resolve(previouslySelected, in: result.items)
        recomputeDisplayItems()
        recomputeFilteredItems()
    }

    private func announce(_ message: String) {
        AccessibilityNotification.Announcement(message).post()
    }

    private static func coverage(
        of result: ScanResult
    ) -> [PersistenceCategory: CategoryCoverage] {
        let blocked = result.categoriesBlockedByPermissions
        let failed = Set(result.errors.compactMap(\.category))
        return Dictionary(uniqueKeysWithValues: PersistenceCategory.allCases.map { category in
            if blocked.contains(category) { return (category, .blocked) }
            if failed.contains(category) { return (category, .failed) }
            if !result.scannedCategories.contains(category) { return (category, .notScanned) }
            return (category, .complete)
        })
    }

    // MARK: - Privileged helper

    /// Whether the user has chosen to use the helper.
    ///
    /// `nil` until they have said either way. Someone who approved it in System
    /// Settings before this was recorded has plainly chosen it; see
    /// `refreshHelperStatus`.
    private var helperOptIn: Bool? { defaults.object(forKey: Keys.helperOptIn) as? Bool }

    private func setHelperOptIn(_ value: Bool) {
        defaults.set(value, forKey: Keys.helperOptIn)
        defaults.removeObject(forKey: Keys.helperOfferDismissed)
        isPrivilegeBannerDismissed = false
    }

    /// Register the helper if, and only if, the user opted in. Errors are not
    /// fatal: the affected categories report their own coverage gaps.
    private func prepareHelperForScan() async {
        resetPrivilegeBannerDismissal()
        if helperOptIn == true {
            await installHelper()
        } else {
            await refreshHelperStatus()
        }
    }

    private func installHelper() async {
        do {
            // Registering is not approval, so go by the status afterwards.
            privilegeStatus = Self.privilegeStatus(try await helper.installHelperIfNeeded())
        } catch PrivilegeBrokerError.requiresApproval {
            privilegeStatus = .requiresApproval
        } catch {
            privilegeStatus = .failed(error.localizedDescription)
        }
    }

    private static func privilegeStatus(_ status: SMAppService.Status) -> PrivilegeStatus {
        switch status {
        case .enabled: return .enabled
        case .requiresApproval: return .requiresApproval
        default: return .failed("macOS did not register the helper.")
        }
    }

    /// Re-read the helper's status without registering anything. Called when the
    /// app becomes active, because approval happens in System Settings.
    func refreshHelperStatus() async {
        let previous = privilegeStatus
        switch await helper.currentStatus() {
        case .enabled:
            privilegeStatus = .enabled
        case .requiresApproval where helperOptIn == true:
            privilegeStatus = .requiresApproval
        default:
            guard helperOptIn == true else {
                privilegeStatus = .notInstalled
                return
            }
            // Opted in but not registered. Only an attempt to register can say
            // more, and that is the next scan's job.
            return
        }
        if privilegeStatus == .enabled, previous == .requiresApproval, !isScanning,
           lastResult?.categoriesBlockedByPermissions.isEmpty == false {
            notice = "The privileged helper is ready. Scan again for full coverage."
        }
    }

    /// The user asked for the helper, having been told what it does.
    func turnOnHelper() async {
        setHelperOptIn(true)
        await installHelper()
        switch privilegeStatus {
        case .enabled: startScan()
        case .requiresApproval: openLoginItemsSettings()
        default: break
        }
    }

    var canRemoveHelper: Bool {
        !isScanning && (privilegeStatus == .enabled || privilegeStatus == .requiresApproval)
    }

    /// Remove the helper, and remember it so that scanning does not bring it back.
    func removeHelper() async {
        do {
            let status = try await helper.unregisterHelper()
            guard status != .enabled else {
                throw PrivilegeBrokerError.operationFailed("macOS still lists the helper as enabled.")
            }
            setHelperOptIn(false)
            privilegeStatus = .notInstalled
            notice = "The privileged helper was removed. Scans will run without it."
        } catch {
            alert = UserFacingAlert(
                title: "The Helper Could Not Be Removed",
                message: error.localizedDescription
                    + "\n\nYou can turn it off in System Settings → General → "
                    + "Login Items & Extensions."
            )
        }
    }

    /// True when the UI should say that some areas could not be read.
    var shouldShowPrivilegeBanner: Bool {
        guard !isPrivilegeBannerDismissed else { return false }
        switch privilegeStatus {
        case .requiresApproval, .failed: return true
        // An offer, not a problem: declined once is declined until they change it.
        case .notInstalled: return !defaults.bool(forKey: Keys.helperOfferDismissed)
        case .unknown, .enabled: return false
        }
    }

    var privilegeFailureMessage: String? {
        if case .failed(let message) = privilegeStatus { return message }
        return nil
    }

    func dismissPrivilegeBanner() {
        isPrivilegeBannerDismissed = true
        if privilegeStatus == .notInstalled {
            defaults.set(true, forKey: Keys.helperOfferDismissed)
        }
    }

    func resetPrivilegeBannerDismissal() {
        isPrivilegeBannerDismissed = false
    }

    /// Open System Settings → Login Items so the user can enable the helper.
    func openLoginItemsSettings() {
        SMAppService.openSystemSettingsLoginItems()
    }

    // MARK: - Filtering

    var activeFilterDescriptions: [String] { filter.descriptions }
    var hasActiveFilters: Bool { filter.hideApple || hasListFilters }
    /// Filters that narrow the lists but not the dashboard.
    var hasListFilters: Bool { filter != ItemFilter(hideApple: filter.hideApple) }

    func clearFilters() { replaceFilter(with: ItemFilter(hideApple: false)) }

    /// Drop everything except the search text.
    func clearFiltersKeepingSearch() {
        replaceFilter(with: ItemFilter(hideApple: false, query: filter.query))
    }

    /// Open the full list narrowed to what a dashboard figure counted.
    ///
    /// Replaces the other filters and keeps the Apple one, because that is the set
    /// the dashboard counts. The number clicked is the number of rows shown.
    func showItems(
        risk: RiskFilter = .any, signing: SigningFilter = .any, developer: DeveloperFilter = .any
    ) {
        replaceFilter(with: ItemFilter(
            hideApple: filter.hideApple, risk: risk, signing: signing, developer: developer
        ))
        sidebarSelection = .allItems
    }

    /// Change the filter and the search field together.
    private func replaceFilter(with newFilter: ItemFilter) {
        filter = newFilter
        searchText = newFilter.query
    }

    private func searchTextDidChange() {
        searchDebounce?.cancel()
        guard !ItemIndex.normalize(searchText).isEmpty else { return applySearchText() }
        // Typing a global query should show global results.
        if sidebarSelection == .dashboard || sidebarSelection == nil { sidebarSelection = .allItems }
        searchDebounce = Task { [weak self] in
            try? await Task.sleep(for: .milliseconds(200))
            if !Task.isCancelled { self?.applySearchText() }
        }
    }

    /// Apply the search field's text now.
    func applySearchText() {
        searchDebounce?.cancel()
        filter.query = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    func focusSearch() { searchFocusRequests += 1 }

    private func recomputeDisplayItems() {
        displayItems = (lastResult?.items ?? []).filter { filter.allowsApple($0, index: index) }
        dashboardStats = DashboardStats(items: displayItems)
    }

    private func recomputeFilteredItems() {
        filteredItems = displayItems
            .filter { filter.matches($0, index: index) }
            .sorted(using: sortOrder + ItemComparator.tiebreakers)
        filteredByCategory = Dictionary(grouping: filteredItems, by: \.category)
        highestRiskByCategory = filteredByCategory.compactMapValues { $0.map(\.riskLevel).max() }
        let query = ItemIndex.normalize(filter.query)
        searchMatchCount = query.isEmpty
            ? 0
            : (lastResult?.items ?? []).count { index.matches($0, query: query) }
        dropHiddenSelection()
    }

    func filteredItems(for category: PersistenceCategory) -> [PersistenceItem] {
        filteredByCategory[category] ?? []
    }

    /// Count shown in the sidebar. Applies the same filters the list does, so the
    /// badge and the list it leads to always agree.
    func itemCount(for category: PersistenceCategory) -> Int {
        filteredByCategory[category]?.count ?? 0
    }

    /// Items in a category before filtering, used to explain an empty list.
    func unfilteredCount(for category: PersistenceCategory) -> Int {
        unfilteredCountByCategory[category] ?? 0
    }

    func highestRisk(for category: PersistenceCategory) -> RiskLevel? {
        highestRiskByCategory[category]
    }

    // MARK: - Coverage

    func coverage(for category: PersistenceCategory) -> CategoryCoverage {
        coverageByCategory[category] ?? .complete
    }

    func isCoverageBlocked(for category: PersistenceCategory) -> Bool {
        coverage(for: category) == .blocked
    }

    func coverageMessages(for category: PersistenceCategory) -> [String] {
        (lastResult?.errors ?? []).filter { $0.category == category }.map(\.message)
    }

    /// Categories the sidebar lists in a group.
    func visibleCategories(in group: CategoryGroup) -> [PersistenceCategory] {
        guard hideEmptyCategories, lastResult != nil else { return group.categories }
        return group.categories.filter { category in
            itemCount(for: category) > 0
                // Nothing found is not the same as could not look.
                || coverage(for: category) != .complete
                // Never hide a category the user is currently looking at.
                || sidebarSelection == .category(category)
        }
    }

    var hiddenCategoryCount: Int {
        CategoryGroup.allCases.reduce(0) {
            $0 + $1.categories.count - visibleCategories(in: $1).count
        }
    }

    // MARK: - Selection

    /// The selected items, in the list's order.
    var selectedItems: [PersistenceItem] {
        selectedItemIDs.compactMap { itemsByID[$0] }
            .sorted(using: sortOrder + ItemComparator.tiebreakers)
    }

    /// Select rows on the user's behalf. Selecting one opens the inspector:
    /// otherwise a click with it closed changes nothing visible.
    func select(_ ids: Set<PersistenceItem.ID>) {
        guard ids != selectedItemIDs else { return }
        selectedItemIDs = ids
        if ids.count == 1 { openInspector() }
    }

    func openInspector() { isInspectorPresented = true }

    /// Show an item's details without leaving the current screen.
    func inspect(_ item: PersistenceItem) {
        selectedItemIDs = [item.id]
        openInspector()
    }

    /// Go to an item in its category's list, selected, in view and inspected.
    func reveal(_ item: PersistenceItem) {
        // Drop only the filters that would hide it.
        if !filter.matches(item, index: index) {
            replaceFilter(with: ItemFilter(hideApple: filter.hideApple))
        }
        if !filter.allowsApple(item, index: index) { filter.hideApple = false }
        sidebarSelection = .category(item.category)
        selectedItemIDs = [item.id]
        scrollTarget = item.id
        openInspector()
    }

    /// Deselect rows the current list does not show. The dashboard has no list, so
    /// whatever is being inspected there stays.
    private func dropHiddenSelection() {
        let visible: [PersistenceItem]
        switch sidebarSelection {
        case .dashboard, nil: return
        case .allItems: visible = filteredItems
        case .category(let category): visible = filteredItems(for: category)
        }
        guard !selectedItemIDs.isEmpty else { return }
        let remaining = selectedItemIDs.intersection(visible.map(\.id))
        if remaining != selectedItemIDs { selectedItemIDs = remaining }
    }

    /// Find the same items in a newer scan.
    ///
    /// `PersistenceItem.id` is new on every scan. `stableID` is not, but two items
    /// can share one, so among several candidates prefer one that is otherwise
    /// alike and never use the same one twice.
    static func resolve(
        _ previous: [PersistenceItem], in items: [PersistenceItem]
    ) -> Set<PersistenceItem.ID> {
        guard !previous.isEmpty else { return [] }
        let wanted = Set(previous.map(\.stableID))
        var candidates = Dictionary(
            grouping: items.map { (stableID: $0.stableID, item: $0) }
                .filter { wanted.contains($0.stableID) },
            by: \.stableID
        )
        var resolved: Set<PersistenceItem.ID> = []
        for old in previous {
            guard let matches = candidates[old.stableID], !matches.isEmpty else { continue }
            let choice = matches.firstIndex {
                $0.item.name == old.name && $0.item.arguments == old.arguments
                    && $0.item.rawMetadata == old.rawMetadata
            } ?? matches.firstIndex {
                $0.item.name == old.name && $0.item.arguments == old.arguments
            } ?? matches.startIndex
            resolved.insert(matches[choice].item.id)
            candidates[old.stableID]?.remove(at: choice)
        }
        return resolved
    }

    // MARK: - Export

    func presentExport(format: ExportFormat? = nil, scope: ExportScope = .everything) {
        if let format { exportFormat = format }
        exportScope = scope
        isExportPresented = true
    }

    /// The result to export, recording how it was narrowed.
    func resultForExport(scope: ExportScope) -> ScanResult? {
        guard let result = lastResult else { return nil }
        switch scope {
        case .everything:
            return result
        case .filtered:
            guard hasActiveFilters else { return result }
            return result.filtered(items: filteredItems, describedBy: activeFilterDescriptions)
        case .selection:
            let count = selectedItems.count
            return result.filtered(
                items: selectedItems,
                describedBy: ["\(count) selected \(count == 1 ? "item" : "items") only"]
            )
        }
    }
}

/// Live scan progress, observed only by the views that draw it.
@MainActor
@Observable
final class ScanProgressModel {
    private(set) var fractionComplete: Double = 0
    private(set) var statusText = ""

    /// Publish only when something visible changed; the coordinator is polled at
    /// 10 Hz and most ticks carry no new information.
    func update(from progress: ScanProgress) {
        // Left over from the previous scan until the coordinator starts this one;
        // showing it flashed "Scan complete" at the start of a scan.
        if case .complete = progress.phase { return }
        let fraction = (progress.fractionComplete * 100).rounded() / 100
        if fraction != fractionComplete { fractionComplete = fraction }
        let text = progress.statusText
        if text != statusText { statusText = text }
    }

    func reset() {
        fractionComplete = 0
        statusText = "Preparing scan…"
    }

    func markStopping() { statusText = "Stopping…" }
}

/// A message that needs the user's attention.
struct UserFacingAlert: Identifiable, Equatable, Sendable {
    let id = UUID()
    let title: String
    let message: String
}

/// Status of the privileged helper from the user's perspective.
enum PrivilegeStatus: Sendable, Equatable {
    case unknown
    /// Not registered, because the user has not asked for it or removed it.
    case notInstalled
    case enabled
    /// User must approve the daemon in System Settings → Login Items.
    case requiresApproval
    case failed(String)
}
