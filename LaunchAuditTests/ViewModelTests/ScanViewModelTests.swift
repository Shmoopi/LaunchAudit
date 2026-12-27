import XCTest
@testable import LaunchAudit

final class ScanViewModelTests: ViewModelTestCase {

    // MARK: - Filters

    func testCountsOpenListsOfTheSameLength() {
        let vm = makeViewModel()
        vm.finishScan(with: result([
            item("a", signing: .failure(.invalid), risk: .critical),
            item("b", signing: .unsigned, risk: .critical, source: .thirdParty("Dev")),
            item("c", signing: .unsigned, risk: .high),
            item("d", signing: .failure(.unreadable), risk: .low),
            item("e", risk: .low),
            item("f", signing: SigningInfo(isSigned: false, status: .revoked), risk: .medium),
            appleItem("com.apple.x"),
        ]))
        let stats = vm.dashboardStats
        XCTAssertEqual(stats.total, 6)
        XCTAssertEqual(stats.unsigned, 2)
        XCTAssertEqual(stats.notVerified, 2)
        XCTAssertEqual(stats.failedSignature, 2)
        XCTAssertEqual(stats.thirdParty, 1)
        XCTAssertEqual(stats.unknownDeveloper, 5)

        for level in RiskLevel.allCases {
            vm.showItems(risk: .exactly(level))
            XCTAssertEqual(vm.filteredItems.count, stats.count(level), level.displayName)
        }
        vm.showItems(signing: .unsigned)
        XCTAssertEqual(vm.filteredItems.count, stats.unsigned)
        // A second click used to turn the filter back off.
        vm.showItems(signing: .unsigned)
        XCTAssertEqual(vm.filteredItems.count, stats.unsigned)
        vm.showItems(signing: .notVerified)
        XCTAssertEqual(vm.filteredItems.count, stats.notVerified)
        vm.showItems(signing: .failed)
        XCTAssertEqual(vm.filteredItems.count, stats.failedSignature)
        vm.showItems(developer: .thirdParty)
        XCTAssertEqual(vm.filteredItems.count, stats.thirdParty)
        vm.showItems(developer: .unknown)
        XCTAssertEqual(vm.filteredItems.count, stats.unknownDeveloper)
        vm.showItems()
        XCTAssertEqual(vm.filteredItems.count, stats.total)
        XCTAssertEqual(vm.sidebarSelection, .allItems)
    }

    func testRiskFloorAndExactLevelAreDescribedDifferently() {
        let vm = makeViewModel()
        vm.finishScan(with: result([item("a", risk: .critical), item("b", risk: .high)]))
        vm.filter.risk = .atLeast(.high)
        XCTAssertEqual(vm.filteredItems.count, 2)
        XCTAssertTrue(vm.activeFilterDescriptions.contains("High risk and above"))
        vm.filter.risk = .exactly(.high)
        XCTAssertEqual(vm.filteredItems.count, 1)
        XCTAssertTrue(vm.activeFilterDescriptions.contains("High risk only"))
    }

    func testDashboardFiguresIgnoreListFilters() {
        let vm = makeViewModel()
        vm.finishScan(with: result([item("a", risk: .critical), item("b"), appleItem("x")]))
        vm.filter.risk = .exactly(.critical)
        XCTAssertEqual(vm.dashboardStats.total, 2)
        vm.filter.hideApple = false
        XCTAssertEqual(vm.dashboardStats.total, 3)
    }

    func testSeriousFindingsSurviveTheAppleFilter() {
        let vm = makeViewModel()
        vm.finishScan(with: result([appleItem("quiet"), appleItem("loud", risk: .high)]))
        XCTAssertEqual(vm.filteredItems.map(\.name), ["loud"])
    }

    // MARK: - Search

    func testSearchCoversWhatTheReadmePromises() {
        let vm = makeViewModel()
        vm.finishScan(with: result([
            item("one", arguments: ["--beacon", "evil.example"]),
            item("two", signing: SigningInfo(
                isSigned: true, teamIdentifier: "TEAM123456", bundleIdentifier: "com.signed.id"
            )),
            item("three", reasons: ["Runs from a temporary directory"]),
            item("four", metadata: [
                "MachServices": .dictionary(["com.hidden.service": .bool(true)]),
                "WatchPaths": .array([.string("/tmp/Café")]),
            ]),
        ]))
        func matches(_ query: String) -> [String] {
            vm.searchText = query
            vm.applySearchText()
            return vm.filteredItems.map(\.name)
        }
        XCTAssertEqual(matches("beacon evil"), ["one"])
        XCTAssertEqual(matches("team1234"), ["two"])
        XCTAssertEqual(matches("com.signed"), ["two"])
        XCTAssertEqual(matches("TEMPORARY dir"), ["three"])
        XCTAssertEqual(matches("hidden.service"), ["four"])
        XCTAssertEqual(matches("cafe"), ["four"])
        // A plist key present on every job is not a match.
        XCTAssertEqual(matches("WatchPaths"), [])
    }

    func testSearchIsDebouncedAndClearingIsNot() async throws {
        let vm = makeViewModel()
        vm.finishScan(with: result([item("zebra"), item("b")]))
        vm.searchText = "zeb"
        XCTAssertEqual(vm.filteredItems.count, 2)
        XCTAssertEqual(vm.sidebarSelection, .allItems, "Typing leaves the dashboard")
        try await Task.sleep(for: .milliseconds(500))
        XCTAssertEqual(vm.filteredItems.map(\.name), ["zebra"])
        vm.searchText = ""
        XCTAssertEqual(vm.filteredItems.count, 2)
    }

    func testClearingFiltersCancelsPendingSearch() async throws {
        let vm = makeViewModel()
        vm.finishScan(with: result([item("a"), item("b")]))
        vm.searchText = "a"
        vm.clearFilters()
        XCTAssertEqual(vm.searchText, "")
        try await Task.sleep(for: .milliseconds(400))
        XCTAssertEqual(vm.filteredItems.count, 2)
        XCTAssertFalse(vm.hasActiveFilters)
    }

    func testMatchesHiddenByOtherFiltersAreCounted() {
        let vm = makeViewModel()
        vm.finishScan(with: result([item("needle", risk: .low), appleItem("needle.apple")]))
        vm.filter.risk = .exactly(.critical)
        vm.searchText = "needle"
        vm.applySearchText()
        XCTAssertTrue(vm.filteredItems.isEmpty)
        XCTAssertEqual(vm.searchMatchCount, 2)
        vm.clearFiltersKeepingSearch()
        XCTAssertEqual(vm.filteredItems.count, 2)
        XCTAssertEqual(vm.searchText, "needle")
    }

    // MARK: - Sorting

    func testEqualRiskRowsKeepOneOrderAcrossScans() {
        let vm = makeViewModel()
        let items = ["c", "a", "b"].map { item($0) }
        vm.finishScan(with: result(items))
        XCTAssertEqual(vm.filteredItems.map(\.name), ["a", "b", "c"])
        vm.finishScan(with: result(items.reversed()))
        XCTAssertEqual(vm.filteredItems.map(\.name), ["a", "b", "c"])
    }

    // MARK: - Persistence

    func testFiltersAndSortOrderSurviveRelaunchButSearchDoesNot() {
        let first = makeViewModel()
        first.filter = ItemFilter(hideApple: false, risk: .atLeast(.high), signing: .adHoc)
        first.searchText = "x"
        first.applySearchText()
        first.sortOrder = [ItemComparator(.name)]
        first.hideEmptyCategories = false

        let second = makeViewModel()
        XCTAssertEqual(second.filter,
                       ItemFilter(hideApple: false, risk: .atLeast(.high), signing: .adHoc))
        XCTAssertEqual(second.sortOrder, [ItemComparator(.name)])
        XCTAssertFalse(second.hideEmptyCategories)
    }

    // MARK: - Selection

    func testSelectionFollowsTheItemIntoTheNextScan() throws {
        let vm = makeViewModel()
        let old = item("a", risk: .low)
        vm.finishScan(with: result([old, item("b")]))
        vm.sidebarSelection = .allItems
        vm.select([old.id])

        let new = item("a", risk: .high)
        vm.finishScan(with: result([item("b"), new]))
        XCTAssertEqual(vm.selectedItemIDs, [new.id])
        XCTAssertEqual(vm.selectedItems.first?.riskLevel, .high)

        vm.finishScan(with: result([item("b")]))
        XCTAssertTrue(vm.selectedItemIDs.isEmpty)
    }

    func testDuplicateStableIDsResolveToTheAlikeItem() {
        func job(_ argument: String) -> PersistenceItem {
            item("cron", category: .cronJobs, config: "/tabs/me", arguments: [argument])
        }
        let old = [job("one"), job("two")]
        XCTAssertEqual(old[0].stableID, old[1].stableID)
        let new = [job("one"), job("two")]
        XCTAssertEqual(ScanViewModel.resolve([old[1]], in: new), [new[1].id])
        XCTAssertEqual(ScanViewModel.resolve(old, in: new), Set(new.map(\.id)))
    }

    func testRescanDoesNotReopenAClosedInspector() {
        let vm = makeViewModel()
        let old = item("a")
        vm.finishScan(with: result([old]))
        vm.select([old.id])
        XCTAssertTrue(vm.isInspectorPresented)
        vm.isInspectorPresented = false
        vm.finishScan(with: result([item("a")]))
        XCTAssertFalse(vm.isInspectorPresented)
    }

    func testRevealClearsOnlyFiltersThatHideTheItem() {
        let vm = makeViewModel()
        let target = item("target", risk: .high)
        vm.finishScan(with: result([target, item("other", risk: .critical)]))

        vm.filter.risk = .atLeast(.high)
        vm.reveal(target)
        XCTAssertEqual(vm.filter.risk, .atLeast(.high))
        XCTAssertEqual(vm.sidebarSelection, .category(.launchAgents))
        XCTAssertEqual(vm.selectedItemIDs, [target.id])
        XCTAssertEqual(vm.scrollTarget, target.id)
        XCTAssertTrue(vm.isInspectorPresented)

        vm.isInspectorPresented = false
        vm.filter.risk = .exactly(.critical)
        XCTAssertTrue(vm.selectedItemIDs.isEmpty, "A hidden row does not stay selected")
        vm.reveal(target)
        XCTAssertEqual(vm.filter.risk, .any)
        XCTAssertEqual(vm.selectedItemIDs, [target.id])
        XCTAssertTrue(vm.filteredItems(for: .launchAgents).contains { $0.id == target.id })
        XCTAssertTrue(vm.isInspectorPresented)
    }

    // MARK: - Coverage

    func testCategoriesThatCouldNotBeReadAreNeverHidden() {
        let vm = makeViewModel()
        var scanned = Set(PersistenceCategory.allCases)
        scanned.remove(.emondRules)
        vm.finishScan(with: result([item("a")], errors: [
            ScanError(category: .configurationProfiles, message: "root", isPermissionDenied: true),
            ScanError(category: .cronJobs, message: "timed out"),
        ], scanned: scanned))

        let visible = Set(CategoryGroup.allCases.flatMap(vm.visibleCategories))
        XCTAssertEqual(visible, [.launchAgents, .configurationProfiles, .cronJobs, .emondRules])
        XCTAssertEqual(vm.hiddenCategoryCount, PersistenceCategory.allCases.count - 4)
        XCTAssertEqual(vm.coverage(for: .configurationProfiles), .blocked)
        XCTAssertEqual(vm.coverage(for: .cronJobs), .failed)
        XCTAssertEqual(vm.coverage(for: .emondRules), .notScanned)
        XCTAssertEqual(vm.coverage(for: .launchAgents), .complete)
    }

    // MARK: - Scanning

    func testStoppedScanKeepsPreviousCompleteResult() {
        let vm = makeViewModel()
        vm.finishScan(with: result([item("a"), item("b")]))
        vm.finishScan(with: result([item("a")], isPartial: true))
        XCTAssertEqual(vm.lastResult?.items.count, 2)
        XCTAssertEqual(vm.lastResult?.isPartial, false)
        XCTAssertNotNil(vm.notice)
    }

    func testStoppedFirstScanShowsPartialResultUntilACompleteOne() {
        let vm = makeViewModel()
        vm.finishScan(with: result([item("a")], isPartial: true))
        XCTAssertEqual(vm.lastResult?.isPartial, true)
        vm.finishScan(with: result([item("a"), item("b")]))
        XCTAssertEqual(vm.lastResult?.isPartial, false)
    }

    func testStopIsAcknowledgedAtOnceAndEndsTheScan() async {
        let vm = makeViewModel(scanners: [
            FakeScanner(category: .launchAgents, items: [item("a")]),
            FakeScanner(category: .cronJobs, hangs: true),
        ])
        vm.startScan()
        XCTAssertTrue(vm.isScanning, "Set before the task runs, so a second click is ignored")
        try? await Task.sleep(for: .milliseconds(300))
        vm.cancelScan()
        XCTAssertTrue(vm.isCancelling)
        XCTAssertEqual(vm.scanProgress.statusText, "Stopping…")
        await vm.scanTask?.value
        XCTAssertFalse(vm.isScanning)
        XCTAssertFalse(vm.isCancelling)
        XCTAssertEqual(vm.lastResult?.isPartial, true)
        XCTAssertEqual(vm.lastResult?.scannedCategories, [.launchAgents])
    }

    func testProgressShowsVerificationCounts() {
        let model = ScanProgressModel()
        model.reset()
        var progress = ScanProgress(totalScanners: 2, completedScanners: 2)
        progress.phase = .complete
        model.update(from: progress)
        XCTAssertEqual(model.fractionComplete, 0, "Left over from the previous scan")

        progress.phase = .verifyingSignatures
        progress.verificationTotal = 10
        progress.verificationCompleted = 5
        model.update(from: progress)
        XCTAssertTrue(model.statusText.contains("(5/10)"))
        XCTAssertGreaterThan(model.fractionComplete, 0.7)
    }

    // MARK: - Privileged helper

    func testScanDoesNotInstallHelperWithoutConsent() async {
        let helper = FakeHelper()
        let vm = makeViewModel(helper: helper)
        vm.beginAudit(useHelper: false)
        await vm.scanTask?.value
        XCTAssertEqual(helper.installs, 0)
        XCTAssertEqual(vm.privilegeStatus, .notInstalled)
        XCTAssertTrue(vm.shouldShowPrivilegeBanner)
    }

    func testConsentInstallsHelperAndIsRemembered() async {
        let helper = FakeHelper()
        let vm = makeViewModel(helper: helper)
        vm.beginAudit(useHelper: true)
        await vm.scanTask?.value
        XCTAssertEqual(helper.installs, 1)
        XCTAssertEqual(vm.privilegeStatus, .enabled)

        let relaunched = makeViewModel(helper: helper)
        relaunched.startScan()
        await relaunched.scanTask?.value
        XCTAssertEqual(helper.installs, 2)
    }

    func testRemovedHelperStaysRemovedUntilTurnedBackOn() async {
        let helper = FakeHelper()
        let vm = makeViewModel(helper: helper)
        await vm.turnOnHelper()
        await vm.scanTask?.value
        XCTAssertTrue(vm.canRemoveHelper)

        await vm.removeHelper()
        XCTAssertEqual(helper.removals, 1)
        XCTAssertEqual(vm.privilegeStatus, .notInstalled)
        XCTAssertTrue(vm.shouldShowPrivilegeBanner, "The banner is the way back")
        let installs = helper.installs
        vm.startScan()
        await vm.scanTask?.value
        XCTAssertEqual(helper.installs, installs)

        await vm.turnOnHelper()
        await vm.scanTask?.value
        XCTAssertEqual(helper.installs, installs + 2)
    }

    func testFailedRemovalIsReported() async {
        let helper = FakeHelper(status: .enabled, removalError: PrivilegeBrokerError.connectionFailed)
        let vm = makeViewModel(helper: helper)
        await vm.refreshHelperStatus()
        await vm.removeHelper()
        XCTAssertNotNil(vm.alert)
        XCTAssertEqual(vm.privilegeStatus, .enabled)
    }

    func testDecliningTheOfferIsRemembered() async {
        let vm = makeViewModel()
        await vm.refreshHelperStatus()
        XCTAssertTrue(vm.shouldShowPrivilegeBanner)
        vm.dismissPrivilegeBanner()
        let relaunched = makeViewModel()
        await relaunched.refreshHelperStatus()
        XCTAssertFalse(relaunched.shouldShowPrivilegeBanner)
    }

    func testApprovalInSystemSettingsIsNoticed() async {
        let helper = FakeHelper(statusAfterInstall: .requiresApproval)
        let vm = makeViewModel(helper: helper)
        vm.beginAudit(useHelper: true)
        await vm.scanTask?.value
        XCTAssertEqual(vm.privilegeStatus, .requiresApproval)
        vm.finishScan(with: result([], errors: [
            ScanError(category: .configurationProfiles, message: "root", isPermissionDenied: true),
        ]))

        helper.status = .enabled
        await vm.refreshHelperStatus()
        XCTAssertEqual(vm.privilegeStatus, .enabled)
        XCTAssertFalse(vm.shouldShowPrivilegeBanner)
        XCTAssertNotNil(vm.notice)
    }

    // MARK: - Welcome and export

    func testWelcomeAppearsOnceAndCanBeReopened() {
        let vm = makeViewModel()
        vm.presentWelcomeIfNeeded()
        XCTAssertTrue(vm.isWelcomePresented)
        vm.dismissWelcome()
        vm.presentWelcomeIfNeeded()
        XCTAssertFalse(vm.isWelcomePresented)
    }

    func testExportScopes() throws {
        let vm = makeViewModel()
        let a = item("a", risk: .high)
        vm.finishScan(with: result([a, item("b"), appleItem("x")]))
        vm.sidebarSelection = .allItems
        vm.select([a.id])
        XCTAssertEqual(vm.resultForExport(scope: .everything)?.items.count, 3)
        XCTAssertEqual(vm.resultForExport(scope: .filtered)?.items.count, 2)
        let selection = try XCTUnwrap(vm.resultForExport(scope: .selection))
        XCTAssertEqual(selection.items.map(\.name), ["a"])
        XCTAssertFalse(selection.appliedFilters.isEmpty)
        for format in ExportFormat.allCases {
            XCTAssertFalse(try ReportRenderer.render(selection, as: format).isEmpty)
        }
    }

    func testRenderFailureIsThrownRatherThanSavedAsAnEmptyFile() {
        // JSON has no representation for this, so encoding fails.
        let bad = item("a", metadata: ["Value": .double(.nan)])
        XCTAssertThrowsError(try ReportRenderer.render(result([bad]), as: .json))
    }
}
