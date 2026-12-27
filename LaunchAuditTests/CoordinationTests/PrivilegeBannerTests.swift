import XCTest
@testable import LaunchAudit

/// On `ViewModelTestCase` so that dismissals are not written to the real defaults.
final class PrivilegeBannerVisibilityTests: ViewModelTestCase {

    func testBannerHiddenWhenStatusUnknown() {
        let vm = makeViewModel()
        vm.privilegeStatus = .unknown
        XCTAssertFalse(vm.shouldShowPrivilegeBanner,
            "Pre-scan (status .unknown) should not show the banner")
    }

    func testBannerHiddenWhenEnabled() {
        let vm = makeViewModel()
        vm.privilegeStatus = .enabled
        XCTAssertFalse(vm.shouldShowPrivilegeBanner,
            "Helper enabled — no need to nag the user")
    }

    func testBannerOffersHelperThatIsNotInstalled() {
        let vm = makeViewModel()
        vm.privilegeStatus = .notInstalled
        XCTAssertTrue(vm.shouldShowPrivilegeBanner,
            "Nothing installs the helper unasked, so the banner has to offer it")
    }

    func testBannerShownWhenRequiresApproval() {
        let vm = makeViewModel()
        vm.privilegeStatus = .requiresApproval
        XCTAssertTrue(vm.shouldShowPrivilegeBanner,
            ".requiresApproval is the canonical reason to surface the banner")
    }

    func testBannerShownWhenInstallFailed() {
        let vm = makeViewModel()
        vm.privilegeStatus = .failed("XPC connection failed")
        XCTAssertTrue(vm.shouldShowPrivilegeBanner,
            "Failure is also actionable — show the banner so the user can retry")
    }

    func testDismissHidesBannerEvenWhenRequiresApproval() {
        let vm = makeViewModel()
        vm.privilegeStatus = .requiresApproval
        vm.dismissPrivilegeBanner()
        XCTAssertFalse(vm.shouldShowPrivilegeBanner,
            "Once dismissed in this session, banner stays hidden")
    }

    func testNewScanResetsDismissalIfStatusChanges() async {
        let vm = makeViewModel()
        vm.privilegeStatus = .requiresApproval
        vm.dismissPrivilegeBanner()
        XCTAssertFalse(vm.shouldShowPrivilegeBanner)

        // Simulate a fresh scan attempt — dismissal should reset so the
        // banner can re-appear if the status is still problematic.
        vm.resetPrivilegeBannerDismissal()
        XCTAssertTrue(vm.shouldShowPrivilegeBanner,
            "Dismissal should reset on each new scan so the user is re-prompted")
    }

    // MARK: - Failure message exposure

    func testFailureMessageReachableForUI() {
        let vm = makeViewModel()
        vm.privilegeStatus = .failed("XPC connection failed")
        XCTAssertEqual(vm.privilegeFailureMessage, "XPC connection failed",
            "UI must surface the failure message so users know what happened")
    }

    func testNoFailureMessageWhenNotFailed() {
        let vm = makeViewModel()
        vm.privilegeStatus = .requiresApproval
        XCTAssertNil(vm.privilegeFailureMessage)
    }
}
