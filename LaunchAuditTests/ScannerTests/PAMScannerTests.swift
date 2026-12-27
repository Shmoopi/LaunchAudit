import XCTest
@testable import LaunchAudit

final class PAMScannerTests: XCTestCase {

    /// Every Apple module exists as `/usr/lib/pam/<name>.2`, plus any extras.
    private func analyze(_ config: String, extra: Set<String> = []) -> PAMScanner.Findings {
        PAMScanner.analyze(config) { path in
            extra.contains(path) || (path.hasPrefix("/usr/lib/pam/pam_") && path.hasSuffix(".so.2"))
        }
    }

    func testStockSudoIsClean() {
        let findings = analyze("""
        # sudo: auth account password session
        auth       include        sudo_local
        auth       sufficient     pam_smartcard.so
        auth       required       pam_opendirectory.so
        account    required       pam_permit.so
        password   required       pam_deny.so
        session    required       pam_permit.so
        """)
        XCTAssertEqual(findings.nonStandardModules, [])
        XCTAssertEqual(findings.includes, ["sudo_local"])
        XCTAssertFalse(findings.modules.contains("sudo_local"))
        XCTAssertEqual(findings.authenticationBypasses, [])
    }

    func testAppleNameElsewhereIsNotApples() {
        for path in ["/tmp/pam_permit.so", "/usr/local/lib/pam/pam_tid.so",
                     "/usr/lib/pam/../../../tmp/pam_tid.so"] {
            let findings = analyze("auth required \(path)", extra: [path])
            XCTAssertEqual(findings.nonStandardModules, [path])
        }
        XCTAssertTrue(PAMScanner.isAppleModulePath("/usr/lib/pam/pam_tid.so.2"))
        XCTAssertFalse(PAMScanner.isAppleModulePath("/usr/local/lib/pam/pam_tid.so.2"))
    }

    func testBareNameResolvingOutsideAppleDirectoryIsFlagged() {
        let planted = "/usr/local/lib/pam/pam_unix.so"
        let findings = PAMScanner.analyze("auth required pam_unix.so") { $0 == planted }
        XCTAssertEqual(findings.nonStandardModules, [planted])
    }

    func testBracketedControlDoesNotShiftColumns() {
        let rules = PAMScanner.parseRules("auth [success=1 default=ignore] pam_tid.so foo\n")
        XCTAssertEqual(rules.map(\.target), ["pam_tid.so"])
        XCTAssertEqual(rules.first?.control, "[success=1 default=ignore]")
        XCTAssertEqual(
            analyze("auth [success=1 default=ignore] pam_tid.so").nonStandardModules, []
        )
    }

    func testPermitSufficientForAuthIsABypass() {
        XCTAssertEqual(analyze("auth sufficient pam_permit.so").authenticationBypasses.count, 1)
        XCTAssertEqual(
            analyze("auth [success=done default=ignore] pam_permit.so").authenticationBypasses.count, 1
        )
        // Stock `passwd` and `sudo` contain these.
        XCTAssertEqual(analyze("auth required pam_permit.so").authenticationBypasses, [])
        XCTAssertEqual(analyze("account sufficient pam_permit.so").authenticationBypasses, [])
    }
}
