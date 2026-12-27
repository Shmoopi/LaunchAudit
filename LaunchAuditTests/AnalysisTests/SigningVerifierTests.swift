import Security
import XCTest
@testable import LaunchAudit

/// Tests for the trust layer.
///
/// The key assertions here are the **negative** ones. The previous suite only
/// checked that `/bin/ls` came back Apple-signed, so it could not catch the two
/// defects that mattered: that trust was decided by string-matching a certificate
/// Common Name (forgeable), and that the leaf CN for Apple platform binaries is
/// "macOS Software Signing" rather than "Software Signing" — which made
/// `isAppleSigned` false for every Apple binary on a current system.
final class SigningVerifierTests: XCTestCase {

    private var tempDir: URL!

    override func setUpWithError() throws {
        tempDir = URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent("LaunchAuditTests-\(UUID().uuidString)")
        try FileManager.default.createDirectory(
            at: tempDir, withIntermediateDirectories: true
        )
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: tempDir)
    }

    /// Verification blocks, so keep it off the main thread as the app does.
    private func verify(
        _ path: String, with verifier: SigningVerifier = SigningVerifier()
    ) async -> SigningInfo {
        await withCheckedContinuation { continuation in
            DispatchQueue.global().async { continuation.resume(returning: verifier.verify(path: path)) }
        }
    }

    // MARK: - Apple platform binaries

    /// A codeless kext has no executable; the bundle itself carries the signature.
    func testCodelessKextBundleIsAppleSigned() async throws {
        let path = "/Library/Extensions/AppleMobileDevice.kext"
        guard FileManager.default.fileExists(atPath: path) else {
            throw XCTSkip("AppleMobileDevice.kext is not installed")
        }
        let info = await verify(path)
        XCTAssertTrue(info.isSigned)
        XCTAssertTrue(info.isAppleSigned)
    }

    /// XProtect's bundle uses custom resource omit rules, which strict validation
    /// rejects. It must still come back Apple-signed, not unsigned.
    func testAppleSignatureWithLegacyResourceRulesIsRecognized() async throws {
        let path = "/Library/Apple/System/Library/CoreServices/XProtect.app/Contents/MacOS/XProtect"
        guard FileManager.default.fileExists(atPath: path) else {
            throw XCTSkip("XProtect is not installed at \(path)")
        }
        let info = await verify(path)
        XCTAssertTrue(info.isSigned)
        XCTAssertTrue(info.isAppleSigned)
    }

    func testApplePlatformBinariesAreRecognized() async {
        // Every one of these is Apple platform code. A subject-string check fails
        // all of them on macOS 15+, so this is the regression test for that bug.
        for path in ["/bin/ls", "/bin/sh", "/usr/bin/osascript"] {
            let info = await verify(path)
            XCTAssertTrue(info.isSigned, "\(path) should be signed")
            XCTAssertTrue(
                info.isAppleSigned,
                "\(path) must satisfy `anchor apple`. If this fails, trust is being "
                    + "decided from certificate subject strings again."
            )
        }
    }

    func testApplePlatformBinaryIsNotClaimedAdHoc() async {
        let info = await verify("/bin/ls")
        XCTAssertFalse(info.isAdHocSigned, "Apple platform code is not ad-hoc signed")
    }

    // MARK: - Negative cases

    func testMissingFileReturnsUnsigned() async {
        let info = await verify("/nonexistent/path/to/binary")
        XCTAssertFalse(info.isSigned)
        XCTAssertFalse(info.isAppleSigned)
        XCTAssertFalse(info.isNotarized)
    }

    func testUnsignedFileIsNotAppleSigned() async throws {
        // A plain file with no signature at all.
        let path = tempDir.appendingPathComponent("payload").path
        try Data("#!/bin/sh\necho hi\n".utf8).write(to: URL(fileURLWithPath: path))

        let info = await verify(path)
        XCTAssertFalse(info.isSigned)
        XCTAssertFalse(info.isAppleSigned)
        XCTAssertFalse(info.isNotarized)
    }

    /// A copy of an Apple binary is no longer validly signed once its contents are
    /// altered, and must not inherit Apple trust.
    func testTamperedCopyOfAppleBinaryLosesAppleTrust() async throws {
        let copyPath = tempDir.appendingPathComponent("ls").path
        try FileManager.default.copyItem(atPath: "/bin/ls", toPath: copyPath)

        // Append a byte: the signature no longer covers the file.
        let handle = try FileHandle(forWritingTo: URL(fileURLWithPath: copyPath))
        try handle.seekToEnd()
        try handle.write(contentsOf: Data([0x00]))
        try handle.close()

        let info = await verify(copyPath)
        XCTAssertFalse(
            info.isAppleSigned,
            "A tampered copy of an Apple binary must not report as Apple-signed"
        )
    }

    /// The display-only certificate chain must never be the thing trust rests on.
    func testSigningAuthorityIsPopulatedButNotTrusted() async {
        let info = await verify("/bin/ls")
        XCTAssertFalse(info.signingAuthority.isEmpty, "chain is captured for display")
        // The leaf on current macOS is "macOS Software Signing" — the exact string
        // the old hardcoded comparison did not match.
        XCTAssertTrue(
            info.signingAuthority[0].contains("Software Signing"),
            "unexpected leaf subject: \(info.signingAuthority[0])"
        )
        // Trust came from the requirement evaluation, not from that string.
        XCTAssertTrue(info.isAppleSigned)
    }

    // MARK: - Caching

    /// A modification time can be set to anything, so a file swapped behind a
    /// restored one used to keep the old file's verdict.
    func testReplacingAFileWithAForgedTimestampIsNoticed() async throws {
        let path = tempDir.appendingPathComponent("swap").path
        try FileManager.default.copyItem(atPath: "/bin/ls", toPath: path)
        let verifier = SigningVerifier()
        let before = await verify(path, with: verifier)
        XCTAssertTrue(before.isAppleSigned)

        var original = stat()
        XCTAssertEqual(stat(path, &original), 0)
        // Rewrite in place (same inode), then put the timestamps back.
        let handle = try FileHandle(forWritingTo: URL(fileURLWithPath: path))
        try handle.truncate(atOffset: 0)
        try handle.write(contentsOf: Data("#!/bin/sh\n".utf8))
        try handle.close()
        var times = [original.st_atimespec, original.st_mtimespec]
        XCTAssertEqual(utimensat(AT_FDCWD, path, &times, 0), 0)

        let after = await verify(path, with: verifier)
        XCTAssertFalse(after.isAppleSigned)
        XCTAssertFalse(after.isSigned)
    }

    // MARK: - Failure states

    /// Opening a FIFO blocks until something writes to it. One in place of an
    /// executable used to hang the scan permanently.
    func testSpecialFilesAreRefusedWithoutBlocking() async throws {
        let fifo = tempDir.appendingPathComponent("fifo").path
        XCTAssertEqual(mkfifo(fifo, 0o644), 0)
        let link = tempDir.appendingPathComponent("link").path
        try FileManager.default.createSymbolicLink(atPath: link, withDestinationPath: fifo)

        for path in [fifo, link, "/dev/null", tempDir.path] {
            let info = await verify(path)
            XCTAssertEqual(info.status, .notRegularFile, path)
            XCTAssertTrue(info.isUnverifiable)
            XCTAssertFalse(info.isSigned)
        }
    }

    func testFailuresKeepTheirCause() async throws {
        let missing = await verify("/nonexistent/binary")
        XCTAssertEqual(missing.status, .notFound)

        let plain = tempDir.appendingPathComponent("plain").path
        try Data("text".utf8).write(to: URL(fileURLWithPath: plain))
        let unsigned = await verify(plain)
        XCTAssertEqual(unsigned.status, .unsigned)

        let tampered = tempDir.appendingPathComponent("tampered").path
        var bytes = try Data(contentsOf: URL(fileURLWithPath: "/bin/ls"))
        // Inside the last slice's code, well clear of any header.
        let index = bytes.count / 2 + bytes.count / 8
        bytes[index] ^= 0xFF
        try bytes.write(to: URL(fileURLWithPath: tampered))
        let invalid = await verify(tampered)
        XCTAssertEqual(invalid.status, .invalid, "code \(String(describing: invalid.statusCode))")
        XCTAssertNotNil(invalid.statusCode)

        if getuid() != 0 {
            let secret = tempDir.appendingPathComponent("secret").path
            try Data("x".utf8).write(to: URL(fileURLWithPath: secret))
            XCTAssertEqual(chmod(secret, 0), 0)
            let unreadable = await verify(secret)
            XCTAssertEqual(unreadable.status, .unreadable)
        }
    }

    func testStatusMapping() {
        XCTAssertEqual(SigningVerifier.status(for: errSecCSUnsigned), .unsigned)
        XCTAssertEqual(SigningVerifier.status(for: errSecCSSignatureFailed), .invalid)
        XCTAssertEqual(SigningVerifier.status(for: errSecCSBadResource), .invalid)
        XCTAssertEqual(SigningVerifier.status(for: -2_147_409_652), .revoked)
        XCTAssertEqual(SigningVerifier.status(for: -66_992), .revoked)
        XCTAssertEqual(SigningVerifier.status(for: -2_147_409_654), .untrusted)
        XCTAssertEqual(SigningVerifier.status(for: errSecCSSignatureNotVerifiable), .unreadable)
        XCTAssertEqual(SigningVerifier.status(for: 100_013), .unreadable)
    }

    // MARK: - Links

    /// Epson links its CUPS backend to an executable inside an app. Judged by the
    /// link's location, the app's valid signature came back as "modified".
    func testSymlinkToABundledExecutableIsVerifiedInItsBundle() async throws {
        let fixture = try ScannerFixture()
        try fixture.plist("Tool.app/Contents/Info.plist", [
            "CFBundleIdentifier": "com.example.tool", "CFBundleExecutable": "tool",
            "CFBundlePackageType": "APPL",
        ])
        let program = try fixture.file(
            "Tool.app/Contents/MacOS/tool", Data(contentsOf: URL(fileURLWithPath: "/usr/bin/true"))
        )
        chmod(program, 0o755)
        do {
            _ = try await ProcessRunner.shared.run("/usr/bin/codesign", arguments: [
                "--force", "-s", "-", fixture.path("Tool.app"),
            ])
        } catch {
            throw XCTSkip("codesign could not produce the fixture: \(error)")
        }
        let link = fixture.path("backend")
        try FileManager.default.createSymbolicLink(atPath: link, withDestinationPath: program)

        let direct = await verify(program)
        let linked = await verify(link)
        XCTAssertEqual(direct.status, .adHoc)
        XCTAssertEqual(linked.status, .adHoc)
    }

    // MARK: - Identity

    /// `codesign -s - --team-identifier X` puts any team in an anonymous signature.
    func testForgedTeamIdentifierIsNotBelieved() async throws {
        let path = tempDir.appendingPathComponent("adhoc").path
        try FileManager.default.copyItem(atPath: "/usr/bin/true", toPath: path)
        do {
            _ = try await ProcessRunner.shared.run("/usr/bin/codesign", arguments: [
                "-f", "-s", "-", "--team-identifier", "EQHXZ8M8AV", path,
            ])
        } catch {
            throw XCTSkip("codesign could not produce the fixture: \(error)")
        }
        let info = await verify(path)
        XCTAssertTrue(info.isAdHocSigned)
        XCTAssertEqual(info.status, .adHoc)
        XCTAssertNil(info.teamIdentifier)
        XCTAssertEqual(info.claimedTeamIdentifier, "EQHXZ8M8AV")
        XCTAssertFalse(info.hasTrustedIdentity)
    }

    func testOldReportsDecodeWithInferredStates() throws {
        func decode(_ json: String) throws -> SigningInfo {
            try JSONDecoder().decode(SigningInfo.self, from: Data(json.utf8))
        }
        XCTAssertEqual(try decode(#"{"isSigned":false}"#).status, .unsigned)
        XCTAssertEqual(try decode(#"{"isSigned":true}"#).notarization, .notNotarized)
        XCTAssertEqual(try decode(#"{"isSigned":true,"isNotarized":true}"#).notarization, .notarized)
        XCTAssertEqual(
            try decode(#"{"isSigned":false,"status":"fromTheFuture"}"#).status, .unsigned
        )
        let current = SigningInfo.failure(.revoked, code: -5)
        let copy = try JSONDecoder().decode(SigningInfo.self, from: JSONEncoder().encode(current))
        XCTAssertEqual(copy, current)
    }

    func testResultsAreNotPersistedToDisk() async throws {
        // Verification results are deliberately not written anywhere: a cache in a
        // location the audited user can write is a forgery primitive — malware
        // running as that user could pre-seed "Apple-signed, notarized" verdicts for
        // its own payload and the verifier would return them without ever calling
        // Security.framework.
        let caches = try XCTUnwrap(
            FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask).first
        )
        let legacy = caches.appendingPathComponent("LaunchAudit/SigningCache.plist")

        // Clear any file left by an older build so this asserts on *this* run.
        try? FileManager.default.removeItem(at: legacy)

        _ = await verify("/bin/ls")
        _ = await verify("/bin/sh")

        XCTAssertFalse(
            FileManager.default.fileExists(atPath: legacy.path),
            "SigningVerifier must not create a persistent, user-writable verdict cache"
        )
    }

    // MARK: - Entitlements

    func testEntitlementsAreExtractedWithoutFalsePositives() async {
        // /bin/ls carries none of the dangerous entitlements.
        let info = await verify("/bin/ls")
        XCTAssertFalse(
            info.entitlements.contains("com.apple.security.cs.disable-library-validation")
        )
    }
}
