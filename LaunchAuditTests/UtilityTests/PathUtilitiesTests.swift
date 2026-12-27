import XCTest
@testable import LaunchAudit

final class PathUtilitiesTests: XCTestCase {

    private var directory: String!

    override func setUpWithError() throws {
        directory = NSTemporaryDirectory() + "Paths-\(UUID().uuidString)"
        try FileManager.default.createDirectory(atPath: directory, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(atPath: directory)
    }

    // MARK: - Apple-owned paths

    func testSealedLocationsAreAppleOwned() {
        XCTAssertTrue(PathUtilities.isAppleOwnedPath("/System/Library/LaunchDaemons/x.plist"))
        XCTAssertTrue(PathUtilities.isAppleOwnedPath("/Library/Apple/System/Library/x.plist"))
    }

    func testSealedUnixDirectoriesAreAppleOwned() {
        for path in ["/usr/lib/pam/pam_opendirectory.so.2", "/usr/libexec/atrun",
                     "/usr/bin/true", "/usr/sbin/cron", "/bin/sh", "/sbin/launchd"] {
            XCTAssertTrue(PathUtilities.isAppleOwnedPath(path), path)
        }
        XCTAssertFalse(PathUtilities.isAppleOwnedPath("/usr/local/bin/tool"))
        XCTAssertFalse(PathUtilities.isAppleOwnedPath("/usr/bin/../local/lib/x"))
        // A link from the sealed volume to a directory on the writable one.
        XCTAssertFalse(PathUtilities.isAppleOwnedPath("/usr/lib/cron/tabs/root"))
        // On the writable volume and exempt from SIP: printer drivers install here.
        XCTAssertFalse(PathUtilities.isAppleOwnedPath("/usr/libexec/cups/filter/x"))
    }

    /// The Data volume is mounted under /System/Volumes and is writable: this is
    /// the user's home directory by another name.
    func testWritableVolumesUnderSystemAreNotAppleOwned() {
        for path in [
            "/System/Volumes/Data/Users/me/Evil.plist",
            "/System/Volumes/Data/Library/LaunchDaemons/x.plist",
            "/System/Volumes/Update/x",
        ] {
            XCTAssertFalse(PathUtilities.isAppleOwnedPath(path), path)
            XCTAssertFalse(PathUtilities.isSystemPath(path), path)
        }
    }

    func testDotDotDoesNotBorrowAppleTrust() {
        XCTAssertFalse(PathUtilities.isAppleOwnedPath("/System/../Users/me/x.plist"))
        XCTAssertFalse(PathUtilities.isAppleOwnedPath("/System/Library/../../tmp/x"))
        XCTAssertFalse(PathUtilities.isAppleOwnedPath("/System//./../private/tmp/x"))
    }

    /// Registering a link to an Apple file from your own directory is your
    /// registration, not Apple's.
    func testSymlinkToAppleFileIsNotAppleOwned() throws {
        let link = directory + "/link.plist"
        try FileManager.default.createSymbolicLink(
            atPath: link, withDestinationPath: "/System/Library/CoreServices/SystemVersion.plist"
        )
        XCTAssertFalse(PathUtilities.isAppleOwnedPath(link))
    }

    func testLibraryLaunchDirectoriesAreSystemPaths() {
        XCTAssertTrue(PathUtilities.isSystemPath("/Library/LaunchDaemons/x.plist"))
        XCTAssertTrue(PathUtilities.isSystemPath("/Library/LaunchAgents/x.plist"))
        XCTAssertFalse(PathUtilities.isSystemPath("/Users/me/Library/LaunchAgents/x.plist"))
    }

    func testResolvingAMissingLeafKeepsItsName() throws {
        try FileManager.default.createSymbolicLink(
            atPath: directory + "/dir", withDestinationPath: "/usr/lib"
        )
        XCTAssertEqual(PathUtilities.resolvedPath(directory + "/dir/absent/file"),
                       "/usr/lib/absent/file")
    }

    // MARK: - Writability

    func testFindsWhatANonRootUserCouldReplace() throws {
        try XCTSkipIf(getuid() == 0, "describes files owned by a normal user")
        let file = PathUtilities.resolvedPath(directory) + "/daemon"
        try Data().write(to: URL(fileURLWithPath: file))
        XCTAssertEqual(PathUtilities.nonRootWritableComponent(of: file), file)

        // Read-only file, but the directory lets it be swapped.
        XCTAssertEqual(chmod(file, 0o444), 0)
        XCTAssertNotNil(PathUtilities.nonRootWritableComponent(of: file))

        XCTAssertNil(PathUtilities.nonRootWritableComponent(of: "/usr/sbin/cron"))
        XCTAssertNil(PathUtilities.nonRootWritableComponent(
            of: "/System/Library/LaunchDaemons/x.plist"
        ))
    }

    // MARK: - Version and host name

    /// The CLI is usually started through a symlink, where `Bundle.main` finds no
    /// Info.plist and reported version 0.0.0.
    func testVersionIsFoundThroughASymlink() throws {
        let contents = directory + "/Demo.app/Contents"
        try FileManager.default.createDirectory(
            atPath: contents + "/MacOS", withIntermediateDirectories: true
        )
        let plist = try PropertyListSerialization.data(
            fromPropertyList: ["CFBundleShortVersionString": "9.8.7"], format: .xml, options: 0
        )
        try plist.write(to: URL(fileURLWithPath: contents + "/Info.plist"))
        try Data().write(to: URL(fileURLWithPath: contents + "/MacOS/demo"))
        try FileManager.default.createSymbolicLink(
            atPath: directory + "/demo", withDestinationPath: contents + "/MacOS/demo"
        )
        XCTAssertEqual(ToolVersion.version(forExecutable: directory + "/demo"), "9.8.7")
        XCTAssertNil(ToolVersion.version(forExecutable: "/bin/ls"))
        XCTAssertEqual(ScanResult(items: [], errors: [], scanDuration: 0).toolVersion, ToolVersion.current)
    }

    func testHostNameIsReadWithoutDelay() {
        let start = Date()
        XCTAssertFalse(LocalHost.name().isEmpty)
        XCTAssertLessThan(Date().timeIntervalSince(start), 1)
    }
}
