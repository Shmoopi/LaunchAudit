import XCTest
@testable import LaunchAudit

/// A throwaway directory tree for scanners that read files.
final class ScannerFixture {
    let root: String

    init() throws {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("LaunchAuditTests-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        // `resolvingSymlinksInPath` strips `/private`; the kernel's answer does not.
        let resolved = try XCTUnwrap(realpath(url.path, nil))
        defer { free(resolved) }
        root = String(cString: resolved)
    }

    deinit {
        // Restore any directory a test made unreadable, or removal fails.
        for path in locked { chmod(path, 0o755) }
        try? FileManager.default.removeItem(atPath: root)
    }

    private var locked: [String] = []

    func path(_ relative: String) -> String { (root as NSString).appendingPathComponent(relative) }

    @discardableResult
    func directory(_ relative: String) throws -> String {
        try FileManager.default.createDirectory(
            atPath: path(relative), withIntermediateDirectories: true
        )
        return path(relative)
    }

    @discardableResult
    func file(_ relative: String, _ contents: Data) throws -> String {
        try directory((relative as NSString).deletingLastPathComponent)
        try contents.write(to: URL(fileURLWithPath: path(relative)))
        return path(relative)
    }

    @discardableResult
    func file(_ relative: String, _ contents: String = "") throws -> String {
        try file(relative, Data(contents.utf8))
    }

    @discardableResult
    func plist(_ relative: String, _ value: Any) throws -> String {
        try file(relative, PropertyListSerialization.data(
            fromPropertyList: value, format: .xml, options: 0
        ))
    }

    func makeUnreadable(_ relative: String) throws {
        try XCTSkipIf(getuid() == 0, "root ignores permission bits")
        locked.append(path(relative))
        XCTAssertEqual(chmod(path(relative), 0), 0)
    }
}
