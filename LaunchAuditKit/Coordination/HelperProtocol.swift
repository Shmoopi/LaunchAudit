import Foundation
import Security

/// XPC protocol for the privileged helper tool.
///
/// The helper runs as root, so it does as little as possible: two fixed commands
/// and reads of a short list of root-only files. World-readable locations
/// (`/Library/LaunchDaemons`, `/etc/pam.d`, launchd's override database) are read
/// by the app itself.
@objc public protocol LaunchAuditHelperProtocol {

    /// Run sfltool dumpbtm and return the output.
    func dumpBTM(
        reply: @escaping (String?, String?) -> Void
    )

    /// Run profiles list and return the output.
    func listConfigurationProfiles(
        reply: @escaping (String?, String?) -> Void
    )

    /// Names of the per-user crontabs in `/private/var/at/tabs`.
    func listCrontabs(
        reply: @escaping ([String]?, String?) -> Void
    )

    /// Read one of the files `HelperConstants.isPathAllowed` accepts.
    ///
    /// Both arguments are nil when the file does not exist, which is a real
    /// answer ("nothing configured") and must not look like a failure.
    func readFileContents(
        atPath path: String,
        reply: @escaping (Data?, String?) -> Void
    )
}

/// Shared constants for the XPC connection.
public enum HelperConstants {
    public static let machServiceName = "net.shmoopi.launchaudit.helper"
    public static let helperBundleID = "net.shmoopi.launchaudit.helper"
    public static let appBundleID = "net.shmoopi.launchaudit"
    public static let daemonPlistName = "net.shmoopi.launchaudit.helper.plist"

    /// Where login and logout hooks are configured. Readable by root alone.
    public static let rootLoginWindowPreferences =
        "/private/var/root/Library/Preferences/com.apple.loginwindow.plist"

    /// Per-user crontabs. Readable by root alone.
    public static let crontabDirectory = "/private/var/at/tabs"

    /// The individual files the helper will read.
    public static let allowedFiles: Set<String> = [rootLoginWindowPreferences]

    /// Directories whose *immediate* files the helper will read. Nothing deeper.
    public static let allowedDirectories: Set<String> = [crontabDirectory]

    /// Everything the helper can read.
    ///
    /// This used to include all of root's Preferences and four databases that no
    /// caller ever asked for. Background Task Management and profiles go through
    /// Apple's own commands and need no file access here.
    public static var allowedPaths: Set<String> { allowedFiles.union(allowedDirectories) }

    /// Whether the helper may read `path`.
    ///
    /// Compares whole path components, after canonicalizing with `normalize` and,
    /// when the path exists, with `realpath(3)`. `NSString.standardizingPath` is
    /// not used because it strips a leading `/private` only when the result
    /// exists, and `hasPrefix` alone is not used because `/private/var/attacker`
    /// begins with `/private/var/at`.
    ///
    /// This is a first check with a clear error. The one that counts is made on
    /// the opened descriptor: see `SafeRead.data(atPath:maxBytes:whereRealPath:)`.
    public static func isPathAllowed(_ path: String) -> Bool {
        isPathAllowed(path, files: allowedFiles, directories: allowedDirectories)
    }

    static func isPathAllowed(
        _ path: String, files: Set<String>, directories: Set<String>
    ) -> Bool {
        guard path.hasPrefix("/"), !path.contains("\0") else { return false }

        // Deterministic, and independent of what exists.
        guard isListed(normalize(path), files: files, directories: directories) else {
            return false
        }
        // Then where it really leads, so a symlink cannot widen the boundary.
        guard let resolved = realpath(path, nil) else { return true }
        defer { free(resolved) }
        return isListed(normalize(String(cString: resolved)), files: files, directories: directories)
    }

    /// `candidate` must already be canonical.
    static func isListed(
        _ candidate: String, files: Set<String>, directories: Set<String>
    ) -> Bool {
        if files.contains(where: { normalize($0) == candidate }) { return true }
        return directories.contains { directory in
            let base = normalize(directory)
            guard candidate != base else { return true }
            guard candidate.hasPrefix(base + "/") else { return false }
            return !candidate.dropFirst(base.count + 1).contains("/")
        }
    }

    /// Canonicalize a path textually: resolve `.` and `..`, collapse duplicate
    /// separators, and spell the firmlinked system directories one way.
    ///
    /// `NSString.standardizingPath` is deliberately not used. It strips a leading
    /// `/private` whenever the result still resolves, which silently moved
    /// `/private/var/at/jobs` outside the allowlist — and it did so only when the
    /// path happened to exist, making the check's behaviour depend on filesystem
    /// state.
    static func normalize(_ path: String) -> String {
        var components: [String] = []
        for component in path.components(separatedBy: "/") {
            switch component {
            case "", ".":
                continue
            case "..":
                if !components.isEmpty { components.removeLast() }
            default:
                components.append(component)
            }
        }

        var result = "/" + components.joined(separator: "/")

        // `/var`, `/etc` and `/tmp` are symlinks into `/private`. Spell them the
        // long way so both forms compare equal.
        for short in ["var", "etc", "tmp"] {
            if result == "/\(short)" { return "/private/\(short)" }
            if result.hasPrefix("/\(short)/") {
                result = "/private" + result
                break
            }
        }
        return result
    }
}

// MARK: - Peer authentication

/// Code requirements each side of the XPC connection demands of the other.
public enum HelperTrust {

    /// Requirement for the peer with bundle identifier `identifier`, or `nil` when
    /// this process has no signing identity to compare it with.
    ///
    /// A build with no team identifier (unsigned, or signed to run locally) gets
    /// `nil` and must refuse to talk: it cannot describe a trustworthy peer.
    public static func requirement(forPeer identifier: String) -> String? {
        guard let teamID = ownTeamIdentifier() else { return nil }
        #if DEBUG
        // Local debug builds are signed with an Apple Development certificate.
        // Same team, but not a Developer ID.
        return requirement(identifier: identifier, teamID: teamID, requiresDeveloperID: false)
        #else
        return requirement(identifier: identifier, teamID: teamID, requiresDeveloperID: true)
        #endif
    }

    /// Pinning the identifier alone is not enough: `identifier "…" and anchor apple
    /// generic` is satisfied by anyone with an Apple developer account. The
    /// `subject.OU` pin makes it specific to our team. The two certificate markers
    /// limit that to Developer ID distribution signing (intermediate …6.2.6 and
    /// leaf …6.1.13), so a development or ad hoc distribution certificate of the
    /// same team, which is held by far more machines, does not qualify.
    static func requirement(
        identifier: String, teamID: String, requiresDeveloperID: Bool
    ) -> String? {
        // `setCodeSigningRequirement` raises for a malformed string, so only
        // interpolate values of the documented shape.
        guard teamID.range(of: #"^[A-Z0-9]{6,12}$"#, options: .regularExpression) != nil,
              identifier.range(of: #"^[A-Za-z0-9.\-]+$"#, options: .regularExpression) != nil
        else { return nil }

        var clauses = ["identifier \"\(identifier)\"", "anchor apple generic"]
        if requiresDeveloperID {
            clauses.append("certificate 1[field.1.2.840.113635.100.6.2.6]")
            clauses.append("certificate leaf[field.1.2.840.113635.100.6.1.13]")
        }
        clauses.append("certificate leaf[subject.OU] = \"\(teamID)\"")
        return clauses.joined(separator: " and ")
    }

    /// The team that signed the running process. Read from our own signature
    /// rather than hard-coded, so it cannot drift out of sync with the build.
    static func ownTeamIdentifier() -> String? {
        var code: SecCode?
        guard SecCodeCopySelf(SecCSFlags(), &code) == errSecSuccess, let code else { return nil }

        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(code, SecCSFlags(), &staticCode) == errSecSuccess,
              let staticCode else { return nil }

        var infoRef: CFDictionary?
        guard SecCodeCopySigningInformation(
            staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &infoRef
        ) == errSecSuccess,
              let info = infoRef as? [String: Any],
              let teamID = info[kSecCodeInfoTeamIdentifier as String] as? String,
              !teamID.isEmpty else { return nil }
        return teamID
    }
}
