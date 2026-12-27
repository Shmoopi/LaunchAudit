import Foundation

// Shared plumbing for scanners: telling "absent" from "blind", mapping failures
// to `ScanError`, and running per-user tools when the scan itself runs as root.

/// Whether a path is there, with "I was not allowed to look" kept distinct.
///
/// `FileManager.fileExists` answers `false` for both ENOENT and EACCES, which is
/// how an unreadable location ends up reported as a clean one.
enum PathStatus: Equatable, Sendable {
    case present
    case absent
    /// `stat` failed for a reason other than absence.
    case inaccessible(errno: Int32)

    static func of(_ path: String) -> PathStatus {
        var info = stat()
        if stat(path, &info) == 0 { return .present }
        let code = errno
        return code == ENOENT || code == ENOTDIR ? .absent : .inaccessible(errno: code)
    }
}

enum ScanErrorFactory {

    /// Appended when macOS privacy protection (TCC) blocked the read. TCC applies
    /// to root as well, so this must never suggest `sudo`.
    static let fullDiskAccessHint = "macOS privacy protection blocked access. Grant "
        + "Full Disk Access to LaunchAudit (or to your terminal app when using the "
        + "command-line tool) in System Settings → Privacy & Security → Full Disk "
        + "Access, then scan again."

    /// The POSIX code behind an error, however deeply Foundation wrapped it.
    static func posixCode(of error: Error) -> Int32? {
        if let failure = error as? SafeRead.Failure {
            if case .cannotOpen(_, let code) = failure { return code }
            return nil
        }
        var current: NSError? = error as NSError
        while let candidate = current {
            if candidate.domain == NSPOSIXErrorDomain { return Int32(candidate.code) }
            current = candidate.userInfo[NSUnderlyingErrorKey] as? NSError
        }
        return nil
    }

    /// Whether a failure left something unexamined. Only two kinds do not: the file
    /// is not there (a dangling link, or removed mid-scan), and it was read but its
    /// contents are malformed. Anything unrecognized counts as lost.
    static func losesCoverage(_ error: Error) -> Bool {
        if let code = posixCode(of: error) { return code != ENOENT && code != ENOTDIR }
        if error is PlistParserError || error is DecodingError { return false }
        let nsError = error as NSError
        guard nsError.domain == NSCocoaErrorDomain else { return true }
        // Property-list and JSON parsers share the first range.
        return !(NSPropertyListErrorMinimum...NSPropertyListErrorMaximum).contains(nsError.code)
            && nsError.code != NSFileNoSuchFileError
            && nsError.code != NSFileReadNoSuchFileError
    }

    /// - Parameter lostCoverage: overrides the classification, for a file that is
    ///   the only source of its category: there, malformed means unexamined.
    static func make(
        _ error: Error,
        category: PersistenceCategory,
        path: String? = nil,
        lostCoverage: Bool? = nil
    ) -> ScanError {
        let code = posixCode(of: error)
        let nsError = error as NSError
        let denied = code == EACCES || code == EPERM
            || (nsError.domain == NSCocoaErrorDomain
                && nsError.code == NSFileReadNoPermissionError)
        var message = error.localizedDescription
        // EPERM (rather than EACCES) on a read is the signature of a TCC denial:
        // the permission bits allowed it and the privacy layer did not.
        if code == EPERM { message += " — " + fullDiskAccessHint }
        return ScanError(
            category: category, path: path, message: message, isPermissionDenied: denied,
            lostCoverage: lostCoverage ?? losesCoverage(error)
        )
    }

    /// A read that needs root failed. Unprivileged, the ways to get it are named; as
    /// root it is an ordinary failure and suggesting `sudo` would be nonsense.
    static func needsPrivilege(
        _ what: String,
        error: Error,
        category: PersistenceCategory,
        path: String? = nil,
        isRoot: Bool = PathUtilities.isRoot
    ) -> ScanError {
        var detail = error.localizedDescription
        if detail.hasSuffix(".") { detail.removeLast() }
        var message = "\(what): \(detail)."
        if !isRoot {
            message += " This needs root: either approve the LaunchAudit helper in "
                + "System Settings → General → Login Items & Extensions, or run "
                + "`sudo launchaudit scan`."
        }
        return ScanError(
            category: category, path: path, message: message,
            isPermissionDenied: !isRoot, lostCoverage: true
        )
    }

    static func make(
        errno code: Int32,
        category: PersistenceCategory,
        path: String
    ) -> ScanError {
        make(SafeRead.Failure.cannotOpen(path: path, errno: code),
             category: category, path: path)
    }
}

/// Finds the program inside an application bundle.
enum AppBundle {
    /// Path of the app's main executable, or nil when it names none that exists.
    static func executable(in appPath: String) -> String? {
        let bundle = appPath as NSString
        guard let info = try? PlistParser().parse(
                  at: bundle.appendingPathComponent("Contents/Info.plist")
              ),
              let name = info["CFBundleExecutable"] as? String else { return nil }
        let path = bundle.appendingPathComponent("Contents/MacOS/\(name)")
        return PathUtilities.exists(path) ? path : nil
    }
}

/// A user account whose home directory is scanned.
typealias ScannedHome = (user: String, home: String)

/// Runs tools whose answer depends on *which user* asks.
///
/// `pluginkit` reports the calling user's extensions, so under `sudo` a direct
/// call describes root, an account nobody uses. As root each real account is
/// queried in its own session instead.
enum UserCommand {

    struct Invocation: Equatable, Sendable {
        let executable: String
        let arguments: [String]
    }

    /// The command line that runs `tool` as `user`. Unprivileged, that is the tool.
    static func invocation(
        tool: String,
        arguments: [String],
        user: String,
        uid: uid_t,
        isRoot: Bool
    ) -> Invocation {
        guard isRoot else { return Invocation(executable: tool, arguments: arguments) }
        // `asuser` enters the user's launchd/bootstrap context; `sudo -u` then
        // drops the uid. Root needs no password for either.
        return Invocation(
            executable: "/bin/launchctl",
            arguments: ["asuser", "\(uid)", "/usr/bin/sudo", "-n", "-H", "-u", user, tool]
                + arguments
        )
    }

    /// Who is using the Mac's own screen, or nil at the login window.
    static func consoleUser() -> String? {
        var info = stat()
        guard stat("/dev/console", &info) == 0, info.st_uid >= 500,
              let entry = getpwuid(info.st_uid) else { return nil }
        return String(cString: entry.pointee.pw_name)
    }

    static func uid(of user: String) -> uid_t? {
        guard let entry = getpwnam(user) else { return nil }
        return entry.pointee.pw_uid
    }

    static func run(
        tool: String,
        arguments: [String],
        user: String,
        timeout: TimeInterval
    ) async throws -> String {
        guard let uid = uid(of: user) else {
            throw SafeRead.Failure.cannotOpen(path: user, errno: ENOENT)
        }
        let command = invocation(
            tool: tool, arguments: arguments, user: user, uid: uid,
            isRoot: PathUtilities.isRoot
        )
        return try await ProcessRunner.shared.run(
            command.executable, arguments: command.arguments, timeout: timeout
        )
    }
}

extension Sequence where Element == ScannedHome {
    /// The account whose home contains `path`, matched on whole path components so
    /// `/Users/al` does not claim `/Users/alice/…`.
    func owner(ofPath path: String) -> ItemOwner {
        for (user, home) in self where path == home || path.hasPrefix(home + "/") {
            return .user(user)
        }
        return .system
    }
}
