import Foundation

/// Guarded file reads for untrusted paths.
///
/// Every scanner reads files in locations the audited user can write. Plain
/// `Data(contentsOf:)` / `String(contentsOfFile:)` on such a path is unsafe in
/// three ways:
///
/// 1. **It follows symlinks.** Under `sudo launchaudit scan` that turns any
///    user-writable path in the scan set into an arbitrary root-read primitive —
///    point `~/.zshrc` at a root-only file and its contents land in the report.
/// 2. **It blocks forever on a FIFO or character device.** `mkfifo ~/.zshrc` and
///    the scan never finishes: an attacker who can write one file in `$HOME`
///    permanently disables the auditor, which is far cheaper than evading its
///    detection logic.
/// 3. **It is unbounded.** A multi-gigabyte `manifest.json` is read entirely
///    into memory.
///
/// `SafeRead` refuses anything that is not a regular file, caps the read size, and
/// refuses to follow a symlink that a lower-privileged user could have planted
/// while the process is running as root.
///
/// Deliberately dependency-free: this file is compiled into the privileged helper
/// as well as the app, and the helper's target deliberately contains as little
/// code as possible.
public enum SafeRead {

    /// Default ceiling for a configuration file. Shell profiles, plists and
    /// extension manifests are kilobytes; anything past this is not config.
    public static let defaultMaxBytes = 8 * 1024 * 1024

    public enum Failure: Error, LocalizedError {
        case cannotOpen(path: String, errno: Int32)
        case notRegularFile(path: String)
        case tooLarge(path: String, size: Int)
        case unsafeSymlink(path: String)

        public var errorDescription: String? {
            switch self {
            case .cannotOpen(let path, let code):
                if code == EMLINK || code == ELOOP {
                    return "Refused to follow symlink at \(path)"
                }
                return "Cannot open \(path): \(String(cString: strerror(code)))"
            case .notRegularFile(let path):
                return "Refused to read \(path): not a regular file"
            case .tooLarge(let path, let size):
                return "Refused to read \(path): \(size) bytes exceeds the limit"
            case .unsafeSymlink(let path):
                return "Refused to follow a user-writable symlink while running as "
                    + "root: \(path)"
            }
        }

        /// True when the failure was a permissions problem, so callers can
        /// surface "needs privileges" rather than a generic error.
        public var isPermissionDenied: Bool {
            if case .cannotOpen(_, let code) = self { return code == EACCES || code == EPERM }
            return false
        }
    }

    /// Read a regular file, refusing special files, oversized input, and symlinks
    /// that could be redirecting a privileged read.
    ///
    /// Symlinks are **followed** by default. Refusing them outright is too blunt:
    /// macOS itself ships `/System/Library/LaunchAgents/*.plist` as symlinks into
    /// the Cryptex volume, and third-party installers use them too, so a blanket
    /// refusal silently drops real persistence items — the same false-negative
    /// class this whole file exists to prevent.
    ///
    /// What is actually dangerous is narrower: a symlink **the audited user can
    /// replace**, followed by a scan running as root, pointing at a file that user
    /// could not otherwise read. That case is refused; ordinary system symlinks are
    /// not.
    ///
    /// *Every* component counts, not only the last: `~/Library/LaunchAgents` can
    /// itself be the link. A link that stays inside the same home directory is
    /// allowed, since dotfile managers do that and it reveals nothing the user
    /// could not already place there.
    public static func data(
        atPath path: String,
        maxBytes: Int = defaultMaxBytes
    ) throws -> Data {
        try data(atPath: path, maxBytes: maxBytes, isPrivileged: getuid() == 0)
    }

    /// `isPrivileged` is a parameter so the root-only rules can be tested.
    static func data(
        atPath path: String,
        maxBytes: Int = defaultMaxBytes,
        isPrivileged: Bool
    ) throws -> Data {
        // O_NONBLOCK: a FIFO opens immediately instead of blocking for a writer.
        let fd = isPrivileged && isAttackerControlledLocation(path)
            ? try openWithoutRedirection(path)
            : open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { throw Failure.cannotOpen(path: path, errno: errno) }
        defer { close(fd) }
        return try contents(of: fd, path: path, maxBytes: maxBytes)
    }

    /// Read a file only if the place it really lives satisfies `isAllowed`.
    ///
    /// For the privileged helper. No symlink is followed anywhere in the path, and
    /// the location is checked on the *open descriptor*, so there is no moment
    /// between the check and the read in which the file could be swapped.
    static func data(
        atPath path: String,
        maxBytes: Int = defaultMaxBytes,
        whereRealPath isAllowed: (String) -> Bool
    ) throws -> Data {
        let fd = open(canonicalPrefix(path), O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW_ANY)
        guard fd >= 0 else { throw Failure.cannotOpen(path: path, errno: errno) }
        defer { close(fd) }
        guard let actual = realPath(of: fd), isAllowed(actual) else {
            throw Failure.unsafeSymlink(path: path)
        }
        return try contents(of: fd, path: path, maxBytes: maxBytes)
    }

    /// Names in a directory, with the same guarantees as the `whereRealPath` read.
    static func directoryEntries(
        atPath path: String,
        whereRealPath isAllowed: (String) -> Bool
    ) throws -> [String] {
        let fd = open(canonicalPrefix(path), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW_ANY)
        guard fd >= 0 else { throw Failure.cannotOpen(path: path, errno: errno) }
        guard let actual = realPath(of: fd), isAllowed(actual) else {
            close(fd)
            throw Failure.unsafeSymlink(path: path)
        }
        guard let directory = fdopendir(fd) else {
            let code = errno
            close(fd)
            throw Failure.cannotOpen(path: path, errno: code)
        }
        defer { closedir(directory) } // also closes fd

        var names: [String] = []
        while let entry = readdir(directory) {
            let name = withUnsafePointer(to: &entry.pointee.d_name) {
                $0.withMemoryRebound(to: CChar.self, capacity: Int(entry.pointee.d_namlen) + 1) {
                    String(cString: $0)
                }
            }
            if !name.hasPrefix(".") { names.append(name) }
        }
        return names.sorted()
    }

    /// Open a path a user controls while running as root.
    private static func openWithoutRedirection(_ path: String) throws -> Int32 {
        let flags = O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW_ANY
        let fd = open(canonicalPrefix(path), flags)
        guard fd < 0, errno == ELOOP else { return fd }

        // There is a link somewhere. Resolve it, and accept the result only inside
        // the same home. The second open refuses links again, so changing one in
        // the meantime fails instead of redirecting the read.
        guard let home = homeDirectory(containing: path), let resolved = realpath(path, nil) else {
            throw Failure.unsafeSymlink(path: path)
        }
        defer { free(resolved) }
        let target = String(cString: resolved)
        guard target.hasPrefix(home + "/") else { throw Failure.unsafeSymlink(path: path) }
        let second = open(target, flags)
        if second < 0, errno == ELOOP { throw Failure.unsafeSymlink(path: path) }
        return second
    }

    /// `/Users/<name>`, excluding the shared directory anyone can write to.
    private static func homeDirectory(containing path: String) -> String? {
        let parts = path.split(separator: "/", maxSplits: 2, omittingEmptySubsequences: true)
        guard path.hasPrefix("/Users/"), parts.count == 3, parts[1] != "Shared",
              parts[1] != "..", parts[1] != "." else { return nil }
        return "/Users/" + parts[1]
    }

    /// `/var`, `/tmp` and `/etc` are symlinks macOS itself ships. Spell them out so
    /// that refusing every link does not refuse these.
    private static func canonicalPrefix(_ path: String) -> String {
        for prefix in ["/var/", "/tmp/", "/etc/"] where path.hasPrefix(prefix) {
            return "/private" + path
        }
        return path
    }

    private static func realPath(of fd: Int32) -> String? {
        var buffer = [CChar](repeating: 0, count: Int(MAXPATHLEN) + 1)
        guard fcntl(fd, F_GETPATH, &buffer) == 0 else { return nil }
        return String(cString: buffer)
    }

    private static func contents(of fd: Int32, path: String, maxBytes: Int) throws -> Data {
        var st = stat()
        guard fstat(fd, &st) == 0 else {
            throw Failure.cannotOpen(path: path, errno: errno)
        }
        // Regular files only — no FIFOs, devices, sockets or directories.
        guard (st.st_mode & S_IFMT) == S_IFREG else {
            throw Failure.notRegularFile(path: path)
        }
        let size = Int(st.st_size)
        guard size <= maxBytes else {
            throw Failure.tooLarge(path: path, size: size)
        }

        // Now that it is known to be a regular file, blocking reads are safe.
        let flags = fcntl(fd, F_GETFL)
        if flags >= 0 { _ = fcntl(fd, F_SETFL, flags & ~O_NONBLOCK) }

        guard size > 0 else { return Data() }
        var buffer = Data(count: size)
        let bytesRead: Int = buffer.withUnsafeMutableBytes { raw in
            guard let base = raw.baseAddress else { return -1 }
            var total = 0
            while total < size {
                let n = read(fd, base.advanced(by: total), size - total)
                if n > 0 { total += n } else { break }
            }
            return total
        }
        guard bytesRead >= 0 else { throw Failure.cannotOpen(path: path, errno: errno) }
        return bytesRead == size ? buffer : buffer.prefix(bytesRead)
    }

    /// Read a regular file as UTF-8 text, falling back to a lossy decode so a
    /// config file with stray bytes is still analyzed rather than skipped.
    public static func text(
        atPath path: String,
        maxBytes: Int = defaultMaxBytes
    ) throws -> String {
        let raw = try data(atPath: path, maxBytes: maxBytes)
        if let utf8 = String(data: raw, encoding: .utf8) { return utf8 }
        return String(decoding: raw, as: UTF8.self)
    }

    /// Whether a path sits somewhere a non-root user could have planted it.
    ///
    /// Anything inside a home directory or a world-writable directory qualifies,
    /// as does a directory owned by a user, such as a Homebrew prefix.
    /// Apple-owned, SIP-protected locations do not — macOS ships symlinks there
    /// itself, and an unprivileged user cannot create them.
    private static func isAttackerControlledLocation(_ path: String) -> Bool {
        let appleOwned = ["/System/", "/Library/Apple/"]
        if appleOwned.contains(where: { path.hasPrefix($0) }) { return false }

        if path.hasPrefix("/Users/") { return true }

        let worldWritable = [
            "/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/",
            "/Users/Shared/", "/private/var/folders/", "/var/folders/",
        ]
        if worldWritable.contains(where: { path.hasPrefix($0) }) { return true }

        // Otherwise consult the containing directory's mode bits.
        let directory = (path as NSString).deletingLastPathComponent
        var st = stat()
        guard !directory.isEmpty, stat(directory, &st) == 0 else { return false }
        return (st.st_mode & S_IWOTH) != 0 || st.st_uid >= 500
    }

    /// Byte size of a regular file without reading it.
    public static func size(atPath path: String) -> Int? {
        var st = stat()
        guard lstat(path, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else { return nil }
        return Int(st.st_size)
    }
}
