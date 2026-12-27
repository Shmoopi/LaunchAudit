import Foundation

public struct PathUtilities: Sendable {

    public static let homeDirectory = FileManager.default.homeDirectoryForCurrentUser.path
    public static let currentUser = NSUserName()

    /// True when the process is running with root privileges.
    public static var isRoot: Bool { getuid() == 0 }

    /// Home directories to scan for user-scoped persistence.
    ///
    /// Under `sudo`, `homeDirectoryForCurrentUser` is root's home, so scanning
    /// only that directory means a privileged scan sees *less* user data than an
    /// unprivileged one — it misses every real account's `~/Library`. When root,
    /// enumerate the actual user accounts instead.
    public static func scannableHomeDirectories() -> [(user: String, home: String)] {
        guard isRoot else { return [(currentUser, homeDirectory)] }

        var results: [(user: String, home: String)] = []
        setpwent()
        while let entry = getpwent() {
            let uid = entry.pointee.pw_uid
            // Skip service accounts; real accounts start at 500 on macOS.
            guard uid >= 500 else { continue }
            let name = String(cString: entry.pointee.pw_name)
            let home = String(cString: entry.pointee.pw_dir)
            guard home.hasPrefix("/Users/"), home != "/Users/Deleted Users",
                  isDirectory(home) else { continue }
            results.append((name, home))
        }
        endpwent()

        if results.isEmpty { results.append((currentUser, homeDirectory)) }
        return results
    }

    /// Get file timestamps (creation and modification dates).
    public static func timestamps(for path: String) -> ItemTimestamps {
        let fm = FileManager.default
        guard let attrs = try? fm.attributesOfItem(atPath: path) else {
            return ItemTimestamps()
        }
        return ItemTimestamps(
            created: attrs[.creationDate] as? Date,
            modified: attrs[.modificationDate] as? Date
        )
    }

    /// Check if a path exists.
    public static func exists(_ path: String) -> Bool {
        FileManager.default.fileExists(atPath: path)
    }

    /// Check if a path is a directory.
    public static func isDirectory(_ path: String) -> Bool {
        var isDir: ObjCBool = false
        return FileManager.default.fileExists(atPath: path, isDirectory: &isDir) && isDir.boolValue
    }

    /// Whether a path is a bundle that carries its own code signature (a kext,
    /// plugin or app), as opposed to a plain directory such as a `.savedState`
    /// folder or a document bundle such as an Automator `.workflow`.
    public static func isSignedBundle(_ path: String) -> Bool {
        guard isDirectory(path) else { return false }
        let base = path as NSString
        return exists(base.appendingPathComponent("Contents/_CodeSignature"))
            || exists(base.appendingPathComponent("_CodeSignature"))
    }

    /// Whether a file starts like a compiled program, as opposed to a script.
    /// Only a compiled program can carry a signature worth asking about.
    static func isMachO(_ path: String) -> Bool {
        // Non-blocking, and regular files only: opening a FIFO would hang.
        let descriptor = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC)
        guard descriptor >= 0 else { return false }
        defer { close(descriptor) }
        var info = stat()
        guard fstat(descriptor, &info) == 0, info.st_mode & S_IFMT == S_IFREG else { return false }
        var magic: UInt32 = 0
        guard read(descriptor, &magic, 4) == 4 else { return false }
        return [0xFEED_FACE, 0xFEED_FACF, 0xCAFE_BABE, 0xCAFE_BABF].contains(magic.bigEndian)
            || [0xFEED_FACE, 0xFEED_FACF].contains(magic.littleEndian)
    }

    /// List subdirectories in a directory.
    public static func listDirectories(in directory: String) -> [String] {
        let fm = FileManager.default
        guard let items = try? fm.contentsOfDirectory(atPath: directory) else {
            return []
        }
        return items
            .filter { !$0.hasPrefix(".") }
            .map { (directory as NSString).appendingPathComponent($0) }
            .filter { isDirectory($0) }
    }

    /// List bundles (directories with a given extension) in a directory.
    public static func listBundles(
        in directory: String,
        withExtension ext: String
    ) -> [String] {
        listBundles(in: directory, withExtensions: [ext])
    }

    /// List bundles matching any of the given extensions.
    public static func listBundles(
        in directory: String,
        withExtensions exts: [String]
    ) -> [String] {
        let fm = FileManager.default
        guard let items = try? fm.contentsOfDirectory(atPath: directory) else {
            return []
        }
        let wanted = Set(exts)
        return items
            .filter { wanted.contains(($0 as NSString).pathExtension) }
            .map { (directory as NSString).appendingPathComponent($0) }
    }

    /// Check if a file is writable by the current user.
    public static func isWritable(_ path: String) -> Bool {
        FileManager.default.isWritableFile(atPath: path)
    }

    /// Whether anyone other than root can modify `path`.
    ///
    /// This is the question every "writable" finding is really asking: could a
    /// less-privileged account plant or alter this file. `isWritable` answers
    /// "can *this process* write it", which is the same thing in an unprivileged
    /// scan but not under `sudo`: root ignores permission bits, so a privileged
    /// scan reported every file in `/etc` and `/usr/libexec`, including
    /// `r--r--r-- root:wheel` ones, as writable and therefore Critical.
    public static func isWritableByNonRoot(_ path: String) -> Bool {
        // Unprivileged, the process's own answer is exact and also covers ACLs.
        guard isRoot else { return isWritable(path) }
        var st = stat()
        guard stat(path, &st) == 0 else { return false }
        return modeAllowsNonRootWrite(mode: st.st_mode, owner: st.st_uid, group: st.st_gid)
    }

    /// Permission bits that let a non-root account write a file: anyone, a group
    /// other than `wheel`, or an owner other than root.
    static func modeAllowsNonRootWrite(mode: mode_t, owner: uid_t, group: gid_t) -> Bool {
        if mode & S_IWOTH != 0 { return true }
        if mode & S_IWGRP != 0, group != 0 { return true }
        if mode & S_IWUSR != 0, owner != 0 { return true }
        return false
    }

    /// Directories that are attacker-controlled without being world-writable —
    /// per-user temporary storage, which any process running as that user owns.
    private static let userControlledPrefixes = [
        "/private/var/folders/", "/var/folders/",
    ]

    /// Well-known world-writable roots. Kept as a fast path so the answer does not
    /// depend on the directory existing or being statable.
    private static let worldWritablePrefixes = [
        "/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/",
        "/Users/Shared/",
    ]

    /// Check whether a path lives in a directory anyone can write to.
    ///
    /// Mode bits are consulted in addition to the prefix list, so a world-writable
    /// directory created by an installer is caught too. Note this uses `stat` rather
    /// than `lstat`: the question is about the *effective* directory, and `/tmp` is a
    /// symlink whose own mode bits are not world-writable — `lstat` would inspect
    /// the link and answer "no" for everything under `/tmp`.
    ///
    /// When the immediate parent does not exist, the nearest existing ancestor is
    /// used, so a reference to a not-yet-created file in a world-writable directory
    /// is still flagged.
    public static func isInWorldWritableDirectory(_ path: String) -> Bool {
        if worldWritablePrefixes.contains(where: { path.hasPrefix($0) }) { return true }
        if userControlledPrefixes.contains(where: { path.hasPrefix($0) }) { return true }

        var directory = (path as NSString).deletingLastPathComponent
        var depth = 0
        while !directory.isEmpty, directory != "/", depth < 64 {
            var st = stat()
            if stat(directory, &st) == 0 {
                return (st.st_mode & S_IWOTH) != 0
            }
            directory = (directory as NSString).deletingLastPathComponent
            depth += 1
        }
        return false
    }

    /// Check if a filename/path is hidden (starts with a dot).
    public static func isHidden(_ path: String) -> Bool {
        let filename = (path as NSString).lastPathComponent
        return filename.hasPrefix(".")
    }

    /// Locations that hold operating-system configuration, where an unexpected
    /// or recently modified entry is meaningful.
    ///
    /// `/System/` alone is too narrow: `/etc` is a symlink to `/private/etc` on
    /// the *writable* Data volume, and it is where PAM, sudoers, periodic and
    /// shell-profile persistence live. `/Library/LaunchDaemons` and
    /// `/Library/LaunchAgents` are included because a plist there that a non-root
    /// account can edit is a direct route to running code as root, or as every
    /// user who logs in.
    public static func isSystemPath(_ path: String) -> Bool {
        let prefixes = [
            "/System/", "/Library/Apple/",
            "/Library/LaunchDaemons/", "/Library/LaunchAgents/",
            "/etc/", "/private/etc/",
            "/usr/lib/", "/usr/libexec/", "/usr/sbin/", "/usr/bin/",
            "/bin/", "/sbin/",
        ]
        let normalized = lexicallyNormalized(path)
        return prefixes.contains { normalized.hasPrefix($0) } && !isOnWritableSystemVolume(normalized)
    }

    /// Paths where only Apple ships content. Used to decide whether an
    /// Apple-signed binary was registered by Apple or pointed at by a third
    /// party. `/Library/Apple/` is included because that is where Apple delivers
    /// out-of-band updates (XProtect, MRT) outside the sealed system volume.
    ///
    /// Both the path as written and the place it resolves to must be Apple's.
    /// The first stops a user from registering a symlink to an Apple file in
    /// their own directory; the second stops `/System/../Users/me/x` and symlinks
    /// leading out. `/System/Volumes/` is excluded because it is where the
    /// *writable* volumes are mounted: `/System/Volumes/Data/Users/me` is simply
    /// the user's home directory under another name.
    public static func isAppleOwnedPath(_ path: String) -> Bool {
        // Cheap textual rejection first: almost everything outside /System stops
        // here without touching the disk.
        guard isLexicallyAppleOwned(lexicallyNormalized(path)) else { return false }
        return isLexicallyAppleOwned(resolvedPath(path))
    }

    /// `/usr/local/` is absent on purpose: it is on the writable volume. Links that
    /// lead off the sealed one, such as `/usr/lib/cron`, are caught by resolving.
    private static let appleOwnedPrefixes = [
        "/System/", "/Library/Apple/",
        "/usr/lib/", "/usr/libexec/", "/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/",
    ]

    /// Under a sealed directory, but firmlinked to the writable volume and exempt from
    /// SIP (`/usr/share/firmlinks`, `rootless.conf`). Printer vendors install their own
    /// backends and filters among Apple's in `/usr/libexec/cups`.
    private static let writableExceptions = [
        "/usr/libexec/cups/", "/System/Library/Caches/", "/System/Library/Speech/",
    ]

    private static func isLexicallyAppleOwned(_ path: String) -> Bool {
        guard appleOwnedPrefixes.contains(where: { path.hasPrefix($0) }),
              !writableExceptions.contains(where: { path.hasPrefix($0) }) else { return false }
        return !isOnWritableSystemVolume(path)
    }

    /// Under `/System/Volumes/` everything is a mount point. Only the cryptexes,
    /// which are sealed, read-only disk images, hold Apple-only content; Safari's
    /// launch agents resolve there.
    private static func isOnWritableSystemVolume(_ path: String) -> Bool {
        path.hasPrefix("/System/Volumes/")
            && !path.hasPrefix("/System/Volumes/Preboot/Cryptexes/")
    }

    // MARK: - Canonical paths

    /// Resolve `.` , `..` and duplicate separators without touching the disk.
    static func lexicallyNormalized(_ path: String) -> String {
        guard path.hasPrefix("/") else { return path }
        guard path.contains("//") || path.contains("/.") else { return path }
        var components: [Substring] = []
        for component in path.split(separator: "/", omittingEmptySubsequences: true) {
            switch component {
            case ".": continue
            case "..": if !components.isEmpty { components.removeLast() }
            default: components.append(component)
            }
        }
        return "/" + components.joined(separator: "/")
    }

    /// The path with every symlink resolved.
    ///
    /// When the leaf does not exist, the nearest existing ancestor is resolved and
    /// the remainder appended, so a dangling path still gets a meaningful answer.
    /// Answers are cached until `clearResolutionCache()`, which each scan calls:
    /// the UI re-evaluates these properties for every item on every keystroke.
    public static func resolvedPath(_ path: String) -> String {
        guard path.hasPrefix("/") else { return path }
        if let cached = resolutionCache.value(for: path) { return cached }

        var current = path
        var remainder: [String] = []
        var answer = lexicallyNormalized(path)
        for _ in 0..<256 {
            if let resolved = realpath(current, nil) {
                defer { free(resolved) }
                let base = String(cString: resolved)
                answer = remainder.isEmpty
                    ? base
                    : lexicallyNormalized(base + "/" + remainder.reversed().joined(separator: "/"))
                break
            }
            guard current != "/", !current.isEmpty else { break }
            remainder.append((current as NSString).lastPathComponent)
            current = (current as NSString).deletingLastPathComponent
        }
        resolutionCache.set(answer, for: path)
        return answer
    }

    /// Forget resolved symlinks. Called at the start of every scan.
    public static func clearResolutionCache() { resolutionCache.clear() }

    private static let resolutionCache = ResolutionCache()

    private final class ResolutionCache: @unchecked Sendable {
        private let lock = NSLock()
        private var storage: [String: String] = [:]

        func value(for key: String) -> String? {
            lock.lock(); defer { lock.unlock() }
            return storage[key]
        }
        func set(_ value: String, for key: String) {
            lock.lock(); defer { lock.unlock() }
            storage[key] = value
        }
        func clear() {
            lock.lock(); defer { lock.unlock() }
            storage.removeAll()
        }
    }

    // MARK: - Privilege escalation

    /// What a non-root account could alter to change the code at `path`: the file
    /// itself, or a directory it could be swapped out of. `nil` when neither.
    ///
    /// The immediate parent is checked for any non-root write access. Higher
    /// ancestors count only when a user owns them or anyone can write to them:
    /// `/Applications` is writable by the admin group on every Mac, and reporting
    /// that for each app in it would say nothing.
    public static func nonRootWritableComponent(of path: String) -> String? {
        guard path.hasPrefix("/"), !isAppleOwnedPath(path) else { return nil }
        let target = resolvedPath(path)

        var st = stat()
        let exists = stat(target, &st) == 0
        let fileOwner = st.st_uid
        if exists, isWritableByNonRoot(target)
            || modeAllowsNonRootWrite(mode: st.st_mode, owner: st.st_uid, group: st.st_gid) {
            return target
        }

        var directory = (target as NSString).deletingLastPathComponent
        var isImmediateParent = true
        while !directory.isEmpty, directory != "/" {
            var dir = stat()
            if stat(directory, &dir) == 0 {
                // In a sticky directory only the owner can replace a root-owned file.
                let isProtectedBySticky = (dir.st_mode & S_ISVTX) != 0
                    && dir.st_uid == 0 && exists && fileOwner == 0
                let writable = isImmediateParent
                    ? modeAllowsNonRootWrite(mode: dir.st_mode, owner: dir.st_uid, group: dir.st_gid)
                        || isWritableByNonRoot(directory)
                    : (dir.st_mode & S_IWOTH) != 0
                        // Real accounts only: service accounts own parts of /var.
                        || (dir.st_uid >= 500 && (dir.st_mode & S_IWUSR) != 0)
                if writable, !isProtectedBySticky { return directory }
                isImmediateParent = false
            }
            directory = (directory as NSString).deletingLastPathComponent
        }
        return nil
    }
}
