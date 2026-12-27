import Foundation

/// The version of LaunchAudit that is running. The only source of truth for it.
public enum ToolVersion {

    /// `CFBundleShortVersionString` of the app this executable belongs to, or
    /// "unknown" when it cannot be found. Never a hard-coded number: a wrong
    /// version in a report is worse than an admitted gap.
    public static let current = value(forKey: versionKey) ?? "unknown"

    /// `NSHumanReadableCopyright` of the same app.
    public static let copyright = value(forKey: "NSHumanReadableCopyright") ?? "Shmoopi LLC"

    private static let versionKey = "CFBundleShortVersionString"

    private static func value(forKey key: String) -> String? {
        if let path = executablePath(), let value = value(forKey: key, executable: path) {
            return value
        }
        return Bundle.main.object(forInfoDictionaryKey: key) as? String
    }

    /// The version of the app bundle enclosing `path`, following symlinks.
    ///
    /// The CLI is normally started through a symlink such as
    /// `/usr/local/bin/launchaudit`. `Bundle.main` takes that location at face
    /// value, finds no Info.plist beside it, and has no version to give.
    static func version(forExecutable path: String) -> String? {
        value(forKey: versionKey, executable: path)
    }

    private static func value(forKey key: String, executable path: String) -> String? {
        guard let resolved = realpath(path, nil) else { return nil }
        defer { free(resolved) }

        var directory = (String(cString: resolved) as NSString).deletingLastPathComponent
        while !directory.isEmpty, directory != "/" {
            if (directory as NSString).pathExtension == "app" {
                let info = (directory as NSString).appendingPathComponent("Contents/Info.plist")
                guard let data = FileManager.default.contents(atPath: info),
                      let plist = try? PropertyListSerialization.propertyList(
                        from: data, format: nil
                      ) as? [String: Any]
                else { return nil }
                return plist[key] as? String
            }
            directory = (directory as NSString).deletingLastPathComponent
        }
        return nil
    }

    private static func executablePath() -> String? {
        var size: UInt32 = 0
        _NSGetExecutablePath(nil, &size)
        var buffer = [CChar](repeating: 0, count: Int(size) + 1)
        guard _NSGetExecutablePath(&buffer, &size) == 0 else { return nil }
        return String(cString: buffer)
    }
}

/// The name of this Mac, read without any network traffic.
public enum LocalHost {
    /// `ProcessInfo.hostName` performs a reverse DNS lookup: it stalled for 35
    /// seconds on a slow resolver, and it is network traffic from a tool that
    /// promises none. `gethostname` only asks the kernel.
    public static func name() -> String {
        var buffer = [CChar](repeating: 0, count: Int(MAXHOSTNAMELEN) + 1)
        guard gethostname(&buffer, buffer.count - 1) == 0 else { return "unknown" }
        let name = String(cString: buffer)
        return name.isEmpty ? "unknown" : name
    }
}
