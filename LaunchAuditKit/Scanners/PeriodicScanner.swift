import Foundation

public struct PeriodicScanner: PersistenceScanner {
    public let category = PersistenceCategory.periodicTasks
    public let requiresPrivilege = false

    /// Prefix for every path, so tests can point at a fixture tree.
    private let root: String

    private static let periods = ["daily", "weekly", "monthly"]

    private var periodicBinary: String { root + "/usr/sbin/periodic" }

    private var scriptDirectories: [String] {
        ["/etc/periodic", "/usr/local/etc/periodic"].flatMap { base in
            Self.periods.map { "\(root)\(base)/\($0)" }
        }
    }

    /// Shell fragments `periodic` sources, so any command in them runs as root.
    private var configurationFiles: [String] {
        ["/etc/periodic.conf", "/etc/periodic.conf.local"].map { root + $0 }
    }

    /// Scripts the stock `999.local` jobs run when present.
    private var localScripts: [String] { Self.periods.map { "\(root)/etc/\($0).local" } }

    public var scanPaths: [String] { scriptDirectories + configurationFiles + localScripts }

    public init() { self.init(root: "") }

    init(root: String) { self.root = root }

    public func scan() async throws -> ScanOutcome {
        var outcome = ScanOutcome()
        // Recent macOS ships neither `periodic` nor the launchd jobs that ran it,
        // so scripts left over from an older system are never executed.
        let isSupported = PathStatus.of(periodicBinary) != .absent

        func report(_ path: String, period: String, type: String) {
            var item = PersistenceItem(
                category: category,
                name: (path as NSString).lastPathComponent,
                configPath: path,
                executablePath: path,
                isEnabled: isSupported,
                runContext: .scheduled,
                owner: .system,
                timestamps: PathUtilities.timestamps(for: path),
                rawMetadata: [
                    "Period": .string(period),
                    "Directory": .string((path as NSString).deletingLastPathComponent),
                    "Type": .string(type),
                    "PeriodicInstalled": .bool(isSupported),
                ]
            )
            if !isSupported {
                item.riskMitigations.append(
                    "This version of macOS has no periodic(8), so nothing runs this script"
                )
            }
            outcome.items.append(item)
        }

        for directory in scriptDirectories {
            let (scripts, errors) = entries(in: directory)
            outcome.errors += errors
            for script in scripts {
                report(script, period: (directory as NSString).lastPathComponent,
                       type: "Periodic script")
            }
        }

        for (paths, type) in [
            (configurationFiles, "Periodic configuration"), (localScripts, "Local periodic script"),
        ] {
            for path in paths {
                switch PathStatus.of(path) {
                case .absent: continue
                case .inaccessible(let code):
                    outcome.errors.append(ScanErrorFactory.make(
                        errno: code, category: category, path: path
                    ))
                case .present:
                    let base = ((path as NSString).lastPathComponent as NSString)
                        .deletingPathExtension
                    report(path, period: Self.periods.contains(base) ? base : "all", type: type)
                }
            }
        }

        return outcome
    }
}
