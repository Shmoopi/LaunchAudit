import Foundation

public struct XPCServiceScanner: PersistenceScanner {
    public let category = PersistenceCategory.xpcServices

    /// Everything read here is world-readable and no subprocess is involved.
    /// Declaring it privileged meant an unprivileged headless run skipped the
    /// category and reported a false "requires root" error for it.
    public let requiresPrivilege = false

    /// Where XPC services actually live.
    ///
    /// The previous list was `/Library/Apple/System/Library/XPCServices` and
    /// `/Library/Developer/XPCServices` — neither exists on a current system, so
    /// the scanner returned nothing unconditionally. Third-party XPC services are
    /// embedded in app and framework bundles.
    private let standaloneDirectories = [
        "/Library/Apple/System/Library/XPCServices",
        "/Library/Developer/XPCServices",
    ]

    /// Bundles whose embedded XPC services are worth walking. Deliberately
    /// top-level only — recursing every application directory is unbounded.
    private var applicationDirectories: [String] {
        var directories = ["/Applications", "/Applications/Utilities", "/Library/Frameworks"]
        for (_, home) in PathUtilities.scannableHomeDirectories() {
            directories.append((home as NSString).appendingPathComponent("Applications"))
        }
        return directories
    }

    public var scanPaths: [String] { standaloneDirectories + applicationDirectories }

    public init() {}

    public func scan() async throws -> ScanOutcome {
        let helper = DirectoryBundleScanner()
        var outcome = ScanOutcome()

        outcome.merge(helper.scanBundles(
            in: standaloneDirectories,
            bundleExtension: "xpc",
            category: category,
            owner: .system,
            runContext: .onDemand
        ))

        for container in applicationDirectories {
            let (contents, errors) = entries(in: container, includeDirectories: true)
            outcome.errors += errors
            let embedded = contents
                .filter { ["app", "framework"].contains(($0 as NSString).pathExtension) }
                .flatMap(Self.embeddedServiceDirectories)
            let owner: ItemOwner = {
                for (user, home) in PathUtilities.scannableHomeDirectories()
                where container.hasPrefix(home) {
                    return .user(user)
                }
                return .system
            }()
            outcome.merge(helper.scanBundles(
                in: embedded,
                bundleExtension: "xpc",
                category: category,
                owner: owner,
                runContext: .onDemand
            ))
        }

        return outcome
    }

    /// Where a bundle keeps its XPC services.
    ///
    /// An app uses `Contents/XPCServices`. A framework has no `Contents`: services
    /// are under the current version, usually with a top-level symlink to them, so
    /// the same directory reached both ways is returned once.
    static func embeddedServiceDirectories(in bundle: String) -> [String] {
        var seen = Set<String>()
        return ["Contents/XPCServices", "Versions/Current/XPCServices", "XPCServices"]
            .map { (bundle as NSString).appendingPathComponent($0) }
            .filter { PathStatus.of($0) != .absent }
            .filter { seen.insert(($0 as NSString).resolvingSymlinksInPath).inserted }
    }
}
