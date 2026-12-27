import Foundation

public struct PrinterPluginScanner: PersistenceScanner {
    public let category = PersistenceCategory.printerPlugins
    public let requiresPrivilege = false

    /// `/usr/libexec/cups/filter` is the canonical CUPS filter location and is what
    /// the category description promises. It was missing entirely.
    private let filterDirectories = [
        "/usr/libexec/cups/filter",
        "/usr/libexec/cups/backend",
        "/Library/Printers/PPDs/Contents/Resources",
    ]

    private let vendorRoot: String

    private static let bundleExtensions = ["plugin", "bundle", "driver", "app"]

    /// Folders that hold only artwork and PPD text, with no loadable code.
    private static let resourceDirectories: Set<String> = ["Icons", "PPDs"]

    /// Levels of folders below the root to search. Vendors nest freely:
    /// `Canon/BJPrinter/Filters/Raster2CanonIJ/Raster2CanonIJ.bundle` is four down
    /// and EPSON's utility bundles are five.
    private static let maximumDepth = 6

    public var scanPaths: [String] { [vendorRoot] + filterDirectories }

    public init() { self.init(vendorRoot: "/Library/Printers") }

    init(vendorRoot: String) { self.vendorRoot = vendorRoot }

    public func scan() async throws -> ScanOutcome {
        var outcome = ScanOutcome()

        // Vendor driver bundles.
        //
        // The top level holds vendor folders, not plugins, and the drivers sit at
        // whatever depth the vendor chose. Find every folder that directly contains
        // a bundle, then scan each once.
        let (containers, containerErrors) = bundleContainers()
        outcome.errors += containerErrors
        outcome.merge(DirectoryBundleScanner().scanBundles(
            in: containers,
            bundleExtensions: Self.bundleExtensions,
            category: category,
            owner: .system,
            runContext: .onDemand
        ))

        // CUPS filters and backends are plain executables, not bundles.
        for directory in filterDirectories {
            let (files, errors) = entries(in: directory)
            outcome.errors += errors
            for file in files {
                // Only executables are filters.
                guard FileManager.default.isExecutableFile(atPath: file) else { continue }
                outcome.items.append(PersistenceItem(
                    category: category,
                    name: (file as NSString).lastPathComponent,
                    configPath: file,
                    executablePath: file,
                    isEnabled: true,
                    runContext: .onDemand,
                    owner: .system,
                    source: PathUtilities.isAppleOwnedPath(file) ? .apple : .unknown,
                    timestamps: PathUtilities.timestamps(for: file),
                    rawMetadata: [
                        "Type": .string("CUPS filter"),
                        "Directory": .string(directory),
                    ]
                ))
            }
        }

        return outcome
    }

    /// Folders under the vendor root that directly contain at least one bundle.
    /// Does not descend into bundles or follow symlinks.
    private func bundleContainers() -> ([String], [ScanError]) {
        var containers: [String] = []
        var errors: [ScanError] = []

        func visit(_ directory: String, depth: Int) {
            let (children, listErrors) = entries(in: directory, includeDirectories: true)
            errors += listErrors
            var hasBundle = false
            for child in children.sorted() {
                if Self.bundleExtensions.contains((child as NSString).pathExtension) {
                    hasBundle = true
                } else if depth < Self.maximumDepth,
                          !(depth == 0 && Self.resourceDirectories.contains(
                              (child as NSString).lastPathComponent)),
                          Self.isRealDirectory(child) {
                    visit(child, depth: depth + 1)
                }
            }
            if hasBundle { containers.append(directory) }
        }

        visit(vendorRoot, depth: 0)
        return (containers, errors)
    }

    private static func isRealDirectory(_ path: String) -> Bool {
        var info = stat()
        return lstat(path, &info) == 0 && (info.st_mode & S_IFMT) == S_IFDIR
    }
}
