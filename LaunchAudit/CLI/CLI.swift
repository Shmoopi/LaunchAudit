import Foundation

// MARK: - CLI Configuration

enum CLICommand {
    case scan
    case categories
    case groups
    case export(inputPath: String)
    case version
    case help(subcommand: String?)
}

enum OutputFormat: String, CaseIterable {
    case table, json, csv, html

    static func fromExtension(_ path: String) -> OutputFormat? {
        let ext = (path as NSString).pathExtension.lowercased()
        switch ext {
        case "json": return .json
        case "csv":  return .csv
        case "html", "htm": return .html
        case "txt", "text", "log": return .table
        default: return nil
        }
    }
}

struct CLIConfig {
    var command: CLICommand = .scan
    var format: OutputFormat = .table
    var outputPath: String?
    var categoryFilters: [String] = []
    var groupFilters: [String] = []
    var minRisk: RiskLevel?
    var hideApple: Bool = true
    var unsignedOnly: Bool = false
    var thirdPartyOnly: Bool = false
    var searchQuery: String?
    var noProgress: Bool = false
    var quiet: Bool = false
    var verbose: Bool = false
    /// Exit with status 2 when any item meets or exceeds this level, so a scan can
    /// gate a CI job. Previously the CLI always exited 0 and the README worked
    /// around it by grepping the `--quiet` line.
    var failOn: RiskLevel?

    /// Human-readable description of every filter applied, stamped into the
    /// report so a filtered export is not mistaken for a full clean scan.
    var filterDescriptions: [String] {
        var out: [String] = []
        if !categoryFilters.isEmpty {
            out.append("categories: \(categoryFilters.joined(separator: ", "))")
        }
        if !groupFilters.isEmpty {
            out.append("groups: \(groupFilters.joined(separator: ", "))")
        }
        if let minRisk { out.append("minimum risk: \(minRisk.rawValue)") }
        if hideApple { out.append("Apple-signed system items hidden") }
        if unsignedOnly { out.append("unsigned only") }
        if thirdPartyOnly { out.append("third-party only") }
        if let searchQuery { out.append("search: \(searchQuery)") }
        return out
    }
}

// MARK: - Argument Parsing

enum CLIError: Error, Equatable {
    case unknownCommand(String)
    case unknownOption(String)
    case missingValue(String)
    case missingArgument(String)
    case unexpectedValue(String)
    case invalidValue(option: String, value: String, expected: String)
    case fileNotFound(String)
    case exportError(String)

    var message: String {
        switch self {
        case .unknownCommand(let cmd):
            return "unknown command '\(cmd)'"
        case .unknownOption(let opt):
            return "unknown option '\(opt)'"
        case .missingValue(let opt):
            return "option '\(opt)' requires a value"
        case .missingArgument(let what):
            return "missing argument: \(what)"
        case .unexpectedValue(let opt):
            return "option '\(opt)' does not take a value"
        case .invalidValue(let opt, let val, let expected):
            return "invalid value '\(val)' for '\(opt)' (expected: \(expected))"
        case .fileNotFound(let path):
            return "file not found: \(path)"
        case .exportError(let msg):
            return "export failed: \(msg)"
        }
    }

    var showUsage: Bool {
        switch self {
        case .unknownCommand, .unknownOption: return true
        default: return false
        }
    }
}

enum CLIParser {

    static func parse(_ argv: [String]) throws -> CLIConfig {
        let args = Array(argv.dropFirst()) // drop executable name
        var config = CLIConfig()
        var index = 0
        var isExport = false
        var exportInput: String?
        var explicitFormat: OutputFormat?

        // Handle bare --help / -h / --version / -v before command parsing
        if let first = args.first {
            if first == "--help" || first == "-h" {
                let sub = args.count > 1 && !args[1].hasPrefix("-") ? args[1] : nil
                config.command = .help(subcommand: sub)
                return config
            }
            if first == "--version" || first == "-v" {
                config.command = .version
                return config
            }
        }

        // Parse command (first non-option argument)
        if let first = args.first, !first.hasPrefix("-") {
            switch first.lowercased() {
            case "scan":
                config.command = .scan
                index = 1
            case "categories", "cats":
                config.command = .categories
                index = 1
            case "groups":
                config.command = .groups
                index = 1
            case "export":
                isExport = true
                // A saved report is converted as it is. Hiding Apple items is a
                // default for scans; here it has to be asked for.
                config.hideApple = false
                index = 1
            case "version":
                config.command = .version
                return config
            case "help":
                let sub = args.count > 1 && !args[1].hasPrefix("-") ? args[1] : nil
                config.command = .help(subcommand: sub)
                return config
            default:
                throw CLIError.unknownCommand(first)
            }
        }

        // Parse options
        while index < args.count {
            // `--option=value`
            var arg = args[index]
            var inlineValue: String?
            if arg.hasPrefix("--"), let equals = arg.firstIndex(of: "=") {
                inlineValue = String(arg[arg.index(after: equals)...])
                arg = String(arg[..<equals])
            }

            func value() throws -> String {
                if let inline = inlineValue {
                    inlineValue = nil
                    guard !inline.isEmpty else { throw CLIError.missingValue(arg) }
                    return inline
                }
                return try requireValue(args: args, index: &index, option: arg)
            }
            func riskLevel() throws -> RiskLevel {
                let val = try value()
                guard let level = RiskLevel(rawValue: val.lowercased()) else {
                    throw CLIError.invalidValue(
                        option: arg, value: val,
                        expected: "informational, low, medium, high, critical"
                    )
                }
                return level
            }

            switch arg {
            case "--help", "-h":
                let sub: String?
                if isExport { sub = "export" }
                else if case .scan = config.command { sub = "scan" }
                else if case .categories = config.command { sub = "categories" }
                else { sub = nil }
                config.command = .help(subcommand: sub)
                return config

            case "--version", "-v":
                config.command = .version
                return config

            case "--format", "-f":
                let val = try value()
                guard let fmt = OutputFormat(rawValue: val.lowercased()) else {
                    throw CLIError.invalidValue(
                        option: arg, value: val,
                        expected: "table, json, csv, html"
                    )
                }
                explicitFormat = fmt

            case "--output", "-o":
                config.outputPath = try value()

            case "--category":
                let val = try value()
                config.categoryFilters.append(val)

            case "--group":
                let val = try value()
                config.groupFilters.append(val)

            case "--min-risk":
                config.minRisk = try riskLevel()

            case "--show-apple":
                config.hideApple = false

            case "--hide-apple":
                config.hideApple = true

            case "--unsigned-only":
                config.unsignedOnly = true

            case "--third-party":
                config.thirdPartyOnly = true

            case "--search", "-s":
                let val = try value()
                config.searchQuery = val

            case "--no-progress":
                config.noProgress = true

            case "--no-color":
                Terminal.colorEnabled = false

            case "--quiet", "-q":
                config.quiet = true
                config.noProgress = true

            case "--verbose":
                config.verbose = true

            case "--fail-on":
                config.failOn = try riskLevel()

            case _ where isExport && exportInput == nil && !arg.hasPrefix("-"):
                exportInput = arg

            default:
                throw CLIError.unknownOption(arg)
            }

            // `--quiet=yes`: the flag consumed nothing, so say so.
            if inlineValue != nil { throw CLIError.unexpectedValue(arg) }
            index += 1
        }

        if isExport {
            guard let exportInput else {
                throw CLIError.missingArgument("export <input.json>")
            }
            config.command = .export(inputPath: exportInput)
        }
        config.format = try resolveFormat(
            explicit: explicitFormat, outputPath: config.outputPath
        )
        return config
    }

    /// `--format` wins; otherwise the output file's extension decides.
    ///
    /// An extension we cannot produce is an error: `-o report.xlsx` used to write a
    /// text table into the file and report success.
    private static func resolveFormat(
        explicit: OutputFormat?, outputPath: String?
    ) throws -> OutputFormat {
        if let explicit { return explicit }
        guard let outputPath,
              case .file(let path) = OutputDestination(path: outputPath),
              !(path as NSString).pathExtension.isEmpty else { return .table }
        guard let detected = OutputFormat.fromExtension(path) else {
            throw CLIError.invalidValue(
                option: "--output", value: outputPath,
                expected: "a .json, .csv, .html or .txt file, or an explicit --format"
            )
        }
        return detected
    }

    private static func requireValue(args: [String], index: inout Int, option: String) throws -> String {
        index += 1
        // `-o --quiet` used to write a file called `--quiet`. A lone `-` is a value
        // (standard output), and `--search=-x` still allows one that starts with `-`.
        guard index < args.count, args[index] == "-" || !args[index].hasPrefix("-") else {
            throw CLIError.missingValue(option)
        }
        return args[index]
    }
}

// MARK: - Command Execution

enum CLIRunner {

    /// Run the command and return the process exit status.
    ///
    /// The status used to be computed and dropped: every successful run exited 0
    /// regardless of what was found, which is why the README had to grep the
    /// `--quiet` line and call `exit 1` by hand to gate a CI job.
    @discardableResult
    static func execute(_ config: CLIConfig) async throws -> Int32 {
        switch config.command {
        case .scan:
            return try await executeScan(config)
        case .categories:
            try executeCategories(config)
        case .groups:
            executeGroups()
        case .export(let inputPath):
            return try executeExport(inputPath: inputPath, config: config)
        case .version:
            Terminal.printVersion()
        case .help(let sub):
            executeHelp(subcommand: sub)
        }
        return 0
    }

    // MARK: - Scan

    static let isRunningAsRoot = getuid() == 0

    @discardableResult
    private static func executeScan(_ config: CLIConfig) async throws -> Int32 {
        // Resolve category filters
        let allowedCategories = try resolveCategories(config)

        // Show banner for table output
        if config.format == .table && !config.quiet {
            Terminal.writeErr("LaunchAudit v\(ToolVersion.current) -- macOS Persistence Auditor")
            if !isRunningAsRoot {
                Terminal.writeErr("")
                Terminal.warning("not running as root -- some system locations may be inaccessible")
                Terminal.writeErr("  Run with sudo for a full scan: sudo launchaudit scan")
            }
            Terminal.writeErr("")
        }

        // Only run the scanners the user asked for. `--category` used to run all
        // 36 and filter afterwards, so a targeted scan cost the same as a full one.
        let options = ScanOptions.headless(categories: allowedCategories)

        let coordinator = await ScanCoordinator()
        let scan = Task { @MainActor in
            await coordinator.performFullScan(options: options)
        }
        // Ctrl-C stops the scan instead of the process, so what was found so far is
        // still reported. Pressing it again leaves at once.
        let interrupts = InterruptHandler { scan.cancel() }
        defer { interrupts.stop() }

        if config.noProgress {
            if !config.quiet && config.format == .table {
                Terminal.writeErr("Scanning...")
            }
        }
        // Progress goes to stderr, so it is shown for every output format — a
        // 30-second JSON scan used to look like a hang.
        let result = config.noProgress
            ? await scan.value
            : await showProgress(of: scan, in: coordinator)

        let status = try report(result, config: config, allowedCategories: allowedCategories)
        // Interrupted after the last scanner finished: the result is complete.
        return result.isPartial ? interruptedStatus : status
    }

    /// 128 + SIGINT, what a shell reports for a program stopped by Ctrl-C.
    static let interruptedStatus: Int32 = 130

    /// Filter, print or write, and compute the exit status. Shared by `scan` and
    /// `export` so that both honor every option.
    static func report(
        _ result: ScanResult,
        config: CLIConfig,
        allowedCategories: Set<PersistenceCategory>?
    ) throws -> Int32 {
        let scoped = scopeResult(result, config: config, allowedCategories: allowedCategories)
        let shown = filterResult(scoped, config: config)

        try outputResult(shown, config: config)

        if config.unsignedOnly, !config.quiet, !scoped.unverifiedItems.isEmpty {
            Terminal.warning("--unsigned-only leaves out \(scoped.unverifiedItems.count) item(s) "
                             + "that have no signature to check or could not be checked")
        }

        let status = exitCode(
            for: scoped, config: config, allowedCategories: allowedCategories
        )
        if status == 2, let threshold = config.failOn {
            let hidden = scoped.items.filter { $0.riskLevel >= threshold }.count
                - shown.items.filter { $0.riskLevel >= threshold }.count
            if hidden > 0 {
                Terminal.warning("\(hidden) item(s) at or above '\(threshold.rawValue)' are "
                                 + "not shown because of display filters")
            }
        }
        return status
    }

    /// Exit status contract:
    ///   0 — completed; without `--fail-on` this is the only success status
    ///   1 — usage or I/O error (raised as a thrown `CLIError`)
    ///   2 — an item in scope met or exceeded `--fail-on`
    ///   3 — nothing met `--fail-on`, but part of the scope was not scanned
    /// 130 — the scan was interrupted with Ctrl-C (`interruptedStatus`); it overrides
    ///       the others, since a gate that was stopped did not run
    ///
    /// `scoped` is the output of `scopeResult`, not of `filterResult`: options that
    /// only change what is displayed (`--min-risk`, `--search`, `--unsigned-only`,
    /// `--third-party`) must not be able to turn a failing gate into a pass.
    static func exitCode(
        for scoped: ScanResult,
        config: CLIConfig,
        allowedCategories: Set<PersistenceCategory>? = nil
    ) -> Int32 {
        guard let threshold = config.failOn else { return 0 }
        if scoped.items.contains(where: { $0.riskLevel >= threshold }) { return 2 }
        // A clean result from a blind scan is not a pass.
        if scoped.isPartial || !scoped.coverageErrors.isEmpty { return 3 }
        // `export --category x` on a report that never covered x.
        if let allowed = allowedCategories, !allowed.isSubset(of: scoped.scannedCategories) {
            return 3
        }
        return 0
    }

    @MainActor
    private static func showProgress(
        of scanTask: Task<ScanResult, Never>, in coordinator: ScanCoordinator
    ) async -> ScanResult {
        // Render progress until the scan task finishes. Keyed off the task rather
        // than off `phase == .complete`, so a scan that fails to reach the
        // terminal phase cannot spin here forever.
        let reporter = Task {
            var lastText = ""
            while !Task.isCancelled {
                let prog = coordinator.progress
                let text = prog.statusText
                if text != lastText {
                    Terminal.progress(text)
                    lastText = text
                }
                try? await Task.sleep(for: .milliseconds(150))
            }
        }

        let result = await scanTask.value
        reporter.cancel()
        Terminal.clearProgress()
        return result
    }

    static func resolveCategories(_ config: CLIConfig) throws -> Set<PersistenceCategory>? {
        var allowed = Set<PersistenceCategory>()

        // Resolve --category flags
        for catID in config.categoryFilters {
            let needle = catID.lowercased()
            // Accept the exact camelCase id, a case-insensitive id, or the display
            // name with or without spaces. `--category launchdaemons` used to fail
            // because the id is `launchDaemons` and the display name is
            // "Launch Daemons" — neither matches a bare lowercase word.
            if let cat = PersistenceCategory(rawValue: catID) {
                allowed.insert(cat)
            } else if let cat = PersistenceCategory.allCases.first(where: {
                $0.rawValue.lowercased() == needle
                    || $0.displayName.lowercased() == needle
                    || $0.displayName.lowercased().replacingOccurrences(of: " ", with: "")
                        == needle
            }) {
                allowed.insert(cat)
            } else {
                throw CLIError.invalidValue(
                    option: "--category", value: catID,
                    expected: "a valid category ID (use 'launchaudit categories' to list)"
                )
            }
        }

        // Resolve --group flags
        for groupName in config.groupFilters {
            allowed.formUnion(try resolveGroup(groupName).categories)
        }

        return allowed.isEmpty ? nil : allowed
    }

    static func resolveGroup(_ name: String) throws -> CategoryGroup {
        // Ignores case and spaces: "deprecated/legacy" matches "Deprecated / Legacy".
        func key(_ text: String) -> String {
            text.lowercased().replacingOccurrences(of: " ", with: "")
        }
        guard let group = CategoryGroup.allCases.first(where: {
            key($0.rawValue) == key(name)
        }) else {
            throw CLIError.invalidValue(
                option: "--group", value: name,
                expected: CategoryGroup.allCases.map(\.rawValue).joined(separator: ", ")
            )
        }
        return group
    }

    /// Narrow a result to what the user asked to have *assessed*: the selected
    /// categories, minus verified Apple software unless `--show-apple`. This is what
    /// `--fail-on` judges.
    static func scopeResult(
        _ result: ScanResult,
        config: CLIConfig,
        allowedCategories: Set<PersistenceCategory>?
    ) -> ScanResult {
        var items = result.items
        var errors = result.errors
        var scanned = result.scannedCategories

        if let allowed = allowedCategories {
            items = items.filter { allowed.contains($0.category) }
            // Keep errors that are not attributable to any category.
            errors = errors.filter { $0.category.map(allowed.contains) ?? true }
            scanned = scanned.intersection(allowed)
        }

        // Hide Apple-signed system noise — but never hide a high or critical
        // finding. "Hide Apple-signed" means "hide the boring OS rows", not
        // "suppress serious findings that happen to look Apple".
        if config.hideApple {
            items = items.filter { !$0.isVerifiedAppleSoftware || $0.riskLevel >= .high }
        }

        return ScanResult(
            schemaVersion: result.schemaVersion,
            toolVersion: result.toolVersion,
            scanDate: result.scanDate,
            hostname: result.hostname,
            osVersion: result.osVersion,
            items: items,
            errors: errors,
            scanDuration: result.scanDuration,
            ranAsRoot: result.ranAsRoot,
            scannedCategories: scanned,
            hadAuthoritativeLaunchdState: result.hadAuthoritativeLaunchdState,
            appliedFilters: result.appliedFilters,
            isPartial: result.isPartial
        )
    }

    /// Apply the display-only filters to a scoped result and record every filter.
    static func filterResult(_ scoped: ScanResult, config: CLIConfig) -> ScanResult {
        var items = scoped.items

        if let minRisk = config.minRisk {
            items = items.filter { $0.riskLevel >= minRisk }
        }

        // No valid signature. "Could not be checked" is a different fact.
        if config.unsignedOnly {
            items = items.filter {
                $0.signatureSummary == .unsigned || $0.signatureSummary.isFailedSignature
            }
        }

        // Third-party only
        if config.thirdPartyOnly {
            items = items.filter { !$0.source.isApple }
        }

        // Search filter
        if let query = config.searchQuery?.lowercased(), !query.isEmpty {
            items = items.filter { item in
                item.name.lowercased().contains(query)
                || (item.label?.lowercased().contains(query) ?? false)
                || (item.configPath?.lowercased().contains(query) ?? false)
                || (item.executablePath?.lowercased().contains(query) ?? false)
                || item.source.displayName.lowercased().contains(query)
            }
        }

        // `filtered(items:describedBy:)` preserves toolVersion, ranAsRoot and the
        // rest, and records which filters produced this view.
        return scoped.filtered(items: items, describedBy: config.filterDescriptions)
    }

    private static func outputResult(_ result: ScanResult, config: CLIConfig) throws {
        let destination = OutputDestination(path: config.outputPath)

        if config.format == .table, destination == .standardOutput {
            if config.quiet {
                Terminal.printQuiet(result)
            } else {
                Terminal.printTableReport(result, verbose: config.verbose)
            }
            return
        }

        let data: Data
        switch config.format {
        case .table:
            data = Data(Terminal.renderTableOutput(result, verbose: config.verbose).utf8)
        case .json:
            data = try JSONExporter().export(result)
        case .csv:
            data = Data(CSVExporter().export(result).utf8)
        case .html:
            data = Data(HTMLExporter().export(result).utf8)
        }
        try OutputWriter.write(data, to: destination)

        switch destination {
        case .file where config.quiet:
            // The report is in the file; stdout keeps the documented one-line
            // summary. `--quiet -o` used to print it and write no file at all.
            Terminal.printQuiet(result)
        case .file(let path):
            Terminal.writeErr("Written to \(path)")
        case .standardOutput where config.quiet:
            Terminal.writeErr("note: --quiet does not suppress a report written to stdout")
        case .standardOutput:
            break
        }
    }

    // MARK: - Categories

    private static func executeCategories(_ config: CLIConfig) throws {
        let groups = try config.groupFilters.map(resolveGroup)
        if groups.isEmpty {
            Terminal.printCategoryList()
        } else {
            groups.forEach { Terminal.printCategoryList(group: $0) }
        }
    }

    // MARK: - Groups

    private static func executeGroups() {
        Terminal.printGroupList()
    }

    // MARK: - Export

    static func executeExport(inputPath: String, config: CLIConfig) throws -> Int32 {
        let allowedCategories = try resolveCategories(config)
        let expandedPath = (inputPath as NSString).expandingTildeInPath
        guard FileManager.default.fileExists(atPath: expandedPath) else {
            throw CLIError.fileNotFound(inputPath)
        }

        let data = try Data(contentsOf: URL(fileURLWithPath: expandedPath))
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601

        let result: ScanResult
        do {
            result = try decoder.decode(ScanResult.self, from: data)
        } catch {
            throw CLIError.exportError("failed to parse JSON: \(error.localizedDescription)")
        }

        // A gate can only judge what the report still contains.
        let removed = result.appliedFilters.filter { filter in
            ["minimum risk", "unsigned only", "third-party only", "search"]
                .contains(where: filter.hasPrefix)
        }
        if config.failOn != nil, !removed.isEmpty {
            Terminal.warning("this report was filtered when it was saved ("
                             + removed.joined(separator: "; ")
                             + "); --fail-on cannot see the items that were removed")
        }
        return try report(result, config: config, allowedCategories: allowedCategories)
    }

    // MARK: - Help

    private static func executeHelp(subcommand: String?) {
        switch subcommand?.lowercased() {
        case "scan":
            Terminal.printScanHelp()
        case "export":
            Terminal.printExportHelp()
        case "categories", "cats":
            Terminal.printCategoriesHelp()
        default:
            Terminal.printUsage()
        }
    }
}

/// Turns SIGINT into a callback for as long as it exists.
final class InterruptHandler {
    private let source: DispatchSourceSignal

    init(_ onInterrupt: @escaping @Sendable () -> Void) {
        // A handler that does nothing, rather than SIG_IGN: the programs scanners
        // start would inherit being immune to Ctrl-C.
        signal(SIGINT) { _ in }
        source = DispatchSource.makeSignalSource(
            signal: SIGINT, queue: DispatchQueue(label: "launchaudit.interrupt")
        )
        nonisolated(unsafe) var isSecond = false // touched only on that queue
        source.setEventHandler {
            if isSecond { Darwin._exit(CLIRunner.interruptedStatus) }
            isSecond = true
            Terminal.clearProgress()
            Terminal.writeErr("Interrupted: reporting what was found so far. "
                              + "Press Ctrl-C again to quit now.")
            onInterrupt()
        }
        source.resume()
    }

    func stop() {
        source.cancel()
        signal(SIGINT, SIG_DFL)
    }
}
