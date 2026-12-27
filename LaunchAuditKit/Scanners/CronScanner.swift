import Foundation

public struct CronScanner: PersistenceScanner {
    public let category = PersistenceCategory.cronJobs
    public let requiresPrivilege = false

    public var scanPaths: [String] {
        [
            "/etc/crontab",
            "/etc/cron.d",
            HelperConstants.crontabDirectory,
            "/private/var/at/jobs",
        ]
    }

    /// Where crontabs other than the invoking user's come from. Both throw when
    /// nobody could look, which is not the same as there being none.
    struct CrontabAccess: Sendable {
        var users: @Sendable () async throws -> [String] = {
            try await PrivilegedCommand.listCrontabUsers().users
        }
        /// nil when the account has no crontab (any more).
        var crontab: @Sendable (_ user: String) async throws -> String? = {
            try await PrivilegedCommand.readCrontab(user: $0).text
        }
        /// The invoking user's own, which needs no privileges.
        var ownCrontab: @Sendable () async throws -> String = {
            try await ProcessRunner.shared.run("/usr/bin/crontab", arguments: ["-l"])
        }
    }

    private let access: CrontabAccess
    private let isRoot: Bool
    private let currentUser: String

    public init() { self.init(access: CrontabAccess()) }

    init(
        access: CrontabAccess,
        isRoot: Bool = PathUtilities.isRoot,
        currentUser: String = PathUtilities.currentUser
    ) {
        self.access = access
        self.isRoot = isRoot
        self.currentUser = currentUser
    }

    public func scan() async throws -> ScanOutcome {
        var outcome = await scanUserCrontabs()

        // System crontab. Six-field format: the field after the schedule is the
        // user the job runs as, not the command.
        if PathUtilities.exists("/etc/crontab") {
            do {
                let text = try SafeRead.text(atPath: "/etc/crontab")
                outcome.items += parseCrontab(
                    text, owner: .system, configPath: "/etc/crontab", hasUserField: true
                )
            } catch {
                outcome.errors.append(scanError(error, path: "/etc/crontab"))
            }
        }

        // Drop-in crontabs, also in six-field format.
        let (dropIns, dropInErrors) = entries(in: "/etc/cron.d")
        outcome.errors += dropInErrors
        for file in dropIns {
            do {
                let text = try SafeRead.text(atPath: file)
                outcome.items += parseCrontab(
                    text, owner: .system, configPath: file, hasUserField: true
                )
            } catch {
                outcome.errors.append(scanError(error, path: file))
            }
        }

        // `at` jobs.
        let (jobs, jobErrors) = entries(in: "/private/var/at/jobs")
        outcome.errors += jobErrors
        // `at` only executes when com.apple.atrun is enabled, and it ships
        // disabled. Saying so keeps these from reading as live scheduled tasks.
        let atrunEnabled = await Self.isAtrunEnabled()
        for job in jobs {
            let name = (job as NSString).lastPathComponent
            var item = PersistenceItem(
                category: category,
                name: "at job: \(name)",
                configPath: job,
                isEnabled: atrunEnabled,
                runContext: .scheduled,
                owner: .system,
                timestamps: PathUtilities.timestamps(for: job),
                rawMetadata: [
                    "Type": .string("at"),
                    "AtrunEnabled": .bool(atrunEnabled),
                ]
            )
            if !atrunEnabled {
                item.riskMitigations.append(
                    "com.apple.atrun is disabled, so queued at jobs will not run"
                )
            }
            outcome.items.append(item)
        }

        return outcome
    }

    /// `at` jobs are dispatched by com.apple.atrun, which Apple ships disabled.
    private static func isAtrunEnabled() async -> Bool {
        let plist = "/System/Library/LaunchDaemons/com.apple.atrun.plist"
        guard let dict = try? PlistParser().parse(at: plist) else { return false }
        let disabledInPlist = (dict["Disabled"] as? Bool) ?? false
        let label = dict["Label"] as? String ?? "com.apple.atrun"
        return LaunchdStateResolver.shared.isEnabled(
            label: label, plistDisabledKey: disabledInPlist, domain: .system
        ).isEnabled
    }

    private static func owner(forUser user: String) -> ItemOwner {
        user == "root" ? .system : .user(user)
    }

    /// Every account's crontab, root's included.
    ///
    /// Only root can read the spool, so unprivileged the helper is asked. The user's
    /// own is read with `crontab -l` first, so it is covered without a helper, and is
    /// then skipped in the helper's listing: reading both listed each job twice.
    func scanUserCrontabs() async -> ScanOutcome {
        var outcome = ScanOutcome()
        var covered = Set<String>()

        if !isRoot {
            do {
                add(try await access.ownCrontab(), of: currentUser, to: &outcome)
                covered.insert(currentUser)
            } catch where Self.meansNoCrontab(error) {
                covered.insert(currentUser)
            } catch {
                outcome.errors.append(scanError(
                    error, path: Self.spoolFile(of: currentUser), lostCoverage: true
                ))
            }
        }

        let users: [String]
        do {
            users = try await access.users()
        } catch {
            outcome.errors.append(ScanErrorFactory.needsPrivilege(
                isRoot ? "Could not list crontabs"
                    : "Crontabs of other accounts, root's included, could not be checked",
                error: error, category: category,
                path: HelperConstants.crontabDirectory, isRoot: isRoot
            ))
            return outcome
        }

        for user in users.sorted() where !user.hasPrefix(".") && !covered.contains(user) {
            do {
                guard let text = try await access.crontab(user) else { continue }
                add(text, of: user, to: &outcome)
            } catch {
                outcome.errors.append(ScanErrorFactory.needsPrivilege(
                    "Could not read the crontab of \(user)",
                    error: error, category: category,
                    path: Self.spoolFile(of: user), isRoot: isRoot
                ))
            }
        }
        return outcome
    }

    /// Naming the spool file gives an item the same identity whichever route read it.
    private static func spoolFile(of user: String) -> String {
        HelperConstants.crontabDirectory + "/" + user
    }

    private func add(_ text: String, of user: String, to outcome: inout ScanOutcome) {
        outcome.items += parseCrontab(
            text, owner: Self.owner(forUser: user), configPath: Self.spoolFile(of: user)
        )
    }

    /// `crontab -l` exits 1 both when the user has no crontab, which is clean, and
    /// when it could not find out, which is not.
    static func meansNoCrontab(_ error: Error) -> Bool {
        guard case ProcessRunnerError.nonZeroExit(_, let stderr) = error else { return false }
        return stderr.contains("no crontab for")
    }

    /// Parse crontab content.
    ///
    /// cron hands the **entire** command to `/bin/sh -c`, so that is what the item
    /// records. Treating the first word as the executable meant
    /// `/usr/bin/nice /Users/x/.evil` was judged as Apple's `nice`.
    ///
    /// - Parameter hasUserField: true for `/etc/crontab` and `/etc/cron.d`, whose
    ///   format inserts a user column between the schedule and the command. Without
    ///   this the user name was parsed as the executable, so every system cron
    ///   entry reported `root` as its binary with all arguments shifted by one.
    func parseCrontab(
        _ content: String,
        owner: ItemOwner,
        configPath: String? = nil,
        hasUserField: Bool = false
    ) -> [PersistenceItem] {
        var items: [PersistenceItem] = []
        // `SHELL=` applies to every later entry and replaces `/bin/sh`, so it
        // decides which program actually runs.
        var shell = "/bin/sh"
        var searchPath: String?

        for line in content.components(separatedBy: "\n") {
            let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
            guard let first = trimmed.first, first != "#" else { continue }

            // Every job starts with a digit, `*` or `@`; anything else that has an
            // `=` is an environment setting.
            guard first.isNumber || first == "*" || first == "@" else {
                if let (name, value) = Self.parseAssignment(trimmed) {
                    if name == "SHELL", !value.isEmpty { shell = value }
                    if name == "PATH" { searchPath = value }
                }
                continue
            }

            // A special schedule is one token (`@reboot /path`), the rest are five.
            var rest = Substring(trimmed)
            var scheduleFields: [String] = []
            for _ in 0..<(first == "@" ? 1 : 5) {
                if let field = Self.takeField(&rest) { scheduleFields.append(field) }
            }
            let schedule = scheduleFields.joined(separator: " ")
            let runAsUser = hasUserField ? Self.takeField(&rest) : nil

            // Not part of the command: cron strips it and skips the job on battery.
            let batteryPrefix = "@AppleNotOnBattery"
            var skipsOnBattery = false
            if rest.hasPrefix(batteryPrefix) {
                skipsOnBattery = true
                rest = rest.dropFirst(batteryPrefix.count).drop(while: \.isWhitespace)
            }

            let command = String(rest)
            guard !command.isEmpty else { continue }

            var metadata: [String: PlistValue] = [
                "Schedule": .string(schedule),
                "Command": .string(command),
                "Type": .string("cron"),
            ]
            if let runAsUser { metadata["RunAsUser"] = .string(runAsUser) }
            if let program = Self.firstProgram(in: command) {
                metadata["Program"] = .string(program)
            }
            if skipsOnBattery { metadata["SkippedOnBattery"] = .bool(true) }
            if let searchPath { metadata["PATH"] = .string(searchPath) }

            items.append(PersistenceItem(
                category: category,
                name: String(command.prefix(80)),
                configPath: configPath,
                executablePath: shell,
                // argv[0] included, matching launchd's `ProgramArguments`.
                arguments: [shell, "-c", command],
                isEnabled: true,
                runContext: schedule == "@reboot" ? .boot : .scheduled,
                owner: runAsUser.map(Self.owner(forUser:)) ?? owner,
                timestamps: configPath.map { PathUtilities.timestamps(for: $0) }
                    ?? ItemTimestamps(),
                rawMetadata: metadata
            ))
        }

        return items
    }

    /// Remove and return the next whitespace-delimited field, leaving the spacing
    /// inside what follows untouched.
    private static func takeField(_ text: inout Substring) -> String? {
        let field = text.prefix { !$0.isWhitespace }
        guard !field.isEmpty else { return nil }
        text = text.dropFirst(field.count).drop(while: \.isWhitespace)
        return String(field)
    }

    /// `NAME = value`, with optional spaces and matching quotes (man 5 crontab).
    private static func parseAssignment(_ line: String) -> (name: String, value: String)? {
        guard let equals = line.firstIndex(of: "=") else { return nil }
        let name = line[..<equals].trimmingCharacters(in: .whitespaces)
        var value = line[line.index(after: equals)...].trimmingCharacters(in: .whitespaces)
        if value.count >= 2, let quote = value.first, quote == "\"" || quote == "'",
           value.last == quote {
            value = String(value.dropFirst().dropLast())
        }
        return (name, value)
    }

    /// The first word that is not a `NAME=value` prefix. For display only: the
    /// whole command runs, not just this program.
    private static func firstProgram(in command: String) -> String? {
        command.split(whereSeparator: \.isWhitespace).first { word in
            guard let equals = word.firstIndex(of: "="), equals != word.startIndex else {
                return true
            }
            let name = word.prefix(upTo: equals)
            return !name.allSatisfy { $0.isLetter || $0.isNumber || $0 == "_" }
        }.map(String.init)
    }
}
