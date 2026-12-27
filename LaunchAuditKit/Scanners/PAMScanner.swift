import Foundation

public struct PAMScanner: PersistenceScanner {
    public let category = PersistenceCategory.pamModules
    public let requiresPrivilege = false

    /// Known Apple-shipped PAM modules (macOS).
    /// Includes every .so in /usr/lib/pam/ on the sealed system volume,
    /// matched with or without the .2/.1 version suffix.
    private static let appleModules: Set<String> = [
        // Core authentication
        "pam_opendirectory.so", "pam_unix.so", "pam_deny.so",
        "pam_permit.so", "pam_env.so", "pam_rootok.so",
        "pam_group.so", "pam_sacl.so", "pam_smartcard.so",
        "pam_tid.so", "pam_localauthentication.so", "pam_nologin.so",
        "pam_mount.so", "pam_launchd.so", "pam_uwtmp.so",
        "pam_self.so",
        // Kerberos, NTLM, and other Apple-shipped modules
        "pam_krb5.so", "pam_ntlm.so", "pam_aks.so",
        "pam_basesystem.so",
    ]

    /// Check if a module name matches a known Apple module, ignoring
    /// version suffixes like .so.2 or .so.1.
    private static func isAppleModule(_ moduleName: String) -> Bool {
        if appleModules.contains(moduleName) { return true }
        // Strip version suffix: "pam_deny.so.2" -> "pam_deny.so"
        if let range = moduleName.range(of: ".so.", options: .literal) {
            let base = String(moduleName[..<range.upperBound].dropLast(1))
            return appleModules.contains(base)
        }
        return false
    }

    /// The only directory Apple ships modules in. It is on the sealed system volume.
    private static let appleModuleDirectory = "/usr/lib/pam"

    /// Directories PAM modules are loaded from.
    private static let moduleSearchDirs = [
        appleModuleDirectory,
        "/usr/local/lib/pam",
    ]

    public var scanPaths: [String] {
        ["/etc/pam.d"] + Self.moduleSearchDirs
    }

    public init() {}

    public func scan() async throws -> ScanOutcome {
        var outcome = ScanOutcome()
        var items: [PersistenceItem] = []

        // --- Phase 1: Scan PAM config files ---
        let pamDir = "/etc/pam.d"
        let (configs, configErrors) = entries(in: pamDir)
        outcome.errors += configErrors

        for configPath in configs {
            let name = (configPath as NSString).lastPathComponent
            let content: String
            do {
                content = try SafeRead.text(atPath: configPath, maxBytes: 256 * 1024)
            } catch {
                // An unreadable PAM config must not look like a clean one.
                outcome.errors.append(scanError(error, path: configPath))
                continue
            }

            let timestamps = PathUtilities.timestamps(for: configPath)
            let findings = Self.analyze(content)
            let nonStandardModules = findings.nonStandardModules

            var riskLevel: RiskLevel = .informational
            var riskReasons: [String] = []
            var riskMitigations: [String] = []

            if !nonStandardModules.isEmpty {
                riskLevel = .high
                riskReasons.append("Non-standard PAM modules: \(nonStandardModules.joined(separator: ", "))")
            } else if findings.authenticationBypasses.isEmpty {
                riskMitigations.append(
                    "Every module referenced here ships with macOS"
                )
            }

            for line in findings.authenticationBypasses {
                riskLevel = .high
                riskReasons.append(
                    "Accepts any password: pam_permit is sufficient for authentication (\(line))"
                )
            }

            // NOT Apple by default. `/etc` is a symlink to `/private/etc` on the
            // *writable* Data volume, and editing `/etc/pam.d/sudo` is a
            // well-known privilege and persistence technique. Marking these
            // `.apple` made them hidden by default in both the GUI and the CLI,
            // so a third-party module dropped in here would never be shown.
            let source: ItemSource = .unknown

            items.append(PersistenceItem(
                category: category,
                name: "PAM config: \(name)",
                configPath: configPath,
                isEnabled: true,
                runContext: .triggered,
                owner: .system,
                riskLevel: riskLevel,
                riskReasons: riskReasons,
                riskMitigations: riskMitigations,
                source: source,
                timestamps: timestamps,
                rawMetadata: [
                    "ConfigName": .string(name),
                    "ReferencedModules": .array(findings.modules.map { .string($0) }),
                    "IncludedConfigs": .array(findings.includes.map { .string($0) }),
                    "NonStandardModules": .array(nonStandardModules.map { .string($0) }),
                ]
            ))
        }

        // --- Phase 2: Scan actual .so module binaries ---
        for dir in Self.moduleSearchDirs {
            let (allFiles, moduleErrors) = entries(in: dir)
            outcome.errors += moduleErrors
            let files = allFiles.filter {
                let name = ($0 as NSString).lastPathComponent
                return name.hasSuffix(".so") || name.contains(".so.")
            }

            for modulePath in files {
                let moduleName = (modulePath as NSString).lastPathComponent
                let timestamps = PathUtilities.timestamps(for: modulePath)
                let isKnownApple = Self.isAppleModulePath(modulePath)

                // For modules in /usr/lib/pam (SIP-protected), Apple modules
                // are on the sealed system volume.  Non-standard ones are notable.
                let source: ItemSource = isKnownApple ? .apple : .unknown
                let riskLevel: RiskLevel = isKnownApple ? .informational : .high
                var riskReasons: [String] = []
                if !isKnownApple {
                    riskReasons.append("Non-standard PAM module binary")
                }

                items.append(PersistenceItem(
                    category: category,
                    name: moduleName,
                    label: moduleName,
                    configPath: modulePath,
                    executablePath: modulePath,
                    isEnabled: true,
                    runContext: .triggered,
                    owner: .system,
                    riskLevel: riskLevel,
                    riskReasons: riskReasons,
                    source: source,
                    timestamps: timestamps,
                    rawMetadata: [
                        "ModulePath": .string(modulePath),
                        "AppleProvided": .bool(isKnownApple),
                    ]
                ))
            }
        }

        outcome.items = items
        return outcome
    }

    // MARK: - Parsing

    /// One rule from a pam.d file.
    struct Rule: Equatable {
        let facility: String
        /// Lowercased; a bracketed control keeps its brackets.
        let control: String
        /// The module, or the config file name for `include` and `substack`.
        let target: String
        let line: String

        /// `include` and `substack` name another pam.d file, not a module.
        var isInclude: Bool { control == "include" || control == "substack" }

        /// Whether success here ends the stack without asking anything else.
        var grantsOnSuccess: Bool {
            if control == "sufficient" { return true }
            guard control.hasPrefix("[") else { return false }
            return control.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
                .split(whereSeparator: \.isWhitespace)
                .contains { pair in
                    let parts = pair.split(separator: "=")
                    guard parts.count == 2, parts[0] == "success" || parts[0] == "default" else {
                        return false
                    }
                    // A number jumps over that many rules, typically a `pam_deny`.
                    return parts[1] == "done" || (Int(parts[1]) ?? 0) > 0
                }
        }
    }

    struct Findings {
        var modules: [String] = []
        var includes: [String] = []
        var nonStandardModules: [String] = []
        /// Rules that let anyone authenticate.
        var authenticationBypasses: [String] = []
    }

    /// Parse `facility control target [arguments]` lines. A control in brackets,
    /// such as `[success=1 default=ignore]`, contains spaces.
    static func parseRules(_ content: String) -> [Rule] {
        content
            .replacingOccurrences(of: "\\\n", with: " ")
            .components(separatedBy: .newlines)
            .compactMap { rawLine in
                let line = rawLine.prefix { $0 != "#" }.trimmingCharacters(in: .whitespaces)
                var rest = Substring(line)

                func take(until isEnd: (Character) -> Bool, inclusive: Bool = false) -> String {
                    var field = String(rest.prefix { !isEnd($0) })
                    rest = rest.dropFirst(field.count)
                    if inclusive, let end = rest.first {
                        field.append(end)
                        rest = rest.dropFirst()
                    }
                    rest = rest.drop(while: \.isWhitespace)
                    return field
                }

                let facility = take(until: \.isWhitespace)
                let control = rest.hasPrefix("[")
                    ? take(until: { $0 == "]" }, inclusive: true)
                    : take(until: \.isWhitespace)
                let target = take(until: \.isWhitespace)
                guard !facility.isEmpty, !control.isEmpty, !target.isEmpty else { return nil }
                return Rule(
                    facility: facility.lowercased(), control: control.lowercased(),
                    target: target, line: line
                )
            }
    }

    /// Classify every rule in a config.
    ///
    /// - Parameter fileExists: injectable so tests do not depend on the host.
    static func analyze(
        _ content: String,
        fileExists: (String) -> Bool = PathUtilities.exists
    ) -> Findings {
        var findings = Findings()
        for rule in parseRules(content) {
            if rule.isInclude {
                findings.includes.append(rule.target)
                continue
            }
            let name = (rule.target as NSString).lastPathComponent
            findings.modules.append(name)

            let resolved = resolveModulePath(rule.target, fileExists: fileExists)
            if !(resolved.map(isAppleModulePath) ?? false) {
                // Show the full path when there is one: the name alone can be a
                // perfect imitation of Apple's.
                let shown = rule.target.hasPrefix("/") ? rule.target : (resolved ?? name)
                if !findings.nonStandardModules.contains(shown) {
                    findings.nonStandardModules.append(shown)
                }
            }
            if rule.facility.hasSuffix("auth"), rule.grantsOnSuccess,
               name == "pam_permit.so" || name.hasPrefix("pam_permit.so.") {
                findings.authenticationBypasses.append(rule.line)
            }
        }
        return findings
    }

    /// Whether a resolved module is Apple's. The name alone proves nothing:
    /// `/tmp/pam_permit.so` is called whatever its author liked.
    static func isAppleModulePath(_ path: String) -> Bool {
        let resolved = URL(fileURLWithPath: path).standardized.path as NSString
        return resolved.deletingLastPathComponent == appleModuleDirectory
            && isAppleModule(resolved.lastPathComponent)
    }

    /// Resolve a module reference to the file that would be loaded, or nil when no
    /// such file exists. Configs name `pam_tid.so`; the file is `pam_tid.so.2`.
    static func resolveModulePath(
        _ module: String,
        fileExists: (String) -> Bool = PathUtilities.exists
    ) -> String? {
        let bases = module.hasPrefix("/")
            ? [module]
            : moduleSearchDirs.map { ($0 as NSString).appendingPathComponent(module) }
        for base in bases {
            for candidate in [base, base + ".2", base + ".1"] where fileExists(candidate) {
                return candidate
            }
        }
        return nil
    }
}
