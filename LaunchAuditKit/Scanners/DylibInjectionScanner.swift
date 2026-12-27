import Foundation

public struct DylibInjectionScanner: PersistenceScanner {
    public let category = PersistenceCategory.dylibInjection
    public let requiresPrivilege = false

    private let homes: [ScannedHome]
    private let launchdConf: String
    private let systemLaunchdDirectories: [String]

    public var scanPaths: [String] {
        [launchdConf] + systemLaunchdDirectories + homes.flatMap {
            [Self.environmentPlist($0.home), Self.launchAgents($0.home)]
        }
    }

    public init() { self.init(homes: PathUtilities.scannableHomeDirectories()) }

    init(
        homes: [ScannedHome],
        launchdConf: String = "/etc/launchd.conf",
        systemLaunchdDirectories: [String] = ["/Library/LaunchDaemons", "/Library/LaunchAgents"]
    ) {
        self.homes = homes
        self.launchdConf = launchdConf
        self.systemLaunchdDirectories = systemLaunchdDirectories
    }

    private static func environmentPlist(_ home: String) -> String {
        (home as NSString).appendingPathComponent(".MacOSX/environment.plist")
    }

    private static func launchAgents(_ home: String) -> String {
        (home as NSString).appendingPathComponent("Library/LaunchAgents")
    }

    public func scan() async throws -> ScanOutcome {
        var items: [PersistenceItem] = []
        var errors: [ScanError] = []

        // Check /etc/launchd.conf (deprecated but still worth checking)
        if PathStatus.of(launchdConf) != .absent {
            do {
                let content = try SafeRead.text(atPath: launchdConf)
                let timestamps = PathUtilities.timestamps(for: launchdConf)
                for line in content.components(separatedBy: "\n") {
                    let trimmed = line.trimmingCharacters(in: .whitespaces)
                    guard !trimmed.isEmpty, !trimmed.hasPrefix("#") else { continue }
                    if trimmed.contains("DYLD_INSERT_LIBRARIES") {
                        items.append(PersistenceItem(
                            category: category,
                            name: "DYLD_INSERT_LIBRARIES in launchd.conf",
                            configPath: launchdConf,
                            isEnabled: true,
                            runContext: .boot,
                            owner: .system,
                            riskLevel: .critical,
                            riskReasons: ["DYLD_INSERT_LIBRARIES used for dynamic library injection"],
                            timestamps: timestamps,
                            rawMetadata: ["Line": .string(trimmed)]
                        ))
                    }
                }
                // Even if no DYLD, the file existing is noteworthy (deprecated)
                if items.isEmpty {
                    items.append(PersistenceItem(
                        category: category,
                        name: "launchd.conf exists (deprecated)",
                        configPath: launchdConf,
                        isEnabled: true,
                        runContext: .boot,
                        owner: .system,
                        riskLevel: .medium,
                        riskReasons: ["/etc/launchd.conf is deprecated but still present"],
                        timestamps: timestamps,
                        rawMetadata: ["Content": .string(content.prefix(500).description)]
                    ))
                }
            } catch {
                errors.append(scanError(error, path: launchdConf))
            }
        }

        // Check ~/.MacOSX/environment.plist (deprecated)
        for (user, home) in homes {
            let envPlist = Self.environmentPlist(home)
            guard PathStatus.of(envPlist) != .absent else { continue }
            let timestamps = PathUtilities.timestamps(for: envPlist)
            var metadata: [String: PlistValue] = ["Source": .string("environment.plist")]
            var riskReasons = ["Deprecated ~/.MacOSX/environment.plist exists"]

            // Parse once. The previous code parsed this file here and *again* in
            // `dict_has_dyld` to decide the risk level, so under a concurrent write
            // the reported metadata could disagree with the verdict derived from it.
            var hasDyld = false
            do {
                let dict = try PlistParser().parse(at: envPlist)
                metadata.merge(PlistParser().toMetadata(dict)) { _, new in new }
                if dict["DYLD_INSERT_LIBRARIES"] != nil {
                    hasDyld = true
                    riskReasons.append("Contains DYLD_INSERT_LIBRARIES")
                }
            } catch {
                errors.append(scanError(error, path: envPlist))
            }

            items.append(PersistenceItem(
                category: category,
                name: "environment.plist",
                configPath: envPlist,
                isEnabled: true,
                runContext: .login,
                owner: .user(user),
                riskLevel: hasDyld ? .critical : .medium,
                riskReasons: riskReasons,
                timestamps: timestamps,
                rawMetadata: metadata
            ))
        }

        // Scan all launchd plists for DYLD_INSERT_LIBRARIES in EnvironmentVariables
        let launchdDirs: [(path: String, owner: ItemOwner)] =
            systemLaunchdDirectories.map { ($0, .system) }
            + homes.map { (Self.launchAgents($0.home), .user($0.user)) }

        for (dir, owner) in launchdDirs {
            // Dotfiles included: launchd does not skip them.
            let (plists, listErrors) = entries(in: dir, withExtension: "plist", includeHidden: true)
            errors += listErrors
            for plistPath in plists {
                // A plist that cannot be parsed is reported by the launchd scanners.
                guard let dict = try? PlistParser().parse(at: plistPath),
                      let envVars = dict["EnvironmentVariables"] as? [String: Any],
                      envVars["DYLD_INSERT_LIBRARIES"] != nil else { continue }

                let dyldValue = envVars["DYLD_INSERT_LIBRARIES"] as? String ?? "unknown"
                let label = dict["Label"] as? String ?? (plistPath as NSString).lastPathComponent
                let timestamps = PathUtilities.timestamps(for: plistPath)

                // DYLD_INSERT_LIBRARIES is colon-separated. Storing the raw value
                // as `executablePath` meant a two-dylib value failed the existence
                // check, produced a bogus "orphaned" reason, and left both
                // libraries unverified.
                let dylibs = dyldValue
                    .components(separatedBy: ":")
                    .map { $0.trimmingCharacters(in: .whitespaces) }
                    .filter { !$0.isEmpty }

                let isDaemon = dir.hasSuffix("LaunchDaemons")

                var reasons = ["DYLD_INSERT_LIBRARIES found in launchd plist"]
                for dylib in dylibs {
                    reasons.append("Injected library: \(dylib)")
                    if !PathUtilities.exists(dylib) {
                        reasons.append("Injected library is missing from disk: \(dylib)")
                    }
                }

                items.append(PersistenceItem(
                    category: category,
                    name: "DYLD injection in: \(label)",
                    label: label,
                    configPath: plistPath,
                    executablePath: dylibs.first,
                    arguments: dylibs,
                    isEnabled: !(dict["Disabled"] as? Bool ?? false),
                    runContext: isDaemon ? .boot : .login,
                    owner: owner,
                    riskLevel: .critical,
                    riskReasons: reasons,
                    timestamps: timestamps,
                    rawMetadata: [
                        "DYLD_INSERT_LIBRARIES": .string(dyldValue),
                        "InjectedLibraries": .array(dylibs.map { .string($0) }),
                    ]
                ))
            }
        }

        return ScanOutcome(items: items, errors: errors)
    }
}
