import Foundation

public struct SystemExtensionScanner: PersistenceScanner {
    public let category = PersistenceCategory.systemExtensions
    public let requiresPrivilege = false

    public var scanPaths: [String] {
        ["/Library/SystemExtensions"]
    }

    public init() {}

    public func scan() async throws -> ScanOutcome {
        var outcome = ScanOutcome()

        guard let output = await ProcessRunner.shared.tryRun(
            "/usr/bin/systemextensionsctl", arguments: ["list"], timeout: 10
        ) else {
            outcome.errors.append(ScanError(
                category: category,
                message: "systemextensionsctl list produced no output",
                isPermissionDenied: false,
                lostCoverage: true
            ))
            return outcome
        }

        outcome.items = parseSystemExtensionsList(output)
        return outcome
    }

    /// Parse `systemextensionsctl list`.
    ///
    /// Real output is tab-separated:
    /// ```
    /// enabled	active	teamID	bundleID (version)	name	[state]
    /// *	*	VBG97UB4TA	com.objective-see.lulu.extension (4.5.1/4.5.1)	LuLu	[activated enabled]
    /// ```
    /// The previous parser split on whitespace, discarded the name column and then
    /// derived a name from the last dot-component of the bundle ID — so LuLu was
    /// displayed as "extension" and ProtonVPN as "WireGuard-Extension".
    ///
    /// - Parameter root: where staged bundles live; injectable for tests.
    func parseSystemExtensionsList(
        _ output: String,
        root: String = "/Library/SystemExtensions"
    ) -> [PersistenceItem] {
        var items: [PersistenceItem] = []

        for line in output.components(separatedBy: "\n") {
            guard !line.trimmingCharacters(in: .whitespaces).isEmpty else { continue }
            // Skip the count line, category headers and the column header.
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            guard !trimmed.hasPrefix("---"),
                  !trimmed.hasSuffix("extension(s)"),
                  !trimmed.hasPrefix("enabled") else { continue }

            let fields = line.components(separatedBy: "\t").map {
                $0.trimmingCharacters(in: .whitespaces)
            }
            // enabled, active, teamID, "bundleID (version)", name, [state]
            guard fields.count >= 4 else { continue }

            let enabledFlag = fields[0] == "*"
            let activeFlag = fields[1] == "*"
            let teamID = fields[2].isEmpty ? nil : fields[2]

            // "bundleID (version)"
            let identifierField = fields[3]
            let bundleID = identifierField
                .components(separatedBy: " ")
                .first?
                .trimmingCharacters(in: .whitespaces) ?? identifierField
            guard !bundleID.isEmpty, bundleID.contains(".") else { continue }

            var version: String?
            if let open = identifierField.firstIndex(of: "("),
               let close = identifierField.lastIndex(of: ")"), open < close {
                version = String(identifierField[identifierField.index(after: open)..<close])
            }

            let displayName = fields.count > 4 && !fields[4].isEmpty ? fields[4] : bundleID
            let state = fields.count > 5
                ? fields[5].trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
                : nil

            // Resolve the on-disk bundle so the signature actually gets verified.
            // Third-party system extensions are among the highest-privilege code
            // on a Mac; previously none of them was checked at all because no
            // executablePath was ever set.
            let bundle = Self.locateBundle(bundleID: bundleID, version: version, root: root)

            var metadata: [String: PlistValue] = [
                "Source": .string("systemextensionsctl"),
                "Active": .bool(activeFlag),
            ]
            if let version { metadata["Version"] = .string(version) }
            if let state { metadata["State"] = .string(state) }
            if let teamID { metadata["TeamID"] = .string(teamID) }
            if let bundle {
                metadata["BundlePath"] = .string(bundle.bundlePath)
            } else {
                metadata["BundleLocated"] = .bool(false)
            }

            items.append(PersistenceItem(
                category: category,
                name: displayName,
                label: bundleID,
                configPath: bundle?.bundlePath,
                executablePath: bundle?.executablePath,
                isEnabled: enabledFlag,
                runContext: .boot,
                owner: .system,
                source: teamID.map(ItemSource.thirdParty) ?? .unknown,
                timestamps: bundle.map { PathUtilities.timestamps(for: $0.bundlePath) }
                    ?? ItemTimestamps(),
                rawMetadata: metadata
            ))
        }

        return items
    }

    /// Find the staged bundle for a system extension.
    /// Layout: /Library/SystemExtensions/<UUID>/<bundleID>.systemextension
    ///
    /// During an upgrade the old and new versions are both staged. Only the one
    /// matching `version` (`short/build`, as systemextensionsctl prints it) will
    /// do; vouching for one version with the other's signature is worse than
    /// reporting it as unverified.
    static func locateBundle(
        bundleID: String,
        version: String?,
        root: String
    ) -> (bundlePath: String, executablePath: String?)? {
        for container in PathUtilities.listDirectories(in: root) {
            let candidate = (container as NSString)
                .appendingPathComponent("\(bundleID).systemextension")
            let infoPlist = (candidate as NSString)
                .appendingPathComponent("Contents/Info.plist")
            guard let dict = try? PlistParser().parse(at: infoPlist) else { continue }

            if let version {
                let short = dict["CFBundleShortVersionString"] as? String ?? ""
                let build = dict["CFBundleVersion"] as? String ?? ""
                guard version == "\(short)/\(build)" else { continue }
            }
            let executablePath = (dict["CFBundleExecutable"] as? String).map {
                (candidate as NSString).appendingPathComponent("Contents/MacOS/\($0)")
            }
            return (candidate, executablePath)
        }
        return nil
    }
}
