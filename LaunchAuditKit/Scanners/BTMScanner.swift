import Foundation
import Darwin

public struct BTMScanner: PersistenceScanner {
    public let category = PersistenceCategory.backgroundTaskManagement
    public let requiresPrivilege = true

    public var scanPaths: [String] {
        ["/private/var/db/com.apple.backgroundtaskmanagement"]
    }

    public init() {}

    public func scan() async throws -> ScanOutcome {
        // `sfltool dumpbtm` needs root. Run it directly when we already are, and
        // otherwise ask the privileged helper — which is the whole reason the user
        // was asked to approve it. Failing that, report the gap explicitly rather
        // than returning an empty list that reads as "nothing installed".
        do {
            let (output, route) = try await PrivilegedCommand.dumpBTM()
            var outcome = ScanOutcome(items: parseBTMOutput(output))
            // Every Mac has records here (Apple's own at least), so none at all
            // means the dump was empty or its format changed.
            if Self.parseRecords(output).isEmpty {
                outcome.errors.append(ScanError(
                    category: category,
                    message: "sfltool dumpbtm returned no recognizable records, so "
                        + "Background Task Management could not be audited",
                    isPermissionDenied: false,
                    lostCoverage: true
                ))
            }
            if route == .helper {
                for index in outcome.items.indices {
                    outcome.items[index].rawMetadata["ReadVia"] = .string("privileged helper")
                }
            }
            return outcome
        } catch {
            return ScanOutcome(errors: [ScanErrorFactory.needsPrivilege(
                "Could not read Background Task Management", error: error, category: category
            )])
        }
    }

    // MARK: - Parsing

    /// One numbered item from the dump, before relationships are resolved.
    struct Record {
        /// UID of the section the item was listed under.
        var uid: Int?
        var fields: [String: String] = [:]
        var embeddedItems: [String] = []

        /// The item's location with `file://` and percent-encoding removed. An
        /// embedded item's is relative to its parent (`Contents/Library/…`).
        var location: String? {
            guard var url = fields["URL"] else { return nil }
            if url.hasPrefix("file://") {
                url = String(url.dropFirst("file://".count))
                url = url.removingPercentEncoding ?? url
            }
            while url.count > 1, url.hasSuffix("/") { url.removeLast() }
            return url.isEmpty ? nil : url
        }
    }

    /// Parse the full `sfltool dumpbtm` output into items.
    ///
    /// - Parameter userName: maps a UID to an account name; injectable for tests.
    func parseBTMOutput(
        _ output: String,
        userName: (Int) -> String? = BTMScanner.accountName
    ) -> [PersistenceItem] {
        let records = Self.parseRecords(output)

        // Parent identifiers are only unique within one user's records.
        var byIdentifier: [String: Record] = [:]
        for record in records {
            guard let identifier = record.fields["Identifier"] else { continue }
            let key = Self.identifierKey(identifier, uid: record.uid)
            if byIdentifier[key] == nil { byIdentifier[key] = record }
        }

        var items: [PersistenceItem] = []
        var seenUUIDs = Set<String>()
        for record in records {
            // The same record can be listed under more than one UID section.
            if let uuid = record.fields["UUID"], !seenUUIDs.insert(uuid).inserted { continue }
            let container = Self.containerPath(of: record, in: byIdentifier)
            if let item = makeItem(record, container: container, userName: userName) {
                items.append(item)
            }
        }
        return items
    }

    /// Split the dump into records.
    ///
    /// The UID heading sits *between* two `====` rules and the items follow the
    /// second one, so the UID is carried forward line by line. An item heading is
    /// `#N:` alone on its line; `#N: identifier` is an entry in the preceding
    /// item's "Embedded Item Identifiers" list.
    static func parseRecords(_ output: String) -> [Record] {
        var records: [Record] = []
        var current: Record?
        var uid: Int?

        func flush() {
            if let record = current { records.append(record) }
            current = nil
        }

        for line in output.components(separatedBy: "\n") {
            let trimmed = line.trimmingCharacters(in: .whitespaces)

            if trimmed.hasPrefix("Records for UID ") {
                flush()
                uid = Int(trimmed.dropFirst("Records for UID ".count)
                    .prefix { $0.isNumber || $0 == "-" })
                continue
            }
            if trimmed.hasPrefix("====") {
                flush()
                continue
            }
            if trimmed.hasPrefix("#") {
                let number = trimmed.dropFirst().prefix(while: \.isNumber)
                let rest = trimmed.dropFirst(1 + number.count)
                if !number.isEmpty, rest.hasPrefix(":") {
                    let value = rest.dropFirst().trimmingCharacters(in: .whitespaces)
                    if value.isEmpty {
                        flush()
                        current = Record(uid: uid)
                    } else {
                        current?.embeddedItems.append(value)
                    }
                    continue
                }
            }

            guard current != nil, let colon = trimmed.range(of: ": ") else { continue }
            let key = trimmed[..<colon.lowerBound].trimmingCharacters(in: .whitespaces)
            let value = trimmed[colon.upperBound...].trimmingCharacters(in: .whitespaces)
            if !value.isEmpty, value != "(null)" { current?.fields[key] = value }
        }
        flush()
        return records
    }

    private static func identifierKey(_ identifier: String, uid: Int?) -> String {
        "\(uid.map(String.init) ?? "?")\u{1F}\(identifier)"
    }

    /// Absolute path of the bundle a relative location is relative to, following
    /// `Parent Identifier` upwards.
    private static func containerPath(
        of record: Record, in byIdentifier: [String: Record]
    ) -> String? {
        var components: [String] = []
        var current = record
        // Real nesting is one or two levels; the bound stops a cycle.
        for _ in 0..<8 {
            guard let parentID = current.fields["Parent Identifier"],
                  let parent = byIdentifier[identifierKey(parentID, uid: current.uid)]
            else { return nil }
            if let location = parent.location {
                components.insert(location, at: 0)
                if location.hasPrefix("/") { return components.joined(separator: "/") }
            }
            current = parent
        }
        return nil
    }

    private static func absolute(_ path: String?, container: String?) -> String? {
        guard let path else { return nil }
        if path.hasPrefix("/") { return path }
        return container.map { ($0 as NSString).appendingPathComponent(path) }
    }

    static func accountName(forUID uid: Int) -> String? {
        guard uid >= 0, let id = uid_t(exactly: uid), let entry = getpwuid(id) else { return nil }
        return String(cString: entry.pointee.pw_name)
    }

    /// Build the item for one record, or nil for a pure grouping record.
    private func makeItem(
        _ record: Record,
        container: String?,
        userName: (Int) -> String?
    ) -> PersistenceItem? {
        let fields = record.fields

        var assocBundleIDs: [String] = []
        if let assocLine = fields["Assoc. Bundle IDs"] {
            // Format: "[ com.id1, com.id2 ]"
            assocBundleIDs = assocLine
                .trimmingCharacters(in: CharacterSet(charactersIn: "[] "))
                .components(separatedBy: ",")
                .map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty }
        }

        let name = fields["Name"] ?? fields["Identifier"] ?? "Unknown"
        let identifier = fields["Identifier"]
        let itemType = fields["Type"]
        let developerName = fields["Developer Name"]
        let teamID = fields["Team Identifier"]
        let bundleID = fields["Bundle Identifier"]

        let url = Self.absolute(record.location, container: container)
        let execPath = Self.absolute(fields["Executable Path"], container: container)

        // "[enabled, disallowed, visible, notified] (0x9)". `enabled` is what the
        // app asked for and `allowed` is what the user permits; it takes both to
        // run. Compared as whole tokens, since "disallowed" contains "allowed".
        let disposition = fields["Disposition"] ?? ""
        let flags = Set(
            disposition.components(separatedBy: CharacterSet(charactersIn: "[],() "))
                .map { $0.lowercased() }
        )
        let isAllowed = !flags.contains("disallowed")
        let isEnabled = flags.contains("enabled") && isAllowed

        let typeCode = parseTypeCode(itemType)
        let runContext: RunContext = {
            switch typeCode {
            case .loginItem, .app: return .login
            case .legacyAgent, .agent: return .login
            case .legacyDaemon, .daemon: return .boot
            default: return .onDemand
            }
        }()

        // Skip pure "developer" container records that just group sub-items
        // unless they have a URL (i.e., they're actual apps)
        if typeCode == .developer && record.location == nil && fields["Executable Path"] == nil {
            return nil
        }

        let owner: ItemOwner = {
            // A daemon runs in the system domain whoever's record it is.
            if typeCode == .daemon || typeCode == .legacyDaemon { return .system }
            // 0 is root and -2 the pseudo-user for system-wide records.
            guard let uid = record.uid, uid > 0 else { return .system }
            return .user(userName(uid) ?? "uid \(uid)")
        }()

        let resolvedExecPath: String?
        if let execPath {
            resolvedExecPath = execPath
        } else if let url, url.hasSuffix(".app") {
            resolvedExecPath = AppBundle.executable(in: url)
        } else if let url, let container, url.hasSuffix(".plist") {
            resolvedExecPath = resolveBundledJob(url, container: container)
        } else {
            resolvedExecPath = nil
        }

        // Build metadata
        var metadata: [String: PlistValue] = [
            "Source": .string("sfltool dumpbtm"),
        ]
        if let t = itemType { metadata["BTMType"] = .string(t) }
        if let d = developerName { metadata["DeveloperName"] = .string(d) }
        if let t = teamID { metadata["TeamIdentifier"] = .string(t) }
        if let b = bundleID { metadata["BundleIdentifier"] = .string(b) }
        if let uid = record.uid { metadata["UID"] = .string("\(uid)") }
        if !disposition.isEmpty { metadata["Disposition"] = .string(disposition) }
        if !isAllowed { metadata["Disallowed"] = .bool(true) }
        if let flags = fields["Flags"] { metadata["Flags"] = .string(flags) }
        if let gen = fields["Generation"] { metadata["Generation"] = .string(gen) }
        if let parent = fields["Parent Identifier"] { metadata["ParentIdentifier"] = .string(parent) }
        if let container { metadata["ParentPath"] = .string(container) }
        // Keep a location that could not be anchored visible rather than dropping it.
        if url == nil, let relative = record.location {
            metadata["UnresolvedURL"] = .string(relative)
        }
        if !record.embeddedItems.isEmpty {
            metadata["EmbeddedItems"] = .array(record.embeddedItems.map { .string($0) })
        }
        if !assocBundleIDs.isEmpty {
            metadata["AssocBundleIDs"] = .array(assocBundleIDs.map { .string($0) })
        }

        let displayName: String
        if name == identifier || name == "Unknown" {
            displayName = developerName ?? name
        } else {
            displayName = name
        }

        return PersistenceItem(
            category: category,
            name: displayName,
            label: identifier ?? bundleID,
            configPath: url,
            executablePath: resolvedExecPath,
            isEnabled: isEnabled,
            runContext: runContext,
            owner: owner,
            rawMetadata: metadata
        )
    }

    // MARK: - Helpers

    private enum BTMType {
        case app, loginItem, agent, legacyAgent, daemon, legacyDaemon
        case developer, spotlight, quicklook, dockTile, backgroundAppRefresh
        case unknown
    }

    private func parseTypeCode(_ typeString: String?) -> BTMType {
        guard let t = typeString?.lowercased() else { return .unknown }
        if t.contains("legacy daemon") { return .legacyDaemon }
        if t.contains("legacy agent") { return .legacyAgent }
        if t.contains("login item") { return .loginItem }
        if t.contains("daemon") { return .daemon }
        if t.contains("agent") { return .agent }
        if t.contains("app") && !t.contains("background") { return .app }
        if t.contains("developer") { return .developer }
        if t.contains("spotlight") { return .spotlight }
        if t.contains("quicklook") { return .quicklook }
        if t.contains("dock tile") { return .dockTile }
        if t.contains("background app refresh") { return .backgroundAppRefresh }
        return .unknown
    }

    /// The program an app-embedded launchd plist runs. `BundleProgram` and relative
    /// programs are relative to the app bundle.
    private func resolveBundledJob(_ plistPath: String, container: String) -> String? {
        guard let info = try? PlistParser().parseLaunchdPlist(at: plistPath) else { return nil }
        let program = info.rawDictionary["BundleProgram"]?.stringValue ?? info.resolvedExecutable
        return Self.absolute(program, container: container)
    }
}
