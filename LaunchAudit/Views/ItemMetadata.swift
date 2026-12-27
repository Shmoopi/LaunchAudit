import Foundation

extension PlistValue {
    /// The whole value as indented lines.
    ///
    /// `displayString` summarizes collections as "[3 items]", which hid exactly
    /// what matters in a launchd job: its watched paths, Mach services,
    /// environment and schedule.
    var expandedLines: [String] {
        switch self {
        case .array(let values):
            guard !values.isEmpty else { return ["(empty)"] }
            return values.flatMap { value -> [String] in
                let lines = value.expandedLines
                guard value.isCollection else { return lines }
                // Mark where each nested entry starts, or two run together.
                return ["- " + (lines.first ?? "")] + lines.dropFirst().map { "  " + $0 }
            }
        case .dictionary(let entries):
            guard !entries.isEmpty else { return ["(empty)"] }
            return entries.sorted { $0.key < $1.key }.flatMap { key, value -> [String] in
                guard value.isCollection else { return ["\(key): \(value.displayString)"] }
                return ["\(key):"] + value.expandedLines.map { "  " + $0 }
            }
        default:
            return displayString.components(separatedBy: "\n")
        }
    }

    private var isCollection: Bool { arrayValue != nil || dictionaryValue != nil }

    /// `expandedLines` as text, cut off so one enormous profile payload cannot
    /// make the inspector unusable. The cut is stated, never silent.
    func expandedText(maxLines: Int = 200) -> String {
        let lines = expandedLines
        guard lines.count > maxLines else { return lines.joined(separator: "\n") }
        return lines.prefix(maxLines).joined(separator: "\n")
            + "\n… \(lines.count - maxLines) more lines"
    }
}

/// Metadata picked out of `rawMetadata` for a category and given readable names.
struct MetadataSection: Equatable {
    struct Row: Equatable {
        let label: String
        let value: PlistValue
    }

    let title: String
    let rows: [Row]

    static func sections(for item: PersistenceItem) -> [MetadataSection] {
        layout(for: item.category).compactMap { title, keys in
            let rows = keys.compactMap { key, label -> Row? in
                guard let value = item.rawMetadata[key] else { return nil }
                return Row(label: label ?? key, value: separated(value, key: key))
            }
            return rows.isEmpty ? nil : MetadataSection(title: title, rows: rows)
        }
    }

    /// Browser permissions are stored as one comma-separated string.
    private static func separated(_ value: PlistValue, key: String) -> PlistValue {
        guard ["Permissions", "HostPermissions", "ContentScriptMatches"].contains(key),
              let text = value.stringValue, text.contains(", ") else { return value }
        return .array(text.components(separatedBy: ", ").filter { !$0.isEmpty }.map { .string($0) })
    }

    private typealias Keys = [(key: String, label: String?)]

    private static func layout(for category: PersistenceCategory) -> [(String, Keys)] {
        switch category {
        case .launchDaemons, .launchAgents:
            // launchd's own names: they are what the documentation and the file use.
            return [("Service Configuration", [
                "Label", "Program", "ProgramArguments", "RunAtLoad", "KeepAlive",
                "StartInterval", "StartCalendarInterval", "WatchPaths", "QueueDirectories",
                "MachServices", "Sockets", "WorkingDirectory", "EnvironmentVariables",
                "UserName", "GroupName", "StandardInPath", "StandardOutPath", "StandardErrorPath",
                "ThrottleInterval", "ProcessType", "LimitLoadToSessionType", "Nice",
                "SoftResourceLimits", "HardResourceLimits",
            ].map { ($0, nil) })]
        case .browserExtensions:
            return [
                ("Extension Details", [
                    ("Browser", nil), ("Version", nil), ("ManifestVersion", "Manifest Version"),
                    ("Description", nil), ("Author", nil), ("Homepage", nil), ("Profile", nil),
                    ("ExtensionID", "Extension ID"), ("Type", nil),
                ]),
                ("Permissions & Access", [
                    ("Permissions", nil), ("HostPermissions", "Host Permissions"),
                    ("ContentScriptMatches", "Content Scripts"), ("Background", nil),
                ]),
            ]
        case .shellProfiles:
            return [("Shell Details", [("ShellType", "Shell Type"), ("Scope", nil)])]
        case .cronJobs:
            return [("Schedule Details", [("Schedule", nil), ("Command", nil), ("Type", nil)])]
        case .kernelExtensions:
            return [("Kext Details", [
                ("CFBundleIdentifier", nil), ("CFBundleVersion", nil),
                ("CFBundleShortVersionString", nil), ("OSBundleLibraries", nil), ("Loaded", nil),
                ("CFBundleGetInfoString", nil), ("NSHumanReadableCopyright", nil),
            ])]
        case .systemExtensions:
            return [("Extension Details", [
                ("TeamID", "Team ID"), ("State", nil), ("RawLine", "Registration"),
            ])]
        case .configurationProfiles:
            return [("Profile Details", [
                ("ProfileIdentifier", "Identifier"), ("ProfileOrganization", "Organization"),
                ("ProfileDescription", "Description"), ("ProfileType", "Type"),
                ("ProfileVersion", "Version"), ("PayloadContent", "Payload Content"),
            ])]
        case .appExtensions:
            return [("Extension Details", [("Source", nil), ("RawLine", "Registration")])]
        case .printerPlugins:
            return [("Plugin Details", [("Directory", nil)])]
        case .loginItems:
            return [("Login Item Details", [("Source", nil), ("Hide", nil)])]
        default:
            return []
        }
    }
}

/// A look at the text an item runs, read only when asked for.
struct FilePreview: Equatable, Sendable {
    var text: String?
    var note: String?

    static let maxBytes = 256 * 1024
    static let maxLines = 200

    /// The file worth previewing: the script an interpreter runs, or the
    /// configuration itself where that is a script.
    static func path(for item: PersistenceItem) -> String? {
        if let script = item.interpretedPayload?.scriptPath, script.hasPrefix("/") { return script }
        switch item.category {
        case .shellProfiles, .rcScripts: return item.configPath
        default: return nil
        }
    }

    /// Blocks on the disk; call off the main actor.
    static func load(path: String) -> FilePreview {
        let data: Data
        do {
            data = try SafeRead.data(atPath: path, maxBytes: maxBytes)
        } catch SafeRead.Failure.tooLarge {
            return FilePreview(note: "The file is too large to preview.")
        } catch {
            return FilePreview(note: error.localizedDescription)
        }
        guard !data.isEmpty else { return FilePreview(note: "The file is empty.") }
        guard !data.contains(0) else { return FilePreview(note: "The file is not text.") }
        let lines = String(decoding: data, as: UTF8.self).components(separatedBy: "\n")
        return FilePreview(
            text: lines.prefix(maxLines).joined(separator: "\n"),
            note: lines.count > maxLines
                ? "Showing the first \(maxLines) of \(lines.count) lines." : nil
        )
    }
}

/// An item as plain text, for the pasteboard.
enum ItemText {
    static func describe(_ item: PersistenceItem) -> String {
        var lines = ["Name: \(item.name)"]
        if let label = item.label { lines.append("Label: \(label)") }
        lines.append("Category: \(item.category.displayName)")
        lines.append("Risk: \(item.riskLevel.displayName)")
        if let config = item.configPath { lines.append("Config: \(config)") }
        if let executable = item.executablePath { lines.append("Executable: \(executable)") }
        if !item.arguments.isEmpty {
            lines.append("Arguments: \(item.arguments.joined(separator: " "))")
        }
        if let payload = item.interpretedPayload { lines.append("Runs: \(payload.displayText)") }
        lines.append("Status: \(item.isEnabled ? "Enabled" : "Disabled")")
        lines.append("Run context: \(item.runContext.displayName)")
        lines.append("Owner: \(item.owner.displayName)")
        lines.append("Source: \(item.source.displayName)")
        let state = item.signingState
        lines.append("Signature: " + [state.cellTitle, state.qualifier]
            .compactMap { $0 }.joined(separator: " — "))
        if let team = item.signingInfo?.teamIdentifier { lines.append("Team ID: \(team)") }
        if !item.riskReasons.isEmpty {
            lines.append("Findings:")
            lines += item.riskReasons.map { "  - \($0)" }
        }
        if !item.riskMitigations.isEmpty {
            lines.append("Mitigating factors:")
            lines += item.riskMitigations.map { "  - \($0)" }
        }
        if !item.category.attackTechniques.isEmpty {
            lines.append("ATT&CK: \(item.category.attackTechniques.joined(separator: ", "))")
        }
        if let hint = item.category.investigationHint { lines.append("Next step: \(hint)") }
        return lines.joined(separator: "\n")
    }

    static func describe(_ items: [PersistenceItem]) -> String {
        items.map(describe).joined(separator: "\n\n")
    }
}
