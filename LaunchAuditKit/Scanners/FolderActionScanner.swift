import Foundation

public struct FolderActionScanner: PersistenceScanner {
    public let category = PersistenceCategory.folderActions
    public let requiresPrivilege = false

    private static let workflowSuffix = "Library/Workflows/Applications/Folder Actions"
    private static let scriptSuffix = "Library/Scripts/Folder Action Scripts"
    private static let dispatcherSuffix =
        "Library/Preferences/com.apple.FolderActionsDispatcher.plist"

    private let homes: [ScannedHome]
    private let systemScriptDirectory: String

    public var scanPaths: [String] {
        homes.flatMap { entry in
            [Self.workflowSuffix, Self.scriptSuffix, Self.dispatcherSuffix].map {
                (entry.home as NSString).appendingPathComponent($0)
            }
        } + [systemScriptDirectory]
    }

    public init() { self.init(homes: PathUtilities.scannableHomeDirectories()) }

    init(
        homes: [ScannedHome],
        systemScriptDirectory: String = "/Library/Scripts/Folder Action Scripts"
    ) {
        self.homes = homes
        self.systemScriptDirectory = systemScriptDirectory
    }

    // MARK: - Scan

    public func scan() async throws -> ScanOutcome {
        var outcome = ScanOutcome()
        // Scripts an active binding runs, by file name: bindings may record only that.
        var attachedNames = Set<String>()

        for (user, home) in homes {
            let workflowDir = (home as NSString).appendingPathComponent(Self.workflowSuffix)
            // `entries` filters dotfiles, so `.DS_Store` is no longer reported as a
            // Folder Action.
            let (workflows, errors) = entries(in: workflowDir, includeDirectories: true)
            outcome.errors += errors

            for workflow in workflows {
                outcome.items.append(PersistenceItem(
                    category: category,
                    name: (workflow as NSString).lastPathComponent,
                    configPath: workflow,
                    isEnabled: true,
                    runContext: .triggered,
                    owner: .user(user),
                    timestamps: PathUtilities.timestamps(for: workflow),
                    rawMetadata: ["Type": .string("Folder Action workflow")]
                ))
            }

            attachedNames.formUnion(scanDispatcher(user: user, home: home, into: &outcome))
        }

        for (user, home) in homes {
            scanScripts(
                in: (home as NSString).appendingPathComponent(Self.scriptSuffix),
                owner: .user(user), attachedNames: attachedNames, into: &outcome
            )
        }
        scanScripts(
            in: systemScriptDirectory, owner: .system,
            attachedNames: attachedNames, into: &outcome
        )
        return outcome
    }

    /// Report the folder→script bindings and return the names of the
    /// scripts that active ones run.
    private func scanDispatcher(
        user: String, home: String, into outcome: inout ScanOutcome
    ) -> Set<String> {
        let plist = (home as NSString).appendingPathComponent(Self.dispatcherSuffix)
        guard PathStatus.of(plist) != .absent else { return [] }

        let dict: [String: Any]
        let bindings: [Binding]
        do {
            dict = try PlistParser().parse(at: plist)
            bindings = try Self.parseBindings(dict["folderActions"])
        } catch {
            // Every folder action is in this one file.
            outcome.errors.append(scanError(error, path: plist, lostCoverage: true))
            return []
        }

        let enabled = dict["folderActionsEnabled"] as? Bool ?? false

        // Only worth a row when the dispatcher is on but has no bindings.
        if bindings.isEmpty, enabled {
            outcome.items.append(PersistenceItem(
                category: category,
                name: "Folder Actions Dispatcher (enabled, no bindings)",
                configPath: plist,
                isEnabled: true,
                runContext: .triggered,
                owner: .user(user),
                rawMetadata: PlistParser().toMetadata(dict)
            ))
        }

        var attached = Set<String>()
        for binding in bindings {
            let folder = binding.folder ?? "unknown folder"
            var metadata: [String: PlistValue] = [
                "Type": .string("Folder Action binding"),
                "WatchedFolder": .string(folder),
                "DispatcherEnabled": .bool(enabled),
                "BindingEnabled": .bool(binding.isEnabled),
            ]
            if !binding.scripts.isEmpty {
                metadata["Scripts"] = .array(binding.scripts.map { .string($0) })
            }
            if enabled, binding.isEnabled {
                attached.formUnion(binding.scripts.map { ($0 as NSString).lastPathComponent })
            }

            var item = PersistenceItem(
                category: category,
                name: "Folder Action: \((folder as NSString).lastPathComponent)",
                label: folder,
                configPath: plist,
                executablePath: binding.scripts.first { $0.hasPrefix("/") },
                isEnabled: enabled && binding.isEnabled,
                runContext: .triggered,
                owner: .user(user),
                timestamps: PathUtilities.timestamps(for: plist),
                rawMetadata: metadata
            )
            let scripts = binding.scripts.isEmpty
                ? "an unidentified script" : binding.scripts.joined(separator: ", ")
            item.riskReasons.append("Runs \(scripts) when \(folder) changes")
            if !enabled {
                item.riskMitigations.append("Folder Actions dispatcher is disabled")
            } else if !binding.isEnabled {
                item.riskMitigations.append("This Folder Action is turned off")
            }
            outcome.items.append(item)
        }
        return attached
    }

    /// Scripts that *can* be attached to a folder. macOS ships a set of them, and
    /// none runs until a binding refers to it.
    private func scanScripts(
        in directory: String,
        owner: ItemOwner,
        attachedNames: Set<String>,
        into outcome: inout ScanOutcome
    ) {
        let (scripts, errors) = entries(in: directory, includeDirectories: true)
        outcome.errors += errors

        // `~orig` files are backups left by the macOS installer; the script menus
        // do not offer them.
        for script in scripts where !script.hasSuffix("~orig") {
            let name = (script as NSString).lastPathComponent
            let isAttached = attachedNames.contains(name)
            var item = PersistenceItem(
                category: category,
                name: name,
                configPath: script,
                isEnabled: isAttached,
                runContext: .triggered,
                owner: owner,
                timestamps: PathUtilities.timestamps(for: script),
                rawMetadata: [
                    "Type": .string("Folder Action script"),
                    "Attached": .bool(isAttached),
                ]
            )
            if !isAttached {
                item.riskMitigations.append("Available, but no active Folder Action uses it")
            }
            outcome.items.append(item)
        }
    }

    // MARK: - Bindings

    struct Binding: Equatable {
        /// nil when the record names no folder we can resolve.
        let folder: String?
        let scripts: [String]
        let isEnabled: Bool
    }

    enum BindingError: Error, LocalizedError {
        case unrecognized

        var errorDescription: String? {
            "The Folder Actions bindings are in an unrecognized format, so attached "
                + "scripts could not be listed"
        }
    }

    /// Decode the `folderActions` value.
    ///
    /// The dispatcher stores an `NSKeyedArchiver` archive there: an array with one
    /// dictionary per folder, each with a `scripts` array. Locations are kept as
    /// bookmark data. The record keys are not documented, so locations are found by
    /// type rather than by key name, and a record that cannot be fully understood
    /// is still returned.
    static func parseBindings(_ raw: Any?) throws -> [Binding] {
        guard let raw else { return [] }
        let decoded: Any
        if let data = raw as? Data {
            guard !data.isEmpty else { return [] }
            guard let plist = try? PropertyListSerialization.propertyList(from: data, format: nil)
            else { throw BindingError.unrecognized }
            decoded = KeyedArchive.decode(plist) ?? plist
        } else {
            decoded = raw
        }

        let records: [Any]
        if let array = decoded as? [Any] {
            records = array
        } else if let dict = decoded as? [String: Any], let nested = dict["folderActions"] as? [Any] {
            records = nested
        } else {
            throw BindingError.unrecognized
        }

        return try records.map { element in
            guard let record = element as? [String: Any] else { throw BindingError.unrecognized }
            let scriptsKey = record.keys.first { $0.lowercased().hasSuffix("scripts") }
            let scriptRecords = scriptsKey.flatMap { record[$0] as? [Any] } ?? []
            return Binding(
                folder: location(in: record, excluding: scriptsKey),
                scripts: scriptRecords.compactMap { script in
                    (script as? [String: Any]).flatMap { location(in: $0) } ?? path(from: script)
                },
                isEnabled: flag(in: record) && (scriptRecords.isEmpty || scriptRecords.contains {
                    ($0 as? [String: Any]).map(flag) ?? true
                })
            )
        }
    }

    private static func flag(in record: [String: Any]) -> Bool {
        let key = record.keys.first { ["enabled", "isenabled"].contains($0.lowercased()) }
        return key.flatMap { record[$0] as? Bool } ?? true
    }

    /// The path a record refers to: an absolute path or bookmark under any key, or
    /// failing that a bare name.
    private static func location(
        in record: [String: Any], excluding excluded: String? = nil
    ) -> String? {
        let candidates = record.filter { $0.key != excluded }.sorted { $0.key < $1.key }
        if let absolute = candidates.lazy.compactMap({ path(from: $0.value) })
            .first(where: { $0.hasPrefix("/") }) {
            return absolute
        }
        return candidates.first { $0.key.lowercased() == "name" }?.value as? String
    }

    private static func path(from value: Any) -> String? {
        switch value {
        case let text as String:
            if text.hasPrefix("file://") { return URL(string: text)?.path }
            return text.isEmpty ? nil : text
        case let data as Data:
            // Reads the path stored in the bookmark. Resolving it could mount a
            // volume or show a dialog.
            return URL.resourceValues(forKeys: [.pathKey], fromBookmarkData: data)?.path
        default:
            return nil
        }
    }
}

/// Expands an `NSKeyedArchiver` property list into plain collections without
/// instantiating any archived class.
enum KeyedArchive {

    /// nil when `plist` is not a keyed archive.
    static func decode(_ plist: Any) -> Any? {
        guard let archive = plist as? [String: Any],
              archive["$archiver"] != nil,
              let objects = archive["$objects"] as? [Any],
              let top = archive["$top"] as? [String: Any],
              let root = top["root"] ?? top.values.first else { return nil }
        var expander = Expander(objects: objects)
        let result = expander.expand(root, depth: 0)
        // Running out means part of the archive was dropped; do not pass that off
        // as the whole of it.
        return expander.budget > 0 ? result : nil
    }

    /// The index in a UID reference. Foundation returns these as a private CF type
    /// whose only public face is its description, `<CFKeyedArchiverUID …>{value = 3}`.
    private static func uid(_ value: Any) -> Int? {
        if value is String || value is NSNumber || value is Data || value is Date
            || value is [Any] || value is [String: Any] { return nil }
        let text = String(describing: value)
        guard text.contains("CFKeyedArchiverUID"),
              let range = text.range(of: "value = ") else { return nil }
        return Int(text[range.upperBound...].prefix(while: \.isNumber))
    }

    private struct Expander {
        let objects: [Any]
        /// Objects can be shared, so a small hostile archive could expand without
        /// limit. Real ones are a few hundred nodes.
        var budget = 20_000

        mutating func expand(_ value: Any, depth: Int) -> Any? {
            budget -= 1
            guard budget > 0, depth < 64 else { return nil }

            if let index = KeyedArchive.uid(value) {
                guard objects.indices.contains(index), index != 0 else { return nil }
                return expand(objects[index], depth: depth + 1)
            }
            if let array = value as? [Any] {
                return array.compactMap { expand($0, depth: depth + 1) }
            }
            guard let object = value as? [String: Any] else { return value }

            // NSDictionary, then NSArray/NSSet, then the leaf wrappers.
            if let keys = object["NS.keys"] as? [Any], let values = object["NS.objects"] as? [Any] {
                var result: [String: Any] = [:]
                for (key, value) in zip(keys, values) {
                    guard let name = expand(key, depth: depth + 1) as? String else { continue }
                    result[name] = expand(value, depth: depth + 1)
                }
                return result
            }
            if let values = object["NS.objects"] as? [Any] {
                return values.compactMap { expand($0, depth: depth + 1) }
            }
            for key in ["NS.string", "NS.data", "NS.relative"] {
                if let wrapped = object[key] { return expand(wrapped, depth: depth + 1) }
            }

            // Any other class: its instance variables.
            var result: [String: Any] = [:]
            for (key, value) in object where key != "$class" {
                result[key] = expand(value, depth: depth + 1)
            }
            return result
        }
    }
}
