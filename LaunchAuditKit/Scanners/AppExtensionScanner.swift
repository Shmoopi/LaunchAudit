import Foundation

public struct AppExtensionScanner: PersistenceScanner {
    public let category = PersistenceCategory.appExtensions
    public let requiresPrivilege = false

    /// Extensions are enumerated through pluginkit rather than by walking the
    /// filesystem, so there are no fixed directories to declare.
    public var scanPaths: [String] { [] }

    public init() {}

    public func scan() async throws -> ScanOutcome {
        var outcome = ScanOutcome()

        // One query per account: pluginkit answers for whoever runs it, and under
        // `sudo` that is root, which has no extensions of its own.
        //
        // `-mAD` lists identifiers and versions only. The bundle path needs the
        // verbose form — without it `executablePath` was always nil and no app
        // extension was ever signature-verified.
        var indexByKey: [String: Int] = [:]
        for (user, _) in PathUtilities.scannableHomeDirectories() {
            let output: String
            do {
                output = try await UserCommand.run(
                    tool: "/usr/bin/pluginkit", arguments: ["-mAvvv"], user: user, timeout: 20
                )
            } catch {
                outcome.errors.append(ScanError(
                    category: category,
                    message: "Could not list app extensions for \(user), so theirs are not "
                        + "covered: \(error.localizedDescription)",
                    isPermissionDenied: false,
                    lostCoverage: true
                ))
                continue
            }

            // Merge only against earlier accounts. One account listing a bundle twice
            // means two registered copies, and both are worth showing.
            let seenByOthers = indexByKey
            for item in parsePluginkitVerbose(output) {
                let key = "\(item.label ?? "")\u{1F}\(item.configPath ?? "")"
                if let index = seenByOthers[key] {
                    // Same bundle seen by another account: on for anyone is on.
                    outcome.items[index].isEnabled = outcome.items[index].isEnabled || item.isEnabled
                } else {
                    indexByKey[key] = outcome.items.count
                    outcome.items.append(item)
                }
            }
        }
        return outcome
    }

    /// Parse `pluginkit -mAvvv`.
    ///
    /// Record shape:
    /// ```
    /// +    com.apple.Foo.Bar(1.0)
    ///              Path = /System/Library/.../Foo.appex
    ///              UUID = …
    ///      Display Name = iCloud Drive
    /// ```
    /// Attribute lines begin with a tab; any other non-empty line is a record. Its
    /// first column is the user's election: `+` use, `-` ignore, `!` use for
    /// debugging, `=` superseded by another version, `?` unknown, and a space for
    /// no choice made, where the system default (on) applies.
    func parsePluginkitVerbose(_ output: String) -> [PersistenceItem] {
        var items: [PersistenceItem] = []
        let homes = PathUtilities.scannableHomeDirectories()

        var identifier: String?
        var version: String?
        var enabled = true
        var election: Character = " "
        var attributes: [String: String] = [:]

        func flush() {
            guard let id = identifier else { return }
            let path = attributes["Path"]
            let displayName = attributes["Display Name"] ?? attributes["Short Name"]
            let name = displayName?.isEmpty == false
                ? displayName!
                : id.components(separatedBy: ".").suffix(2).joined(separator: ".")

            var executablePath: String?
            if let path {
                let infoPlist = (path as NSString).appendingPathComponent("Contents/Info.plist")
                if let dict = try? PlistParser().parse(at: infoPlist),
                   let execName = dict["CFBundleExecutable"] as? String {
                    executablePath = (path as NSString)
                        .appendingPathComponent("Contents/MacOS/\(execName)")
                }
            }

            var metadata: [String: PlistValue] = [:]
            metadata["Source"] = .string("pluginkit")
            for (key, value) in attributes { metadata[key] = .string(value) }
            if election != " " { metadata["Election"] = .string(String(election)) }
            if let version { metadata["Version"] = .string(version) }

            // Path, not bundle identifier. An extension's identifier comes from
            // its own Info.plist and can claim `com.apple.*` freely.
            let owner: ItemOwner = {
                guard let path else { return .system }
                return homes.owner(ofPath: path)
            }()

            items.append(PersistenceItem(
                category: category,
                name: name,
                label: id,
                configPath: path,
                executablePath: executablePath,
                isEnabled: enabled,
                runContext: .onDemand,
                owner: owner,
                source: path.map { PathUtilities.isAppleOwnedPath($0) ? .apple : .unknown }
                    ?? .unknown,
                timestamps: path.map { PathUtilities.timestamps(for: $0) } ?? ItemTimestamps(),
                rawMetadata: metadata
            ))

            identifier = nil
            version = nil
            enabled = true
            attributes = [:]
        }

        for line in output.components(separatedBy: "\n") {
            if line.isEmpty { continue }

            if let marker = line.first, marker != "\t" {
                let body = line.dropFirst().trimmingCharacters(in: .whitespaces)
                flush()
                // Trailing count, "(525 plug-ins)", is not a record.
                guard !body.isEmpty, !body.hasPrefix("(") else { continue }
                election = marker
                enabled = marker != "-" && marker != "="
                // "identifier(version)"
                if let open = body.firstIndex(of: "(") {
                    identifier = String(body[body.startIndex..<open])
                    let rest = body[body.index(after: open)...]
                    let raw = rest.hasSuffix(")") ? String(rest.dropLast()) : String(rest)
                    version = (raw == "(null)" || raw.isEmpty) ? nil : raw
                } else {
                    identifier = body
                }
                continue
            }

            // Continuation: "        Key = Value"
            guard identifier != nil else { continue }
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            guard let equals = trimmed.range(of: " = ") else { continue }
            let key = String(trimmed[trimmed.startIndex..<equals.lowerBound])
                .trimmingCharacters(in: .whitespaces)
            let value = String(trimmed[equals.upperBound...])
                .trimmingCharacters(in: .whitespaces)
            guard !key.isEmpty else { continue }
            attributes[key] = value
        }
        flush()

        return items
    }
}
