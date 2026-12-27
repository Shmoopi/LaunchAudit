import Foundation

public struct BrowserExtensionScanner: PersistenceScanner {
    public let category = PersistenceCategory.browserExtensions
    public let requiresPrivilege = false

    private let homes: [ScannedHome]

    /// Chromium-family browsers, relative to `~/Library/Application Support`.
    private static let chromiumBrowsers: [(name: String, directory: String)] = [
        ("Chrome", "Google/Chrome"),
        ("Edge", "Microsoft Edge"),
        ("Brave", "BraveSoftware/Brave-Browser"),
        ("Chromium", "Chromium"),
        ("Arc", "Arc/User Data"),
        ("Opera", "com.operasoftware.Opera"),
        ("Vivaldi", "Vivaldi"),
    ]

    private static let safariDirectory = "Library/Safari"
    private static let safariContainerStateDirectory =
        "Library/Containers/com.apple.Safari/Data/Library/Safari/AppExtensions"
    private static let firefoxProfiles = "Library/Application Support/Firefox/Profiles"

    public var scanPaths: [String] {
        homes.flatMap { entry in
            let suffixes = [
                "\(Self.safariDirectory)/Extensions", "\(Self.safariDirectory)/AppExtensions",
                Self.safariContainerStateDirectory, Self.firefoxProfiles,
            ] + Self.chromiumBrowsers.map { "Library/Application Support/\($0.directory)" }
            return suffixes.map { (entry.home as NSString).appendingPathComponent($0) }
        }
    }

    public init() { self.init(homes: PathUtilities.scannableHomeDirectories()) }

    init(homes: [ScannedHome]) { self.homes = homes }

    public func scan() async throws -> ScanOutcome {
        var outcome = ScanOutcome()

        // Every account and browser is an independent directory tree, and manifest
        // reads dominate on power-user machines, so fan out across all of them.
        await withTaskGroup(of: ScanOutcome.self) { group in
            for (user, home) in homes {
                let support = (home as NSString)
                    .appendingPathComponent("Library/Application Support")
                group.addTask { self.scanSafari(home: home, owner: .user(user)) }
                group.addTask { self.scanFirefox(home: home, owner: .user(user)) }
                for (name, directory) in Self.chromiumBrowsers {
                    let browser = ChromiumBrowser(
                        name: name,
                        basePath: (support as NSString).appendingPathComponent(directory)
                    )
                    group.addTask { self.scanChromium(browser, owner: .user(user)) }
                }
            }
            for await partial in group { outcome.merge(partial) }
        }

        outcome.merge(scanNativeMessagingHosts())
        outcome.merge(scanForcedExtensionPolicies())
        return outcome
    }

    // MARK: - Native messaging hosts

    /// Native messaging manifests name an **arbitrary local executable that the
    /// browser will launch** on behalf of a web extension. That is a local
    /// code-execution bridge, and it was not covered at all.
    private func scanNativeMessagingHosts() -> ScanOutcome {
        var outcome = ScanOutcome()

        var directories: [(browser: String, path: String, owner: ItemOwner)] = [
            ("Chrome", "/Library/Google/Chrome/NativeMessagingHosts", .system),
            ("Chrome", "/Library/Application Support/Google/Chrome/NativeMessagingHosts", .system),
            ("Firefox", "/Library/Application Support/Mozilla/NativeMessagingHosts", .system),
            ("Edge", "/Library/Microsoft/Edge/NativeMessagingHosts", .system),
        ]
        for (user, home) in homes {
            let suffixes = Self.chromiumBrowsers.map {
                ($0.name, "Library/Application Support/\($0.directory)/NativeMessagingHosts")
            } + [("Firefox", "Library/Application Support/Mozilla/NativeMessagingHosts")]
            for (browser, suffix) in suffixes {
                directories.append((
                    browser,
                    (home as NSString).appendingPathComponent(suffix),
                    .user(user)
                ))
            }
        }

        for (browser, directory, owner) in directories {
            let (files, errors) = entries(in: directory, withExtension: "json")
            outcome.errors += errors

            for file in files {
                let json: [String: Any]
                do {
                    json = try Self.readJSON(file, maxBytes: 1024 * 1024)
                } catch {
                    outcome.errors.append(scanError(error, path: file))
                    continue
                }

                let name = json["name"] as? String
                    ?? ((file as NSString).lastPathComponent as NSString).deletingPathExtension
                // The executable the browser is allowed to launch.
                let hostPath = json["path"] as? String

                var metadata: [String: PlistValue] = [
                    "Browser": .string(browser),
                    "Type": .string("Native messaging host"),
                ]
                if let description = json["description"] as? String {
                    metadata["Description"] = .string(description)
                }
                if let origins = json["allowed_origins"] as? [String] {
                    metadata["AllowedOrigins"] = .array(origins.map { .string($0) })
                }
                if let extensions = json["allowed_extensions"] as? [String] {
                    metadata["AllowedExtensions"] = .array(extensions.map { .string($0) })
                }

                var reasons = [
                    "\(browser) can launch this executable on request from a web extension",
                ]
                // The bridge itself is normal; password managers and similar need it.
                var level = RiskLevel.low
                if let hostPath, PathStatus.of(hostPath) == .absent {
                    level = .medium
                    reasons.append("Declared host binary is missing: \(hostPath)")
                }

                outcome.items.append(PersistenceItem(
                    category: category,
                    name: "\(browser) native host: \(name)",
                    label: name,
                    configPath: file,
                    executablePath: hostPath,
                    isEnabled: true,
                    runContext: .onDemand,
                    owner: owner,
                    riskLevel: level,
                    riskReasons: reasons,
                    timestamps: PathUtilities.timestamps(for: file),
                    rawMetadata: metadata
                ))
            }
        }

        return outcome
    }

    /// Extensions force-installed by policy.
    ///
    /// `ExtensionInstallForcelist` is how an MDM — or anyone who can install a
    /// configuration profile — silently installs an extension that would otherwise
    /// appear user-installed.
    private func scanForcedExtensionPolicies() -> ScanOutcome {
        var outcome = ScanOutcome()

        let domains = [
            ("Chrome", "/Library/Managed Preferences/com.google.Chrome.plist"),
            ("Chrome", "/Library/Preferences/com.google.Chrome.plist"),
            ("Edge", "/Library/Managed Preferences/com.microsoft.Edge.plist"),
            ("Edge", "/Library/Preferences/com.microsoft.Edge.plist"),
            ("Brave", "/Library/Managed Preferences/com.brave.Browser.plist"),
        ]

        for (browser, path) in domains {
            guard PathStatus.of(path) != .absent else { continue }
            let dict: [String: Any]
            do {
                dict = try PlistParser().parse(at: path)
            } catch {
                outcome.errors.append(scanError(error, path: path))
                continue
            }
            guard let forced = dict["ExtensionInstallForcelist"] as? [String],
                  !forced.isEmpty else { continue }

            for entry in forced {
                // "<extension-id>;<update-url>"
                let parts = entry.components(separatedBy: ";")
                let extensionID = parts.first ?? entry
                outcome.items.append(PersistenceItem(
                    category: category,
                    name: "\(browser) forced extension: \(extensionID)",
                    label: extensionID,
                    configPath: path,
                    isEnabled: true,
                    runContext: .login,
                    owner: .system,
                    riskLevel: .medium,
                    riskReasons: [
                        "Installed by policy and cannot be removed by the user",
                        parts.count > 1 ? "Update URL: \(parts[1])" : "No update URL specified",
                    ],
                    timestamps: PathUtilities.timestamps(for: path),
                    rawMetadata: [
                        "Browser": .string(browser),
                        "Type": .string("Policy-forced extension"),
                        "PolicyDomain": .string(path),
                    ]
                ))
            }
        }

        return outcome
    }

    // MARK: - Reading

    private enum JSONError: Error, LocalizedError {
        case notAnObject
        var errorDescription: String? { "The file is not a JSON object" }
    }

    private static func readJSON(
        _ path: String, maxBytes: Int = SafeRead.defaultMaxBytes
    ) throws -> [String: Any] {
        let data = try SafeRead.data(atPath: path, maxBytes: maxBytes)
        guard let json = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw JSONError.notAnObject
        }
        return json
    }

    /// Subdirectories, with an unreadable parent reported rather than ignored.
    private func subdirectories(of directory: String) -> ([String], [ScanError]) {
        let (contents, errors) = entries(in: directory, includeDirectories: true)
        return (contents.filter(PathUtilities.isDirectory), errors)
    }

    // MARK: - Safari

    private func scanSafari(home: String, owner: ItemOwner) -> ScanOutcome {
        var outcome = ScanOutcome()
        let safari = (home as NSString).appendingPathComponent(Self.safariDirectory)

        // macOS privacy protection guards the whole folder, so ask about the folder
        // itself: that gives one clear error instead of one per file beneath it.
        let (_, accessErrors) = entries(in: safari, includeDirectories: true)
        outcome.errors += accessErrors
        if accessErrors.isEmpty { scanLegacySafariExtensions(safari, owner: owner, into: &outcome) }

        // Safari Web Extensions (macOS 12+) — stored via App Extension mechanism
        // Read the Safari Extensions state plist if available
        var extensionStatePaths = [
            (home as NSString).appendingPathComponent(
                "\(Self.safariContainerStateDirectory)/Extensions.plist"),
        ]
        if accessErrors.isEmpty {
            extensionStatePaths.insert(
                (safari as NSString).appendingPathComponent("AppExtensions/Extensions.plist"), at: 0
            )
        }

        var seenBundleIDs = Set<String>()

        for statePath in extensionStatePaths {
            guard PathStatus.of(statePath) != .absent else { continue }
            let plist: [String: Any]
            do {
                plist = try PlistParser().parse(at: statePath)
            } catch {
                outcome.errors.append(scanError(error, path: statePath))
                continue
            }

            // Extensions.plist has extension bundle IDs as keys
            for (bundleID, value) in plist {
                guard !seenBundleIDs.contains(bundleID) else { continue }
                seenBundleIDs.insert(bundleID)

                let extInfo = value as? [String: Any] ?? [:]
                let enabled = extInfo["Enabled"] as? Bool ?? true
                let addedDate = extInfo["AddedDate"] as? Date

                // Derive a readable name from the bundle ID
                let name = readableName(fromBundleID: bundleID)

                var meta: [String: PlistValue] = [
                    "Browser": .string("Safari"),
                    "Type": .string("Web Extension"),
                    "BundleIdentifier": .string(bundleID),
                ]
                if let added = addedDate {
                    meta["InstalledDate"] = .string(added.formatted())
                }

                let timestamps = PathUtilities.timestamps(for: statePath)

                outcome.items.append(PersistenceItem(
                    category: category,
                    name: "Safari: \(name)",
                    label: bundleID,
                    configPath: statePath,
                    isEnabled: enabled,
                    runContext: .onDemand,
                    owner: owner,
                    timestamps: ItemTimestamps(
                        created: addedDate ?? timestamps.created,
                        modified: timestamps.modified
                    ),
                    rawMetadata: meta
                ))
            }
        }

        return outcome
    }

    private func scanLegacySafariExtensions(
        _ safari: String, owner: ItemOwner, into outcome: inout ScanOutcome
    ) {
        let (files, errors) = entries(
            in: (safari as NSString).appendingPathComponent("Extensions"), includeDirectories: true
        )
        outcome.errors += errors

        // Only actual extensions — a stray file (historically Extensions.plist
        // itself) is not one. `.safariextz` is an archive; the others are bundles.
        for ext in files {
            let filename = (ext as NSString).lastPathComponent as NSString
            guard ["safariextz", "safariextension", "appex"].contains(filename.pathExtension)
            else { continue }

            var meta: [String: PlistValue] = [
                "Browser": .string("Safari"),
                "Type": .string("Legacy Extension"),
            ]
            let infoPlist = ["Contents/Info.plist", "Info.plist"]
                .map { (ext as NSString).appendingPathComponent($0) }
                .first(where: PathUtilities.exists)
            if let infoPlist {
                do {
                    let plist = try PlistParser().parse(at: infoPlist)
                    if let bid = plist["CFBundleIdentifier"] as? String {
                        meta["BundleIdentifier"] = .string(bid)
                    }
                    if let desc = plist["CFBundleDisplayName"] as? String
                        ?? plist["Description"] as? String {
                        meta["Description"] = .string(desc)
                    }
                    if let version = plist["CFBundleShortVersionString"] as? String {
                        meta["Version"] = .string(version)
                    }
                } catch {
                    outcome.errors.append(scanError(error, path: infoPlist))
                }
            }

            outcome.items.append(PersistenceItem(
                category: category,
                name: "Safari: \(filename.deletingPathExtension)",
                label: meta["BundleIdentifier"]?.displayString,
                configPath: ext,
                isEnabled: true,
                runContext: .onDemand,
                owner: owner,
                timestamps: PathUtilities.timestamps(for: ext),
                rawMetadata: meta
            ))
        }
    }

    // MARK: - Chromium-based Browsers

    private struct ChromiumBrowser {
        let name: String
        let basePath: String
    }

    private func scanChromium(_ browser: ChromiumBrowser, owner: ItemOwner) -> ScanOutcome {
        var outcome = ScanOutcome()
        let (profiles, profileErrors) = discoverChromiumProfiles(basePath: browser.basePath)
        outcome.errors += profileErrors

        for (profileName, profilePath) in profiles {
            let extDir = (profilePath as NSString).appendingPathComponent("Extensions")
            let (extensionDirs, listErrors) = subdirectories(of: extDir)
            outcome.errors += listErrors
            guard !extensionDirs.isEmpty else { continue }

            // Load Preferences once per profile for enabled/disabled state.
            var disabledExtIDs = Set<String>()
            do {
                disabledExtIDs = try chromiumDisabledExtensions(profilePath: profilePath)
            } catch {
                // Extensions are still listed, but shown enabled whatever their state.
                outcome.errors.append(scanError(error, path: profilePath + "/Preferences"))
            }

            for extPath in extensionDirs {
                let extID = (extPath as NSString).lastPathComponent
                if extID == "Temp" { continue }

                let timestamps = PathUtilities.timestamps(for: extPath)
                var manifest = ChromiumManifest()
                do {
                    manifest = try readChromiumManifest(extensionPath: extPath)
                } catch {
                    outcome.errors.append(scanError(error, path: extPath))
                }

                let name = manifest.name ?? extID
                let isEnabled = !disabledExtIDs.contains(extID)

                var meta: [String: PlistValue] = [
                    "Browser": .string(browser.name),
                    "ExtensionID": .string(extID),
                ]
                if profiles.count > 1 {
                    meta["Profile"] = .string(profileName)
                }
                if let version = manifest.version {
                    meta["Version"] = .string(version)
                }
                if let desc = manifest.description {
                    meta["Description"] = .string(desc)
                }
                if let manifestVersion = manifest.manifestVersion {
                    meta["ManifestVersion"] = .string("v\(manifestVersion)")
                }
                if !manifest.permissions.isEmpty {
                    meta["Permissions"] = .string(manifest.permissions.joined(separator: ", "))
                }
                if !manifest.hostPermissions.isEmpty {
                    meta["HostPermissions"] = .string(manifest.hostPermissions.joined(separator: ", "))
                }
                if manifest.hasBackground {
                    meta["Background"] = .string("Yes")
                }
                if !manifest.contentScriptMatches.isEmpty {
                    meta["ContentScriptMatches"] = .string(manifest.contentScriptMatches.joined(separator: ", "))
                }

                let profileSuffix = profiles.count > 1 ? " [\(profileName)]" : ""

                outcome.items.append(PersistenceItem(
                    category: category,
                    name: "\(browser.name): \(name)\(profileSuffix)",
                    label: extID,
                    configPath: extPath,
                    isEnabled: isEnabled,
                    runContext: .onDemand,
                    owner: owner,
                    timestamps: timestamps,
                    rawMetadata: meta
                ))
            }
        }

        return outcome
    }

    /// Discover Chromium profile directories (Default, Profile 1, etc.)
    private func discoverChromiumProfiles(
        basePath: String
    ) -> (profiles: [(String, String)], errors: [ScanError]) {
        let (directories, errors) = subdirectories(of: basePath)
        var profiles = directories
            .map { (($0 as NSString).lastPathComponent, $0) }
            .filter { $0.0 == "Default" || $0.0.hasPrefix("Profile ") }
            .sorted { $0.0.localizedStandardCompare($1.0) == .orderedAscending }
        // Opera keeps its default profile in the base directory itself.
        if directories.contains(where: { ($0 as NSString).lastPathComponent == "Extensions" }) {
            profiles.insert(("Default", basePath), at: 0)
        }
        return (profiles, errors)
    }

    /// Read disabled extension IDs from Chromium Preferences JSON.
    private func chromiumDisabledExtensions(profilePath: String) throws -> Set<String> {
        let prefsPath = (profilePath as NSString).appendingPathComponent("Preferences")
        guard PathStatus.of(prefsPath) != .absent else { return [] }
        // Preferences on a well-used profile runs to tens of megabytes.
        let json = try Self.readJSON(prefsPath, maxBytes: 64 * 1024 * 1024)
        guard let extensions = json["extensions"] as? [String: Any],
              let settings = extensions["settings"] as? [String: Any] else {
            return []
        }

        var disabled = Set<String>()
        for (extID, value) in settings {
            if let extInfo = value as? [String: Any],
               let state = extInfo["state"] as? Int,
               state == 0 {
                // state 0 = disabled, 1 = enabled
                disabled.insert(extID)
            }
        }
        return disabled
    }

    /// Parsed Chromium manifest.json data.
    private struct ChromiumManifest {
        var name: String?
        var version: String?
        var description: String?
        var manifestVersion: Int?
        var permissions: [String] = []
        var hostPermissions: [String] = []
        var hasBackground: Bool = false
        var contentScriptMatches: [String] = []
    }

    /// Read and parse manifest.json from a Chromium extension directory.
    private func readChromiumManifest(extensionPath: String) throws -> ChromiumManifest {
        var manifest = ChromiumManifest()

        // Extensions have version subdirectories; pick the latest in a single
        // pass instead of an O(n log n) sort — only the max matters.
        let versionDirs = PathUtilities.listDirectories(in: extensionPath)
        guard let latestVersion = versionDirs.max(by: {
            $0.localizedStandardCompare($1) == .orderedAscending
        }) else { return manifest }

        let manifestPath = (latestVersion as NSString).appendingPathComponent("manifest.json")
        let json = try Self.readJSON(manifestPath)

        let messages = Self.localizedMessages(
            extensionVersionPath: latestVersion, defaultLocale: json["default_locale"] as? String
        )
        manifest.name = (json["name"] as? String).map {
            Self.resolveChromiumText($0, messages: messages)
        }
        manifest.version = json["version"] as? String
        manifest.description = (json["description"] as? String).map {
            Self.resolveChromiumText($0, messages: messages)
        }
        manifest.manifestVersion = json["manifest_version"] as? Int

        // Permissions (Manifest V2 and V3)
        if let perms = json["permissions"] as? [String] {
            manifest.permissions = perms
        }

        // Host permissions (Manifest V3)
        if let hostPerms = json["host_permissions"] as? [String] {
            manifest.hostPermissions = hostPerms
        }

        // Optional permissions
        if let optPerms = json["optional_permissions"] as? [String] {
            manifest.permissions.append(contentsOf: optPerms.map { "\($0) (optional)" })
        }

        // Background scripts/service worker
        if json["background"] != nil {
            manifest.hasBackground = true
        }

        // Content scripts
        if let contentScripts = json["content_scripts"] as? [[String: Any]] {
            for script in contentScripts {
                if let matches = script["matches"] as? [String] {
                    manifest.contentScriptMatches.append(contentsOf: matches)
                }
            }
        }

        return manifest
    }

    /// The `_locales/<default_locale>/messages.json` strings, keyed in lowercase
    /// because message names are case-insensitive. Empty when there are none.
    private static func localizedMessages(
        extensionVersionPath: String, defaultLocale: String?
    ) -> [String: String] {
        // The locale comes from the manifest, so keep it from walking out of the
        // extension folder.
        guard let defaultLocale, !defaultLocale.isEmpty,
              defaultLocale.allSatisfy({ $0.isLetter || $0.isNumber || $0 == "_" || $0 == "-" })
        else { return [:] }
        let path = (extensionVersionPath as NSString)
            .appendingPathComponent("_locales/\(defaultLocale)/messages.json")
        // Only the display name depends on this, so a missing file is not a gap.
        guard let json = try? readJSON(path) else { return [:] }

        var messages: [String: String] = [:]
        for (key, value) in json {
            if let message = (value as? [String: Any])?["message"] as? String {
                messages[key.lowercased()] = message
            }
        }
        return messages
    }

    /// Resolve a `__MSG_key__` placeholder, falling back to a tidied key.
    static func resolveChromiumText(_ text: String, messages: [String: String]) -> String {
        guard text.hasPrefix("__MSG_"), text.hasSuffix("__"), text.count > 8 else { return text }
        let key = String(text.dropFirst(6).dropLast(2))
        if let message = messages[key.lowercased()], !message.isEmpty { return message }
        return key.replacingOccurrences(of: "_", with: " ").localizedCapitalized
    }

    // MARK: - Firefox

    private func scanFirefox(home: String, owner: ItemOwner) -> ScanOutcome {
        var outcome = ScanOutcome()
        let profilesDir = (home as NSString).appendingPathComponent(Self.firefoxProfiles)
        let (profiles, profileErrors) = subdirectories(of: profilesDir)
        outcome.errors += profileErrors

        for profilePath in profiles {
            let profileName = (profilePath as NSString).lastPathComponent

            // Primary source: extensions.json (contains full metadata for all extensions)
            let extensionsJSON = (profilePath as NSString).appendingPathComponent("extensions.json")
            if PathStatus.of(extensionsJSON) != .absent {
                do {
                    outcome.items += try parseFirefoxExtensionsJSON(
                        path: extensionsJSON,
                        profileName: profileName,
                        profilePath: profilePath,
                        multipleProfiles: profiles.count > 1,
                        owner: owner
                    )
                    continue
                } catch {
                    // Report it, then still list what is in the extensions folder.
                    outcome.errors.append(scanError(error, path: extensionsJSON))
                }
            }

            // Fallback: scan the extensions directory for .xpi files
            let extensionsDir = (profilePath as NSString).appendingPathComponent("extensions")
            let (exts, listErrors) = entries(in: extensionsDir)
            outcome.errors += listErrors
            for ext in exts {
                let filename = (ext as NSString).lastPathComponent
                let name = (filename as NSString).deletingPathExtension
                let timestamps = PathUtilities.timestamps(for: ext)

                var meta: [String: PlistValue] = [
                    "Browser": .string("Firefox"),
                ]
                if profiles.count > 1 {
                    meta["Profile"] = .string(profileName)
                }

                let profileSuffix = profiles.count > 1 ? " [\(profileName)]" : ""

                outcome.items.append(PersistenceItem(
                    category: category,
                    name: "Firefox: \(name)\(profileSuffix)",
                    label: name,
                    configPath: ext,
                    isEnabled: true,
                    runContext: .onDemand,
                    owner: owner,
                    timestamps: timestamps,
                    rawMetadata: meta
                ))
            }
        }

        return outcome
    }

    /// Parse Firefox's extensions.json for full extension metadata.
    private func parseFirefoxExtensionsJSON(
        path: String,
        profileName: String,
        profilePath: String,
        multipleProfiles: Bool,
        owner: ItemOwner
    ) throws -> [PersistenceItem] {
        let json = try Self.readJSON(path, maxBytes: 64 * 1024 * 1024)
        guard let addons = json["addons"] as? [[String: Any]] else {
            throw JSONError.notAnObject
        }

        var items: [PersistenceItem] = []

        for addon in addons {
            // Skip built-in system addons and language packs
            let location = addon["location"] as? String ?? ""
            if location == "app-system-defaults" || location == "app-builtin" {
                continue
            }
            let addonType = addon["type"] as? String ?? ""
            if addonType == "locale" || addonType == "dictionary" {
                continue
            }

            let addonID = addon["id"] as? String ?? "unknown"
            let name = firefoxDefaultLocale(addon: addon) ?? addonID
            let version = addon["version"] as? String
            let description = addon["description"] as? String
            let isActive = addon["active"] as? Bool ?? false
            let isUserDisabled = addon["userDisabled"] as? Bool ?? false

            // Install date (milliseconds since epoch)
            var installDate: Date?
            if let installDateMs = addon["installDate"] as? Double {
                installDate = Date(timeIntervalSince1970: installDateMs / 1000)
            }
            var updateDate: Date?
            if let updateDateMs = addon["updateDate"] as? Double {
                updateDate = Date(timeIntervalSince1970: updateDateMs / 1000)
            }

            // Permissions
            var permissions: [String] = []
            if let permsObj = addon["userPermissions"] as? [String: Any] {
                if let perms = permsObj["permissions"] as? [String] {
                    permissions.append(contentsOf: perms)
                }
                if let origins = permsObj["origins"] as? [String] {
                    permissions.append(contentsOf: origins)
                }
            }

            // Extension file path
            let extFile = addon["path"] as? String
                ?? ((profilePath as NSString).appendingPathComponent("extensions/\(addonID).xpi"))

            var meta: [String: PlistValue] = [
                "Browser": .string("Firefox"),
                "AddonID": .string(addonID),
                "Type": .string(addonType),
                "Location": .string(location),
            ]
            if multipleProfiles {
                meta["Profile"] = .string(profileName)
            }
            if let version = version {
                meta["Version"] = .string(version)
            }
            if let desc = description {
                meta["Description"] = .string(desc)
            }
            if !permissions.isEmpty {
                meta["Permissions"] = .string(permissions.joined(separator: ", "))
            }
            if let creator = addon["creator"] as? [String: Any],
               let creatorName = creator["name"] as? String {
                meta["Author"] = .string(creatorName)
            }
            if let homepage = addon["homepageURL"] as? String {
                meta["Homepage"] = .string(homepage)
            }
            if let installDateStr = installDate?.formatted() {
                meta["InstalledDate"] = .string(installDateStr)
            }
            if let updateDateStr = updateDate?.formatted() {
                meta["UpdatedDate"] = .string(updateDateStr)
            }

            let profileSuffix = multipleProfiles ? " [\(profileName)]" : ""

            items.append(PersistenceItem(
                category: category,
                name: "Firefox: \(name)\(profileSuffix)",
                label: addonID,
                configPath: extFile,
                isEnabled: isActive && !isUserDisabled,
                runContext: .onDemand,
                owner: owner,
                timestamps: ItemTimestamps(
                    created: installDate,
                    modified: updateDate
                ),
                rawMetadata: meta
            ))
        }

        return items
    }

    /// Extract the default-locale display name from a Firefox addon entry.
    private func firefoxDefaultLocale(addon: [String: Any]) -> String? {
        // Preferred: defaultLocale.name
        if let defaultLocale = addon["defaultLocale"] as? [String: Any],
           let name = defaultLocale["name"] as? String, !name.isEmpty {
            return name
        }
        // Fallback: top-level name field
        if let name = addon["name"] as? String, !name.isEmpty {
            return name
        }
        return nil
    }

    // MARK: - Helpers

    /// Derive a human-readable name from a bundle ID (best-effort).
    private func readableName(fromBundleID bundleID: String) -> String {
        // e.g. "com.example.MyExtension" -> "MyExtension"
        let components = bundleID.split(separator: ".")
        if let last = components.last {
            // Insert spaces before uppercase letters: "MyExtension" -> "My Extension"
            var result = ""
            for char in last {
                if char.isUppercase && !result.isEmpty && result.last?.isUppercase == false {
                    result.append(" ")
                }
                result.append(char)
            }
            return result
        }
        return bundleID
    }
}
