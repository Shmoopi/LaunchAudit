import Foundation

public struct ReopenAtLoginScanner: PersistenceScanner {
    public let category = PersistenceCategory.reopenAtLogin
    public let requiresPrivilege = false

    private let homes: [ScannedHome]

    public var scanPaths: [String] {
        homes.flatMap { [Self.byHostDirectory($0.home), Self.savedStateDirectory($0.home)] }
    }

    public init() { self.init(homes: PathUtilities.scannableHomeDirectories()) }

    init(homes: [ScannedHome]) { self.homes = homes }

    private static func byHostDirectory(_ home: String) -> String {
        (home as NSString).appendingPathComponent("Library/Preferences/ByHost")
    }

    private static func savedStateDirectory(_ home: String) -> String {
        (home as NSString).appendingPathComponent("Library/Saved Application State")
    }

    public func scan() async throws -> ScanOutcome {
        var outcome = ScanOutcome()
        for (user, home) in homes {
            scanRelaunchList(user: user, home: home, into: &outcome)
            scanSavedState(user: user, home: home, into: &outcome)
        }
        return outcome
    }

    /// `TALAppsToRelaunchAtLogin` in the per-host loginwindow preferences.
    private func scanRelaunchList(user: String, home: String, into outcome: inout ScanOutcome) {
        let (plists, errors) = entries(in: Self.byHostDirectory(home), withExtension: "plist")
        outcome.errors += errors

        for plistPath in plists
        where (plistPath as NSString).lastPathComponent.hasPrefix("com.apple.loginwindow") {
            let dict: [String: Any]
            do {
                dict = try PlistParser().parse(at: plistPath)
            } catch {
                outcome.errors.append(scanError(error, path: plistPath))
                continue
            }

            for app in dict["TALAppsToRelaunchAtLogin"] as? [[String: Any]] ?? [] {
                let path = app["Path"] as? String
                let bundleID = app["BundleID"] as? String

                outcome.items.append(PersistenceItem(
                    category: category,
                    name: ((bundleID ?? path ?? "Unknown") as NSString).lastPathComponent,
                    label: bundleID,
                    configPath: plistPath,
                    executablePath: path,
                    isEnabled: true,
                    runContext: .login,
                    owner: .user(user),
                    rawMetadata: PlistParser().toMetadata(app)
                ))
            }
        }
    }

    private func scanSavedState(user: String, home: String, into outcome: inout ScanOutcome) {
        let (states, errors) = entries(
            in: Self.savedStateDirectory(home), includeDirectories: true
        )
        outcome.errors += errors

        for stateDir in states where PathUtilities.isDirectory(stateDir) {
            // `deletingPathExtension` strips only the trailing extension;
            // `replacingOccurrences` removed every occurrence, corrupting a
            // bundle ID that happened to contain the substring.
            let bundleID = ((stateDir as NSString).lastPathComponent as NSString)
                .deletingPathExtension

            outcome.items.append(PersistenceItem(
                category: category,
                name: bundleID,
                label: bundleID,
                configPath: stateDir,
                isEnabled: true,
                runContext: .login,
                owner: .user(user),
                riskLevel: .informational,
                timestamps: PathUtilities.timestamps(for: stateDir),
                rawMetadata: ["Type": .string("Saved Application State")]
            ))
        }
    }
}
