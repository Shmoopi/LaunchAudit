import Foundation

public struct LoginHookScanner: PersistenceScanner {
    public let category = PersistenceCategory.loginHooks

    /// The hook lives in root's preferences, which only root can read.
    public let requiresPrivilege = true

    /// Login and logout hooks are installed with `sudo defaults write`, so they
    /// land in root's preference domain — not the invoking user's.
    ///
    /// The previous implementation ran `defaults read com.apple.loginwindow
    /// LoginHook` with no domain qualifier, which resolves to
    /// `~/Library/Preferences/com.apple.loginwindow.plist`. Hooks are never there,
    /// so the scanner was a guaranteed false negative on a mechanism it itself
    /// rates high risk.
    static let rootDomain = HelperConstants.rootLoginWindowPreferences
    static let sharedDomain = "/Library/Preferences/com.apple.loginwindow.plist"

    /// Reads a file this process may not. Three outcomes, kept apart: data, nil when
    /// the file does not exist (no hooks), and a thrown error when nobody could
    /// look, which must not pass for "no hooks".
    typealias PrivilegedRead = @Sendable (_ path: String) async throws -> Data?

    private let domains: [String]
    private let privilegedRead: PrivilegedRead

    public var scanPaths: [String] { domains }

    public init() { self.init(privilegedRead: Self.readThroughHelper) }

    init(
        domains: [String] = [Self.rootDomain, Self.sharedDomain],
        privilegedRead: @escaping PrivilegedRead
    ) {
        self.domains = domains
        self.privilegedRead = privilegedRead
    }

    /// The helper hands out root's domain only; the shared one is world-readable.
    private static let readThroughHelper: PrivilegedRead = { path in
        guard path == rootDomain else {
            throw SafeRead.Failure.cannotOpen(path: path, errno: EACCES)
        }
        return try await PrivilegedCommand.readRootLoginWindowPreferences().data
    }

    public func scan() async throws -> ScanOutcome {
        var outcome = ScanOutcome()

        for domain in domains {
            let dict: [String: Any]
            do {
                // nil means the file is known not to exist, which is clean.
                guard let data = try await read(domain) else { continue }
                dict = try PlistParser().parse(data: data)
            } catch {
                outcome.errors.append(coverageError(error, domain: domain))
                continue
            }

            for hookType in ["LoginHook", "LogoutHook"] {
                guard let path = (dict[hookType] as? String)?
                    .trimmingCharacters(in: .whitespacesAndNewlines),
                      !path.isEmpty else { continue }

                // A hook is a script invoked by loginwindow; both fire on an
                // event, so neither is `.manual`.
                let context: RunContext = hookType == "LoginHook" ? .login : .triggered

                outcome.items.append(PersistenceItem(
                    category: category,
                    name: "\(hookType): \((path as NSString).lastPathComponent)",
                    label: hookType,
                    configPath: domain,
                    executablePath: path,
                    isEnabled: true,
                    runContext: context,
                    owner: .system,
                    riskLevel: .high,
                    riskReasons: [
                        "\(hookType) is a deprecated mechanism that still executes as root",
                        "Script: \(path)",
                    ],
                    timestamps: PathUtilities.timestamps(for: path),
                    rawMetadata: [
                        "HookType": .string(hookType),
                        "ScriptPath": .string(path),
                        "Domain": .string(domain),
                    ]
                ))
            }
        }

        return outcome
    }

    /// Contents of a preference file, or nil when it does not exist.
    private func read(_ path: String) async throws -> Data? {
        do {
            return try SafeRead.data(atPath: path)
        } catch let failure as SafeRead.Failure {
            if case .cannotOpen(_, let code) = failure, code == ENOENT { return nil }
            guard failure.isPermissionDenied, !PathUtilities.isRoot else { throw failure }
            return try await privilegedRead(path)
        }
    }

    /// Each unreadable domain is its own gap. Reading `/Library/Preferences` used
    /// to silence the error for root's domain, which is where hooks actually live.
    private func coverageError(_ error: Error, domain: String) -> ScanError {
        // Each domain is one file, so a malformed one hides whatever it configures.
        guard ScanErrorFactory.losesCoverage(error) else {
            return scanError(error, path: domain, lostCoverage: true)
        }
        return ScanErrorFactory.needsPrivilege(
            "Login and logout hooks could not be checked",
            error: error, category: category, path: domain
        )
    }
}
