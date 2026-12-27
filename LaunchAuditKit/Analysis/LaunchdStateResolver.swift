import Foundation

/// The launchd domain a job is loaded into, which decides where its
/// enable/disable override is recorded.
///
/// This is not the same as who owns the plist: an agent in `/Library/LaunchAgents`
/// is installed system-wide but runs in, and is disabled for, each user's session.
public enum LaunchdDomain: Hashable, Sendable {
    /// LaunchDaemons. Overrides live in `disabled.plist`.
    case system
    /// An agent in one user's `~/Library/LaunchAgents`.
    case user(String)
    /// An agent in `/Library/LaunchAgents` or `/System/Library/LaunchAgents`,
    /// loaded for every user who logs in.
    case everyUser

    /// The domain launchd uses for a job found in a given scanner category.
    public init(category: PersistenceCategory, owner: ItemOwner) {
        switch (category, owner) {
        case (_, .user(let name)): self = .user(name)
        case (.launchAgents, .system): self = .everyUser
        case (_, .system): self = .system
        }
    }
}

/// Resolves whether launchd will actually run a job.
///
/// The `Disabled` key inside a launchd plist has not been authoritative since
/// OS X 10.10. launchd keeps enable/disable state in an override database, and
/// `launchctl enable` / `disable` write there without touching the plist. Reading
/// the plist key alone is wrong in both directions:
///
/// - **Evasion.** Ship a plist with `Disabled = true` so an auditor reports the
///   job as inert, then `launchctl enable` it. It runs; the plist still says
///   disabled.
/// - **Noise.** Jobs the user deliberately disabled are reported as enabled.
///
/// The database is `/var/db/com.apple.xpc.launchd`: `disabled.plist` for the
/// system domain and `disabled.<uid>.plist` for each user. Only root can write
/// these files, but they are world-readable on current macOS, so an unprivileged
/// scan gets real answers too. Should a file be unreadable, the plist key is used
/// and `hasAuthoritativeState` says so. A disagreement between the two is
/// surfaced as a finding, because that is exactly the evasion signal.
public final class LaunchdStateResolver: @unchecked Sendable {

    public static let shared = LaunchdStateResolver()

    /// An account whose sessions the scan covers.
    struct Account: Equatable, Sendable {
        let name: String
        let uid: uid_t
    }

    private struct Overrides {
        var values: [String: Bool] = [:]
        /// False when the file exists but could not be read.
        var isReadable = true
    }

    private let lock = NSLock()
    private var loaded = false
    private var system = Overrides()
    private var users: [String: Overrides] = [:]

    private let databaseDirectory: String
    private let accounts: @Sendable () -> [Account]

    public convenience init() {
        self.init(databaseDirectory: "/var/db/com.apple.xpc.launchd",
                  accounts: Self.scannedAccounts)
    }

    init(databaseDirectory: String, accounts: @escaping @Sendable () -> [Account]) {
        self.databaseDirectory = databaseDirectory
        self.accounts = accounts
    }

    public struct State: Sendable {
        public let isEnabled: Bool
        /// Set when the override database contradicts the plist.
        public let note: String?
    }

    /// Discard what was read, so the next query sees launchd's current state.
    /// Called at the start of each scan; the shared instance outlives them all.
    public func reload() {
        lock.lock()
        loaded = false
        lock.unlock()
    }

    /// Whether launchd will run this job.
    public func isEnabled(
        label: String?,
        plistDisabledKey: Bool,
        domain: LaunchdDomain
    ) -> State {
        let plistSaysEnabled = !plistDisabledKey
        let fallback = State(isEnabled: plistSaysEnabled, note: nil)
        guard let label else { return fallback }

        let (system, users) = snapshot()

        switch domain {
        case .system:
            return Self.state(label: label, plistSaysEnabled: plistSaysEnabled, in: system)

        case .user(let name):
            guard let overrides = users[name] else { return fallback }
            return Self.state(label: label, plistSaysEnabled: plistSaysEnabled, in: overrides)

        case .everyUser:
            let states = users.sorted { $0.key < $1.key }.map {
                (user: $0.key, state: Self.state(
                    label: label, plistSaysEnabled: plistSaysEnabled, in: $0.value
                ))
            }
            guard let first = states.first else { return fallback }
            let enabled = states.filter { $0.state.isEnabled }
            // Same answer for everyone.
            if enabled.isEmpty || enabled.count == states.count { return first.state }
            let disabledFor = states.filter { !$0.state.isEnabled }.map(\.user)
            return State(
                isEnabled: true,
                note: "Disabled for \(disabledFor.joined(separator: ", ")) but still runs for "
                    + enabled.map(\.user).joined(separator: ", ")
            )
        }
    }

    private static func state(
        label: String, plistSaysEnabled: Bool, in overrides: Overrides
    ) -> State {
        guard overrides.isReadable, let isDisabled = overrides.values[label] else {
            // No override recorded: the plist key is what launchd used.
            return State(isEnabled: plistSaysEnabled, note: nil)
        }
        let isEnabled = !isDisabled
        guard isEnabled != plistSaysEnabled else { return State(isEnabled: isEnabled, note: nil) }

        // Disagreement. The override wins, and the mismatch is worth reporting.
        return State(isEnabled: isEnabled, note: isEnabled
            ? "Plist is marked Disabled but launchd has it enabled — the file "
                + "understates what will run"
            : "Enabled in its plist but disabled via launchctl override")
    }

    /// True when the override database could be read, so `isEnabled` reflects
    /// launchd's real state rather than the plist key.
    public var hasAuthoritativeState: Bool {
        let (system, users) = snapshot()
        return system.isReadable && users.values.allSatisfy(\.isReadable)
    }

    private func snapshot() -> (Overrides, [String: Overrides]) {
        lock.lock()
        defer { lock.unlock() }
        if !loaded {
            system = read("disabled.plist", isRequired: true)
            users = Dictionary(
                accounts().map { ($0.name, read("disabled.\($0.uid).plist", isRequired: false)) },
                uniquingKeysWith: { first, _ in first }
            )
            loaded = true
        }
        return (system, users)
    }

    /// A user's file is created the first time something is overridden, so its
    /// absence means "no overrides" rather than "unknown".
    private func read(_ name: String, isRequired: Bool) -> Overrides {
        let path = (databaseDirectory as NSString).appendingPathComponent(name)
        if let dict = try? PlistParser().parse(at: path) {
            return Overrides(values: dict.compactMapValues { $0 as? Bool })
        }
        return Overrides(isReadable: !isRequired && !PathUtilities.exists(path)
            && PathUtilities.isDirectory(databaseDirectory))
    }

    /// The same accounts whose home directories are scanned: the invoking user, or
    /// every real account when running as root.
    private static let scannedAccounts: @Sendable () -> [Account] = {
        PathUtilities.scannableHomeDirectories().compactMap { entry in
            guard let record = getpwnam(entry.user) else { return nil }
            return Account(name: entry.user, uid: record.pointee.pw_uid)
        }
    }
}
