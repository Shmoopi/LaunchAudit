import Foundation
import ServiceManagement

/// Manages the connection to the privileged XPC helper, and exposes the
/// privileged operations as `async` calls.
///
/// The helper used to be registered — asking the user to approve a **root**
/// background daemon — and then never contacted: `getHelper()` had zero call sites
/// anywhere in the project. Privileged scanners instead checked `getuid() == 0`,
/// which is never true in the GUI, so Background Task Management and Configuration
/// Profiles always came back empty while the in-app banner promised the opposite.
/// The wrappers below are what close that gap.
public actor PrivilegeBroker {
    public static let shared = PrivilegeBroker()

    private var connection: NSXPCConnection?

    private init() {}

    // MARK: - Registration

    /// Install the privileged helper if not already installed.
    ///
    /// Returns the status *after* the attempt. `register()` on a fresh install
    /// leaves the daemon in `.requiresApproval`, so the caller has to re-read the
    /// status rather than assume success — otherwise a first-run user is recorded as
    /// `.enabled` while the daemon sits unapproved, and the banner explaining what to
    /// do never appears.
    @discardableResult
    public func installHelperIfNeeded() async throws -> SMAppService.Status {
        let service = SMAppService.daemon(plistName: HelperConstants.daemonPlistName)

        switch service.status {
        case .notRegistered, .notFound:
            try service.register()
        case .enabled:
            return .enabled
        case .requiresApproval:
            throw PrivilegeBrokerError.requiresApproval
        @unknown default:
            break
        }

        // Re-read: registration does not imply approval.
        let status = service.status
        if status == .requiresApproval {
            throw PrivilegeBrokerError.requiresApproval
        }
        return status
    }

    /// Current helper status, without attempting registration.
    public func currentStatus() -> SMAppService.Status {
        SMAppService.daemon(plistName: HelperConstants.daemonPlistName).status
    }

    /// Remove the privileged helper: disconnect, stop the daemon and withdraw its
    /// registration. Returns the resulting status, `.notRegistered` on success.
    ///
    /// Approval is withdrawn too, so installing it again prompts again. Note that
    /// `installHelperIfNeeded()` registers it again, so a caller that scans after
    /// this must remember that the user asked for removal.
    @discardableResult
    public func unregisterHelper() async throws -> SMAppService.Status {
        disconnect()
        let service = SMAppService.daemon(plistName: HelperConstants.daemonPlistName)
        switch service.status {
        case .notRegistered, .notFound:
            break
        default:
            try await service.unregister()
        }
        return service.status
    }

    // MARK: - Connection

    /// Get a proxy to the helper service.
    private func proxy() throws -> LaunchAuditHelperProtocol {
        let conn: NSXPCConnection
        if let existing = connection {
            conn = existing
        } else {
            // Authenticate the helper as strictly as it authenticates us. What it
            // returns ends up in a security report, so it matters who is answering.
            // Without a team identifier there is nothing to check against, and the
            // helper would refuse such a build anyway.
            guard let requirement = HelperTrust.requirement(
                forPeer: HelperConstants.helperBundleID
            ) else {
                throw PrivilegeBrokerError.operationFailed(
                    "this build has no developer signature, so it cannot use the helper"
                )
            }
            let new = NSXPCConnection(
                machServiceName: HelperConstants.machServiceName, options: .privileged
            )
            new.setCodeSigningRequirement(requirement)
            new.remoteObjectInterface = NSXPCInterface(with: LaunchAuditHelperProtocol.self)

            // Drop the cached connection when it dies, so the next call reconnects.
            // Previously the connection was cached forever with no invalidation
            // handler, so once the helper exited every later call failed silently
            // against a dead proxy.
            // Identified, so that a late callback from an old connection cannot
            // discard the one that replaced it.
            let id = ObjectIdentifier(new)
            let clear: @Sendable () -> Void = { [weak self] in
                Task { await self?.clearConnection(id) }
            }
            new.invalidationHandler = clear

            new.resume()
            connection = new
            conn = new
        }

        // `remoteObjectProxyWithErrorHandler`, not the plain proxy.
        //
        // With the plain proxy, a message sent to a helper that is not installed —
        // or that refuses the connection because the client fails the code
        // requirement — fails with no observer at all, so the reply block never
        // runs and the continuation waiting on it hangs forever. That deadlocked
        // the whole scan on any machine without an approved helper.
        //
        // `as?`, not `as!`: a force cast crashed the app when the proxy could not
        // be created.
        let handler = ProxyErrorHandler()
        let proxy = conn.remoteObjectProxyWithErrorHandler { error in
            handler.fail(error)
        }
        guard let remote = proxy as? LaunchAuditHelperProtocol else {
            throw PrivilegeBrokerError.connectionFailed
        }
        currentErrorHandler = handler
        return remote
    }

    /// Receives XPC transport failures for the in-flight call.
    private var currentErrorHandler: ProxyErrorHandler?

    private final class ProxyErrorHandler: @unchecked Sendable {
        private let lock = NSLock()
        private var onFailure: (@Sendable (Error) -> Void)?

        func setHandler(_ handler: @escaping @Sendable (Error) -> Void) {
            lock.lock(); defer { lock.unlock() }
            onFailure = handler
        }

        func fail(_ error: Error) {
            lock.lock()
            let handler = onFailure
            onFailure = nil
            lock.unlock()
            handler?(error)
        }

        func clear() {
            lock.lock(); defer { lock.unlock() }
            onFailure = nil
        }
    }

    private func clearConnection(_ id: ObjectIdentifier) {
        if let connection, ObjectIdentifier(connection) == id { self.connection = nil }
    }

    /// Disconnect from the helper. The helper exits 30 seconds after its last
    /// connection closes, so this is what lets it stop while the app stays open.
    /// `ScanCoordinator` calls it when a scan ends.
    public func disconnect() {
        connection?.invalidate()
        connection = nil
    }

    // MARK: - Privileged operations

    /// Run `sfltool dumpbtm` as root.
    public func dumpBTM() async throws -> String {
        try await withText { helper, completion in
            helper.dumpBTM(reply: completion)
        }
    }

    /// Run `profiles list -output stdout-xml` as root.
    public func listConfigurationProfiles() async throws -> String {
        try await withText { helper, completion in
            helper.listConfigurationProfiles(reply: completion)
        }
    }

    /// Contents of a file on the helper's allowlist, or `nil` if it does not exist.
    public func readFile(atPath path: String) async throws -> Data? {
        try await call { helper, resume in
            helper.readFileContents(atPath: path) { data, errorMessage in
                if let errorMessage, data == nil {
                    resume(.failure(PrivilegeBrokerError.operationFailed(errorMessage)))
                } else {
                    resume(.success(data))
                }
            }
        }
    }

    /// Names of the accounts that have a crontab.
    public func listCrontabs() async throws -> [String] {
        try await call { helper, resume in
            helper.listCrontabs { names, errorMessage in
                if let names {
                    resume(.success(names))
                } else {
                    resume(.failure(PrivilegeBrokerError.operationFailed(
                        errorMessage ?? "helper returned no data"
                    )))
                }
            }
        }
    }

    /// Bridge a `(String?, String?) -> Void` helper callback to `async throws`.
    private func withText(
        _ body: @escaping (LaunchAuditHelperProtocol, @escaping (String?, String?) -> Void) -> Void
    ) async throws -> String {
        try await call { helper, resume in
            body(helper) { output, errorMessage in
                if let output, !output.isEmpty {
                    resume(.success(output))
                } else {
                    resume(.failure(PrivilegeBrokerError.operationFailed(
                        errorMessage ?? "helper returned no output"
                    )))
                }
            }
        }
    }

    /// Invoke a helper method and bridge its reply block to `async throws`.
    ///
    /// Three things must all resume exactly one continuation: the reply block, an
    /// XPC transport failure, and a timeout. Without the last two, a helper that is
    /// missing, refuses the connection, or simply never answers would leave the
    /// caller — and with it the whole scan — waiting forever.
    private func call<T: Sendable>(
        timeout: TimeInterval = 25,
        _ body: @escaping (LaunchAuditHelperProtocol, @escaping @Sendable (Result<T, Error>) -> Void) -> Void
    ) async throws -> T {
        let helper = try proxy()
        let handler = currentErrorHandler

        let once = ContinuationGuard<T>()
        return try await withTaskCancellationHandler {
        try await withCheckedThrowingContinuation { continuation in
            once.install(continuation)
            let resume: @Sendable (Result<T, Error>) -> Void = { result in
                if once.resume(with: result) { handler?.clear() }
            }

            handler?.setHandler { error in
                resume(.failure(PrivilegeBrokerError.operationFailed(
                    "helper connection failed: \(error.localizedDescription)"
                )))
            }

            // Cancelled as soon as there is an answer. Left alone, every call kept
            // a task asleep for the full timeout.
            once.setTimeout(Task {
                do {
                    try await Task.sleep(nanoseconds: UInt64(timeout * 1_000_000_000))
                } catch { return }
                resume(.failure(PrivilegeBrokerError.operationFailed(
                    "helper did not respond within \(Int(timeout))s"
                )))
            })

            body(helper, resume)
        }
        } onCancel: {
            once.resume(with: .failure(CancellationError()))
        }
    }
}

/// Resumes a checked continuation exactly once, whichever of the reply, the
/// timeout, a transport failure or cancellation comes first. Cancellation can
/// arrive before the continuation exists, so an early result is kept for it.
final class ContinuationGuard<T: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<T, Error>?
    private var result: Result<T, Error>?
    private var timeout: Task<Void, Never>?

    func install(_ continuation: CheckedContinuation<T, Error>) {
        lock.lock()
        let early = result
        if early == nil { self.continuation = continuation }
        lock.unlock()
        if let early { continuation.resume(with: early) }
    }

    /// Adopt a timeout task, cancelling it at once if there is already a result.
    func setTimeout(_ task: Task<Void, Never>) {
        lock.lock()
        let isDone = result != nil
        if !isDone { timeout = task }
        lock.unlock()
        if isDone { task.cancel() }
    }

    /// Returns true for the call that decided the outcome.
    @discardableResult
    func resume(with newResult: Result<T, Error>) -> Bool {
        lock.lock()
        guard result == nil else {
            lock.unlock()
            return false
        }
        result = newResult
        let waiting = continuation
        continuation = nil
        let sleeper = timeout
        timeout = nil
        lock.unlock()
        sleeper?.cancel()
        waiting?.resume(with: newResult)
        return true
    }
}

public enum PrivilegeBrokerError: Error, LocalizedError {
    case requiresApproval
    case connectionFailed
    case operationFailed(String)

    public var errorDescription: String? {
        switch self {
        case .requiresApproval:
            return "The LaunchAudit helper needs approval in System Settings → "
                + "General → Login Items & Extensions"
        case .connectionFailed:
            return "Could not connect to the privileged helper"
        case .operationFailed(let message):
            return message
        }
    }
}

/// Runs a privileged command, preferring whatever route is actually available.
///
/// Scanners call this instead of testing `getuid() == 0` themselves, so a GUI run
/// with an approved helper gets the same coverage a `sudo` run does.
public enum PrivilegedCommand {

    public enum Route: Sendable {
        /// The process is already root; run the tool directly.
        case direct
        /// Ask the root helper.
        case helper
    }

    /// Run `sfltool dumpbtm`, directly when root and via the helper otherwise.
    public static func dumpBTM() async throws -> (output: String, route: Route) {
        if PathUtilities.isRoot {
            let output = try await ProcessRunner.shared.run(
                "/usr/bin/sfltool", arguments: ["dumpbtm"], timeout: 20
            )
            return (output, .direct)
        }
        return (try await PrivilegeBroker.shared.dumpBTM(), .helper)
    }

    /// Run `profiles list`, directly when root and via the helper otherwise.
    public static func listConfigurationProfiles() async throws -> (output: String, route: Route) {
        if PathUtilities.isRoot {
            let output = try await ProcessRunner.shared.run(
                "/usr/bin/profiles",
                arguments: ["list", "-output", "stdout-xml"],
                timeout: 20
            )
            return (output, .direct)
        }
        return (try await PrivilegeBroker.shared.listConfigurationProfiles(), .helper)
    }

    /// Root's `com.apple.loginwindow` preferences, where login and logout hooks are
    /// configured. `data` is `nil` when the file does not exist, meaning no hooks.
    public static func readRootLoginWindowPreferences() async throws -> (data: Data?, route: Route) {
        try await readFile(HelperConstants.rootLoginWindowPreferences)
    }

    /// Accounts that have a crontab. Unlike `crontab -l`, not limited to the
    /// invoking user.
    public static func listCrontabUsers() async throws -> (users: [String], route: Route) {
        guard PathUtilities.isRoot else {
            return (try await PrivilegeBroker.shared.listCrontabs(), .helper)
        }
        let directory = HelperConstants.crontabDirectory
        guard PathUtilities.exists(directory) else { return ([], .direct) }
        return (try SafeRead.directoryEntries(atPath: directory) {
            HelperConstants.normalize($0) == directory
        }, .direct)
    }

    /// One account's crontab, or `nil` if it has none. `user` is a name returned by
    /// `listCrontabUsers()`.
    public static func readCrontab(user: String) async throws -> (text: String?, route: Route) {
        guard !user.isEmpty, !user.hasPrefix("."), !user.contains("/") else {
            throw PrivilegeBrokerError.operationFailed("invalid account name")
        }
        let (data, route) = try await readFile(HelperConstants.crontabDirectory + "/" + user)
        return (data.map { String(decoding: $0, as: UTF8.self) }, route)
    }

    private static func readFile(_ path: String) async throws -> (data: Data?, route: Route) {
        guard PathUtilities.isRoot else {
            return (try await PrivilegeBroker.shared.readFile(atPath: path), .helper)
        }
        do {
            return (try SafeRead.data(atPath: path), .direct)
        } catch SafeRead.Failure.cannotOpen(_, errno: ENOENT) {
            return (nil, .direct)
        }
    }
}
