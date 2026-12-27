import Foundation
import os

private let log = Logger(subsystem: HelperConstants.helperBundleID, category: "xpc")

/// NSXPCListener delegate that authenticates incoming connections.
///
/// # What this protects, and what it does not
///
/// This helper runs as **root** and publishes a Mach service in the system
/// bootstrap namespace, so any non-sandboxed local process can look it up and
/// connect. The listener accepts only a peer that is LaunchAudit itself, signed by
/// the team that signed this helper. Another program cannot open a connection,
/// and so cannot call these methods with arguments of its choosing.
///
/// It does **not** make the information private to LaunchAudit's user. The app is
/// also a command-line tool: once an administrator has approved this helper, any
/// local process can run `launchaudit scan` and read the result, including the
/// Background Task Management database, configuration profiles, crontabs and login
/// hooks, which otherwise require root. LaunchAudit is the caller the requirement
/// checks for, whoever started it. Approving the helper is therefore a decision to
/// let every local account *read* those listings.
///
/// The boundary that matters is what the helper can do at all: run two fixed,
/// read-only Apple commands, and read the few files `HelperConstants` names. It
/// accepts no command, writes nothing, and returns nothing else.
///
/// `SMAuthorizedClients` in Info.plist plays no part. It is an `SMJobBless` key;
/// the helper is registered with `SMAppService.daemon(plistName:)`, which does not
/// read it. The listener delegate is the only control that exists.
final class HelperDelegate: NSObject, NSXPCListenerDelegate, @unchecked Sendable {

    /// Serial queue guarding the idle-exit timer.
    private let queue = DispatchQueue(label: "\(HelperConstants.helperBundleID).delegate")
    private var activeConnections = 0
    private var idleTimer: DispatchSourceTimer?

    /// The helper exits after this long with no connections.
    ///
    /// Without it the daemon stayed resident until reboot, while the in-app banner
    /// told users it "only runs while LaunchAudit is open". launchd will start it
    /// again on demand, so exiting costs nothing.
    private let idleTimeout: TimeInterval = 30

    override init() {
        super.init()
        queue.async { [weak self] in self?.scheduleIdleExit() }
    }

    func listener(
        _ listener: NSXPCListener,
        shouldAcceptNewConnection newConnection: NSXPCConnection
    ) -> Bool {
        guard let requirement = Self.clientRequirement else {
            // Fail closed. If the helper cannot establish its own signing identity
            // it cannot describe a trustworthy client either, so it refuses
            // everything rather than accepting anyone.
            log.error("Refusing connection: helper has no usable code-signing identity")
            return false
        }

        // Kernel-enforced and race-free (macOS 13+): the connection is invalidated
        // if the peer does not satisfy the requirement, and the check is performed
        // against the peer's audit token rather than its PID. Never compare
        // `processIdentifier` directly — PIDs are reusable, so a PID check is a
        // time-of-check/time-of-use bug by construction.
        newConnection.setCodeSigningRequirement(requirement)

        newConnection.exportedInterface = NSXPCInterface(with: LaunchAuditHelperProtocol.self)
        newConnection.exportedObject = HelperService()

        queue.async { [weak self] in
            guard let self else { return }
            self.activeConnections += 1
            self.idleTimer?.cancel()
            self.idleTimer = nil
        }

        // Invalidation only. It happens exactly once per connection, including when
        // the peer exits or fails the code requirement. An interruption can precede
        // it, so counting both took the total to zero with another client still
        // connected, and the idle timer then exited underneath that client.
        newConnection.invalidationHandler = { [weak self] in
            guard let self else { return }
            self.queue.async {
                self.activeConnections = max(0, self.activeConnections - 1)
                if self.activeConnections == 0 { self.scheduleIdleExit() }
            }
        }
        newConnection.resume()
        return true
    }

    /// Exit once nothing has been connected for `idleTimeout`.
    private func scheduleIdleExit() {
        idleTimer?.cancel()
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + idleTimeout)
        timer.setEventHandler { [weak self] in
            guard let self, self.activeConnections == 0 else { return }
            log.info("Exiting after idle timeout")
            exit(0)
        }
        idleTimer = timer
        timer.resume()
    }

    /// The code requirement a client must satisfy: the LaunchAudit app, signed by
    /// the same team that signed this helper, with a Developer ID in release builds.
    static let clientRequirement: String? =
        HelperTrust.requirement(forPeer: HelperConstants.appBundleID)
}

/// Implementation of the XPC helper service.
final class HelperService: NSObject, LaunchAuditHelperProtocol {

    /// Serializes subprocess work so a burst of requests cannot fork an unbounded
    /// number of root processes.
    private static let gate = SerialCommandGate()

    func dumpBTM(reply: @escaping (String?, String?) -> Void) {
        runCommand("/usr/bin/sfltool", arguments: ["dumpbtm"], timeout: 20, reply: reply)
    }

    func listConfigurationProfiles(reply: @escaping (String?, String?) -> Void) {
        runCommand("/usr/bin/profiles", arguments: ["list", "-output", "stdout-xml"],
                   timeout: 20, reply: reply)
    }

    func listCrontabs(reply: @escaping ([String]?, String?) -> Void) {
        let directory = HelperConstants.crontabDirectory
        do {
            reply(try SafeRead.directoryEntries(atPath: directory) {
                HelperConstants.normalize($0) == directory
            }, nil)
        } catch SafeRead.Failure.cannotOpen(_, errno: ENOENT) {
            reply([], nil)
        } catch {
            reply(nil, error.localizedDescription)
        }
    }

    func readFileContents(atPath path: String, reply: @escaping (Data?, String?) -> Void) {
        guard HelperConstants.isPathAllowed(path) else {
            reply(nil, "Path not in allowlist: \(path)")
            return
        }

        do {
            // Validated again on the open descriptor: the check above could be
            // overtaken by someone swapping the file before it is opened.
            let data = try SafeRead.data(atPath: HelperConstants.normalize(path)) {
                HelperConstants.isListed(
                    HelperConstants.normalize($0),
                    files: HelperConstants.allowedFiles,
                    directories: HelperConstants.allowedDirectories
                )
            }
            reply(data, nil)
        } catch SafeRead.Failure.cannotOpen(_, errno: ENOENT) {
            reply(nil, nil)
        } catch {
            reply(nil, error.localizedDescription)
        }
    }

    // MARK: - Private

    /// Run a command and reply with its stdout.
    ///
    /// Delegates to the shared `ProcessRunner` instead of re-implementing process
    /// handling. The previous local implementation called `waitUntilExit()` and
    /// *then* `readDataToEndOfFile()`, which is the classic pipe deadlock: once the
    /// child fills the ~64KB pipe buffer it blocks on write while the parent blocks
    /// in wait, and the reply block is never invoked. `sfltool
    /// dumpbtm` exceeds 64KB on a normal Mac, and there was no timeout —
    /// so a single call could wedge the root daemon until reboot. `ProcessRunner` also
    /// follows an ignored SIGTERM with SIGKILL.
    private func runCommand(
        _ executable: String,
        arguments: [String],
        timeout: TimeInterval,
        reply: @escaping (String?, String?) -> Void
    ) {
        // The reply block must fire exactly once on every path.
        let replied = ReplyGuard()

        Task {
            do {
                let output = try await Self.gate.run {
                    try await ProcessRunner.shared.run(
                        executable, arguments: arguments, timeout: timeout
                    )
                }
                if replied.claim() { reply(output, nil) }
            } catch {
                if replied.claim() { reply(nil, error.localizedDescription) }
            }
        }
    }
}

/// One-shot guard so a reply block cannot be invoked twice (which raises) or
/// dropped (which leaks the client's continuation).
private final class ReplyGuard: @unchecked Sendable {
    private let lock = NSLock()
    private var used = false

    func claim() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard !used else { return false }
        used = true
        return true
    }
}
