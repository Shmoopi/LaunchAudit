import Foundation
import Darwin

public struct FilelessProcessScanner: PersistenceScanner {
    public let category = PersistenceCategory.filelessProcesses
    /// Both `proc_pidpath` and `/bin/ps -axo` answer for every user's processes
    /// without privileges. Marking the whole scanner privileged meant an
    /// unprivileged headless scan skipped the tool's highest-severity detector
    /// entirely.
    public let requiresPrivilege = false

    /// Enumerates running processes rather than a fixed set of paths.
    public var scanPaths: [String] { [] }

    public init() {}

    // MARK: - Model

    /// One row of `ps -axo pid=,user=,comm=`.
    struct ProcessRow: Equatable, Sendable {
        let pid: Int32
        let user: String
        let command: String
    }

    /// What the kernel says about a process's executable.
    enum KernelPath: Equatable, Sendable {
        case path(String)
        /// `proc_pidpath` failed. ENOENT means the executable's vnode has no name
        /// any more: it was deleted while the process kept running.
        case failed(errno: Int32)
    }

    enum Verdict: Equatable, Sendable {
        case backed
        /// Nothing is at the path the process was started from.
        case missing
        /// The running image was deleted, and a different file has taken its place.
        case replaced
    }

    // MARK: - Scan

    public func scan() async throws -> ScanOutcome {
        let pids = Self.allPIDs()
        // `ps` supplies the owner and the name the process was started under,
        // which the kernel no longer has once the file is gone.
        let psOutput = await ProcessRunner.shared.tryRun(
            "/bin/ps", arguments: ["-axo", "pid=,user=,comm="]
        )
        let rows = Self.parseProcessList(psOutput ?? "")

        guard !pids.isEmpty || !rows.isEmpty else {
            return ScanOutcome(errors: [ScanError(
                category: category,
                message: "Could not enumerate running processes",
                isPermissionDenied: false,
                lostCoverage: true
            )])
        }

        let byPID = Dictionary(rows.map { ($0.pid, $0) }, uniquingKeysWith: { first, _ in first })
        let selfPID = ProcessInfo.processInfo.processIdentifier
        var items: [PersistenceItem] = []
        // Several instances of one deleted binary are one finding.
        var seenCommands = Set<String>()

        for pid in Set(pids).union(byPID.keys).sorted() where pid > 0 && pid != selfPID {
            let row = byPID[pid]
            let command = row?.command ?? ""
            let verdict = Self.verdict(
                kernelPath: Self.kernelPath(forPID: pid),
                command: command,
                lstatErrno: Self.lstatErrno
            )
            guard verdict != .backed else { continue }

            let identity = command.isEmpty
                ? "pid \(pid)" : "\(row?.user ?? "")\u{1F}\(command)\u{1F}\(verdict)"
            guard seenCommands.insert(identity).inserted else { continue }
            items.append(makeItem(pid: pid, user: row?.user, command: command, verdict: verdict))
        }

        guard psOutput != nil else {
            // The kernel still named most executables, but not whose they are, nor
            // the original path of one that was deleted.
            return ScanOutcome(items: items, errors: [ScanError(
                category: category,
                message: "`ps` gave no answer, so running processes were only partly checked",
                isPermissionDenied: false,
                lostCoverage: true
            )])
        }
        return ScanOutcome(items: items)
    }

    /// Decide whether a process still has its binary.
    ///
    /// - Parameter lstatErrno: `lstat` on a path; 0 on success, else the errno.
    static func verdict(
        kernelPath: KernelPath,
        command: String,
        lstatErrno: (String) -> Int32
    ) -> Verdict {
        switch kernelPath {
        case .path:
            // The kernel resolved the live vnode to a name, so the file exists.
            // Do not second-guess it with `fileExists`: that is also false when an
            // unprivileged scan cannot search the directory.
            return .backed
        case .failed(let code) where code == ENOENT:
            guard command.hasPrefix("/") else { return .missing }
            return lstatErrno(command) == 0 ? .replaced : .missing
        case .failed:
            // The process exited, or the kernel would not say. `ps` still knows the
            // path; only a definite ENOENT counts, never EACCES.
            guard command.hasPrefix("/") else { return .backed }
            return lstatErrno(command) == ENOENT ? .missing : .backed
        }
    }

    /// Parse `ps -axo pid=,user=,comm=`. Columns are space-padded and the command
    /// may itself contain spaces.
    static func parseProcessList(_ output: String) -> [ProcessRow] {
        output.split(separator: "\n").compactMap { line in
            var rest = line.drop { $0 == " " }
            let pidField = rest.prefix { $0 != " " }
            guard let pid = Int32(pidField) else { return nil }
            rest = rest.dropFirst(pidField.count).drop { $0 == " " }
            let user = rest.prefix { $0 != " " }
            // Drop the padding too: leaving it made `hasPrefix("/")` reject nearly
            // every row.
            let command = rest.dropFirst(user.count)
                .trimmingCharacters(in: .whitespaces)
            guard !user.isEmpty, !command.isEmpty else { return nil }
            return ProcessRow(pid: pid, user: String(user), command: command)
        }
    }

    func makeItem(
        pid: Int32, user: String?, command: String, verdict: Verdict
    ) -> PersistenceItem {
        let shown = command.isEmpty ? "unknown" : command
        let owner: ItemOwner = user.map { $0 == "root" ? .system : .user($0) } ?? .system
        let replaced = verdict == .replaced

        return PersistenceItem(
            category: category,
            name: "\((shown as NSString).lastPathComponent) (PID \(pid))",
            label: shown,
            // When a new file sits at the path, its signature says nothing about
            // the code that is running, so it must not be verified in its place.
            executablePath: command.hasPrefix("/") && !replaced ? command : nil,
            isEnabled: true,
            runContext: .always,
            owner: owner,
            riskLevel: replaced ? .medium : .high,
            riskReasons: [
                replaced
                    ? "The running binary was deleted and a different file is now at its "
                        + "path. Usual after a software update; restart the process to confirm"
                    : "Running process has no backing binary on disk",
                "Binary path: \(shown)",
            ],
            source: .unknown,
            rawMetadata: [
                "PID": .string("\(pid)"),
                "OriginalPath": .string(shown),
                "BinaryMissing": .bool(!replaced),
                "BinaryReplaced": .bool(replaced),
            ]
        )
    }

    // MARK: - libproc

    private static func allPIDs() -> [Int32] {
        let estimate = proc_listallpids(nil, 0)
        guard estimate > 0 else { return [] }
        // Headroom for processes started between the two calls.
        var pids = [Int32](repeating: 0, count: Int(estimate) + 256)
        let count = proc_listallpids(&pids, Int32(pids.count * MemoryLayout<Int32>.size))
        guard count > 0 else { return [] }
        return Array(pids.prefix(Int(count)))
    }

    /// `4 * MAXPATHLEN` (PROC_PIDPATHINFO_MAXSIZE), a macro Swift does not import.
    private static let pidPathBufferSize = 4 * 1024

    static func kernelPath(forPID pid: Int32) -> KernelPath {
        var buffer = [CChar](repeating: 0, count: pidPathBufferSize)
        errno = 0
        let length = proc_pidpath(pid, &buffer, UInt32(pidPathBufferSize))
        guard length > 0 else { return .failed(errno: errno) }
        return .path(String(cString: buffer))
    }

    private static func lstatErrno(_ path: String) -> Int32 {
        var info = stat()
        return lstat(path, &info) == 0 ? 0 : errno
    }
}
