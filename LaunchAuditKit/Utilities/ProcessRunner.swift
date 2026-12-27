import Foundation

public actor ProcessRunner {

    public static let shared = ProcessRunner()

    private init() {}

    /// How long a process gets to act on SIGTERM before SIGKILL.
    private static let killGracePeriod: TimeInterval = 2

    /// Run a binary directly and return its stdout.
    ///
    /// Drains stdout/stderr while the child runs so it never blocks on a full
    /// pipe buffer. macOS pipe buffers are ~64 KB; commands like `ps -axo` exceed
    /// that easily and would deadlock if we waited until termination to read.
    ///
    /// The timeout covers the whole operation, including the drain. A pipe reaches
    /// end-of-file only when *every* process holding it exits, so a command that
    /// leaves a background child behind (`sh -c "daemon & echo ok"`) finishes long
    /// before its output does. Cancelling the timer at exit let such a child hold
    /// the caller for as long as it lived.
    ///
    /// On timeout or task cancellation the child is sent SIGTERM, then SIGKILL,
    /// and the pipes are closed. No thread is left waiting on them.
    public func run(
        _ executable: String,
        arguments: [String] = [],
        timeout: TimeInterval = 30
    ) async throws -> String {
        let execution = Execution(executable: executable, arguments: arguments)
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                execution.start(timeout: timeout, gracePeriod: Self.killGracePeriod) {
                    continuation.resume(with: $0)
                }
            }
        } onCancel: {
            execution.abort(with: CancellationError())
        }
    }

    /// Run and return nil on error instead of throwing.
    public func tryRun(
        _ executable: String,
        arguments: [String] = [],
        timeout: TimeInterval = 30
    ) async -> String? {
        try? await run(executable, arguments: arguments, timeout: timeout)
    }

    // NOTE: there is deliberately no `shell(_:)` helper.
    //
    // The previous `shell` / `tryShell` pair forwarded to `/bin/sh -c` and had
    // zero call sites anywhere in the project. Every subprocess here uses an
    // absolute executable path and a literal argument array, so no scanned
    // filename or plist value can ever reach a shell. Removing the helpers keeps
    // it that way rather than leaving a loaded gun for a future refactor.
}

/// One subprocess, from launch to result. All state is confined to `queue`.
private final class Execution: @unchecked Sendable {
    private let queue = DispatchQueue(label: "net.shmoopi.launchaudit.process")
    private let process = Process()
    private var completion: (@Sendable (Result<String, Error>) -> Void)?
    private var timer: DispatchSourceTimer?
    private var gracePeriod: TimeInterval = 2
    private var stdout: PipeReader?
    private var stderr: PipeReader?
    private var hasExited = false
    private var abortedBeforeStart: Error?

    init(executable: String, arguments: [String]) {
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
    }

    func start(
        timeout: TimeInterval,
        gracePeriod: TimeInterval,
        completion: @escaping @Sendable (Result<String, Error>) -> Void
    ) {
        queue.async { [self] in
            if let abortedBeforeStart {
                completion(.failure(abortedBeforeStart))
                return
            }
            self.completion = completion
            self.gracePeriod = gracePeriod

            let outPipe = Pipe()
            let errPipe = Pipe()
            process.standardInput = FileHandle.nullDevice
            process.standardOutput = outPipe
            process.standardError = errPipe

            process.terminationHandler = { [self] _ in
                queue.async { [self] in
                    hasExited = true
                    finishIfComplete()
                }
            }

            do {
                try process.run()
            } catch {
                process.terminationHandler = nil
                finish(.failure(error))
                return
            }
            // The child has its own copies. Ours would keep the pipes from ever
            // reaching end-of-file.
            try? outPipe.fileHandleForWriting.close()
            try? errPipe.fileHandleForWriting.close()

            let done: () -> Void = { [weak self] in self?.finishIfComplete() }
            stdout = PipeReader(outPipe.fileHandleForReading, queue: queue, onEnd: done)
            stderr = PipeReader(errPipe.fileHandleForReading, queue: queue, onEnd: done)

            let timer = DispatchSource.makeTimerSource(queue: queue)
            timer.schedule(deadline: .now() + timeout)
            timer.setEventHandler { [weak self] in
                self?.abortOnQueue(with: ProcessRunnerError.timeout)
            }
            self.timer = timer
            timer.resume()
        }
    }

    func abort(with error: Error) {
        queue.async { [self] in
            if completion == nil, !hasExited, !process.isRunning {
                abortedBeforeStart = error
            }
            abortOnQueue(with: error)
        }
    }

    private func abortOnQueue(with error: Error) {
        guard completion != nil else { return }
        if process.isRunning {
            process.terminate()
            queue.asyncAfter(deadline: .now() + gracePeriod) { [self] in
                // `isRunning` is false once the child is reaped, so the PID cannot
                // have been reused by something else.
                if process.isRunning { kill(process.processIdentifier, SIGKILL) }
            }
        }
        finish(.failure(error))
    }

    private func finishIfComplete() {
        guard hasExited, let stdout, let stderr, stdout.isAtEnd, stderr.isAtEnd else { return }
        guard process.terminationStatus == 0, process.terminationReason == .exit else {
            finish(.failure(ProcessRunnerError.nonZeroExit(
                status: process.terminationStatus,
                stderr: String(decoding: stderr.data, as: UTF8.self)
            )))
            return
        }
        finish(.success(String(decoding: stdout.data, as: UTF8.self)))
    }

    private func finish(_ result: Result<String, Error>) {
        guard let completion else { return }
        self.completion = nil
        timer?.cancel()
        timer = nil
        stdout?.stop()
        stderr?.stop()
        completion(result)
    }
}

/// Reads a pipe without tying up a thread, so it can be abandoned at any point.
private final class PipeReader {
    private(set) var data = Data()
    private(set) var isAtEnd = false
    private let source: DispatchSourceRead
    private var isStopped = false

    init(_ handle: FileHandle, queue: DispatchQueue, onEnd: @escaping () -> Void) {
        let fd = handle.fileDescriptor
        // Affects only our end; the child's end is a separate description.
        let flags = fcntl(fd, F_GETFL)
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)

        source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        source.setEventHandler { [weak self] in
            guard let self, self.drain(fd) else { return }
            self.isAtEnd = true
            self.stop()
            onEnd()
        }
        // Closing before the source has let go of the descriptor is undefined, so
        // the handle is owned by the cancel handler.
        source.setCancelHandler { try? handle.close() }
        source.resume()
    }

    /// Read what is available. Returns true at end-of-file.
    private func drain(_ fd: Int32) -> Bool {
        var buffer = [UInt8](repeating: 0, count: 64 * 1024)
        while true {
            let count = read(fd, &buffer, buffer.count)
            if count > 0 {
                data.append(contentsOf: buffer[0..<count])
            } else if count == 0 {
                return true
            } else if errno == EINTR {
                continue
            } else {
                return errno != EAGAIN
            }
        }
    }

    func stop() {
        guard !isStopped else { return }
        isStopped = true
        source.cancel()
    }
}

/// Runs commands strictly one at a time.
///
/// An actor method alone does not do this. Actors are re-entrant: while one call
/// is suspended waiting for its process, the next is let in, so every request ran
/// at once. Each command here waits for the one before it.
actor SerialCommandGate {
    private var last: Task<Void, Never>?

    func run<T: Sendable>(_ work: @escaping @Sendable () async throws -> T) async throws -> T {
        let previous = last
        let task = Task {
            await previous?.value
            return try await work()
        }
        last = Task { _ = try? await task.value }
        return try await task.value
    }
}

public enum ProcessRunnerError: Error, LocalizedError {
    case timeout
    case nonZeroExit(status: Int32, stderr: String)

    public var errorDescription: String? {
        switch self {
        case .timeout:
            return "Process timed out"
        case .nonZeroExit(let status, let stderr):
            return "Process exited with status \(status): \(stderr)"
        }
    }
}
