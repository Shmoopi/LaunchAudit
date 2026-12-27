import Foundation

/// Where a report goes.
enum OutputDestination: Equatable {
    case standardOutput
    case file(String)

    /// `-`, `/dev/stdout` and `/dev/fd/1` all mean standard output. The device paths
    /// are symlinks on macOS, so opening them with `O_NOFOLLOW` fails with ELOOP.
    init(path: String?) {
        switch path {
        case nil, "-", "/dev/stdout", "/dev/fd/1": self = .standardOutput
        case let path?: self = .file((path as NSString).expandingTildeInPath)
        }
    }
}

/// Writes reports to a file or to standard output.
enum OutputWriter {

    /// Reports are readable by their owner only: one names every persistence
    /// mechanism on the machine.
    static let fileMode: mode_t = 0o600

    /// Write `data` byte for byte.
    ///
    /// A newline is added only when stdout is a terminal, so that
    /// `scan --format csv > a.csv` and `scan -o a.csv` produce identical files.
    static func write(_ data: Data, to destination: OutputDestination) throws {
        switch destination {
        case .standardOutput:
            fflush(stdout)
            try writeAll(data, to: STDOUT_FILENO, name: "standard output")
            if isatty(STDOUT_FILENO) != 0, data.last != UInt8(ascii: "\n") {
                try writeAll(Data("\n".utf8), to: STDOUT_FILENO, name: "standard output")
            }
        case .file(let path):
            try writeFile(data, to: path)
        }
    }

    /// The write refuses to follow a symlink or to overwrite a file that has other
    /// hard links — under `sudo` either would otherwise be an arbitrary root-write
    /// (and, because ownership is handed back, root-chown) primitive.
    ///
    /// `O_TRUNC` is deliberately absent: nothing is destroyed until the checks pass.
    private static func writeFile(_ data: Data, to path: String) throws {
        let fd = open(path, O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC, fileMode)
        guard fd >= 0 else { throw failure("cannot write", path) }
        defer { close(fd) }

        var info = stat()
        guard fstat(fd, &info) == 0 else { throw failure("cannot inspect", path) }

        // Devices and FIFOs (`-o /dev/null`, process substitution) are written to as
        // they are; changing their mode or owner would be wrong.
        if info.st_mode & S_IFMT == S_IFREG {
            guard info.st_nlink <= 1 else {
                throw CLIError.exportError(
                    "refusing to overwrite \(path): it has other hard links"
                )
            }
            // The mode given to `open` applies only to a file it creates, so an
            // existing 0644 report used to stay world-readable.
            if fchmod(fd, fileMode) != 0 {
                Terminal.warning("could not restrict permissions on \(path): "
                                 + String(cString: strerror(errno)))
            }
            if let owner = invokingUser(), fchown(fd, owner.uid, owner.gid) != 0 {
                Terminal.warning("could not give \(path) to uid \(owner.uid): "
                                 + String(cString: strerror(errno)))
            }
            guard ftruncate(fd, 0) == 0 else { throw failure("cannot truncate", path) }
        }

        try writeAll(data, to: fd, name: path)
    }

    /// The user who ran `sudo`, or nil when there is nobody to hand the file to.
    ///
    /// Without this a report written by `sudo launchaudit scan -o report.html` was
    /// root-owned and 0600, so the user who asked for it could not read it.
    static func invokingUser(
        environment: [String: String] = ProcessInfo.processInfo.environment,
        effectiveUID: uid_t = geteuid()
    ) -> (uid: uid_t, gid: gid_t)? {
        guard effectiveUID == 0,
              let uid = environment["SUDO_UID"].flatMap(uid_t.init),
              let gid = environment["SUDO_GID"].flatMap(gid_t.init),
              uid != 0 else { return nil }
        return (uid, gid)
    }

    private static func writeAll(_ data: Data, to fd: Int32, name: String) throws {
        try data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var written = 0
            while written < raw.count {
                let count = Darwin.write(fd, base + written, raw.count - written)
                if count < 0, errno == EINTR { continue }
                guard count > 0 else { throw failure("short write to", name) }
                written += count
            }
        }
    }

    private static func failure(_ action: String, _ path: String) -> CLIError {
        .exportError("\(action) \(path): \(String(cString: strerror(errno)))")
    }
}
