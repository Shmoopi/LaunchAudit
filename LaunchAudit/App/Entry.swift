import Foundation
import SwiftUI

@main
enum AppEntry {
    static func main() {
        let cliArgs: [String]
        switch LaunchMode.detect(
            arguments: Array(CommandLine.arguments.dropFirst()),
            canShowGUI: hasGUISession()
        ) {
        case .gui:
            // SwiftUI's App.main() must be called from a synchronous main()
            // so it can own the run loop via NSApplication.run().
            LaunchAuditApp.main()
            return
        case .usage:
            reserveStandardDescriptors()
            Terminal.withStderrOutput { Terminal.printUsage() }
            Terminal.writeErr("No graphical session is available, so the app cannot open here.")
            Terminal.writeErr("To scan from this shell, run: launchaudit scan")
            Self.exitCLI(1)
        case .cli(let arguments):
            cliArgs = arguments
        }

        reserveStandardDescriptors()

        // CLI mode → schedule async work, then keep the main thread alive
        // so @MainActor tasks (ScanCoordinator) can execute.
        let filteredArgv = [CommandLine.arguments[0]] + cliArgs
        Task { @MainActor in
            do {
                let config = try CLIParser.parse(filteredArgv)
                let status = try await CLIRunner.execute(config)
                Self.exitCLI(status)
            } catch let error as CLIError {
                Terminal.error(error.message)
                if error.showUsage {
                    // Diagnostics go to stderr. Printing usage to stdout meant
                    // `launchaudit scan --formt csv > items.csv` left the help text
                    // sitting in the output file.
                    Terminal.writeErr("")
                    Terminal.withStderrOutput { Terminal.printUsage() }
                }
                Self.exitCLI(1)
            } catch {
                Terminal.error(error.localizedDescription)
                Self.exitCLI(1)
            }
        }
        dispatchMain()
    }

    /// Terminate the CLI process cleanly.
    ///
    /// AppKit (linked via SwiftUI) sends Device Attributes queries (ESC[c)
    /// both during framework init and in `atexit` handlers. The terminal
    /// responds with ESC[?1;2c. If those responses remain in the pty input
    /// buffer when we exit, the shell inherits them as garbled text.
    ///
    /// Two-part fix:
    /// 1. Discard the terminal's unread input, which holds any DA1 responses
    ///    from framework init at startup.
    /// 2. Use `_exit` instead of `exit` to skip `atexit` handlers that
    ///    would send additional queries during teardown.
    ///
    /// Only a terminal is touched, and never by reading: draining a pipe or file
    /// consumed input belonging to the calling script (`while read host; do
    /// launchaudit …; done < hosts` ran once), and the O_NONBLOCK it needed stayed
    /// set on a file description shared with the parent shell.
    private static func exitCLI(_ code: Int32) -> Never {
        fflush(stdout)
        fflush(stderr)

        // Flushing from a background job would stop it with SIGTTOU.
        if isatty(STDIN_FILENO) != 0, tcgetpgrp(STDIN_FILENO) == getpgrp() {
            tcflush(STDIN_FILENO, TCIFLUSH)
        }

        Darwin._exit(code)
    }

    /// Point any closed standard descriptor at /dev/null.
    ///
    /// With `2>&-` the next file opened — possibly the report — would become
    /// descriptor 2 and receive every diagnostic.
    private static func reserveStandardDescriptors() {
        for fd in STDIN_FILENO...STDERR_FILENO where fcntl(fd, F_GETFD) == -1 {
            _ = open("/dev/null", O_RDWR)
        }
    }

    /// Whether a window could be shown: not over SSH, and attached to a
    /// WindowServer session (which also covers `sudo` over SSH, where the
    /// environment has been cleared).
    private static func hasGUISession() -> Bool {
        let environment = ProcessInfo.processInfo.environment
        // The test host has to start as an app wherever the tests are run.
        if environment["XCTestConfigurationFilePath"] != nil { return true }
        if environment["SSH_CONNECTION"] != nil || environment["SSH_TTY"] != nil {
            return false
        }
        return CGSessionCopyCurrentDictionary() != nil
    }
}

/// What a set of command-line arguments asks for.
enum LaunchMode: Equatable {
    case gui
    case cli([String])
    /// No arguments, but nowhere to show a window either.
    case usage

    static func detect(arguments: [String], canShowGUI: Bool) -> LaunchMode {
        let remaining = removingSystemArguments(arguments)
        if !remaining.isEmpty { return .cli(remaining) }
        return canShowGUI ? .gui : .usage
    }

    /// Drop arguments injected by Xcode, AppKit or LaunchServices.
    ///
    /// Defaults arrive as `-Key value` pairs (`-NSDocumentRevisionsDebugMode YES`,
    /// `-AppleLanguages (en)`); the process serial number is a single `-psn_0_1234`.
    static func removingSystemArguments(_ arguments: [String]) -> [String] {
        var remaining: [String] = []
        var index = 0
        while index < arguments.count {
            let argument = arguments[index]
            index += 1
            if argument.hasPrefix("-psn_") { continue }
            if ["-NS", "-Apple", "-com.apple."].contains(where: argument.hasPrefix) {
                // Skip the value too, unless it is missing and an option follows.
                if index < arguments.count, !arguments[index].hasPrefix("-") { index += 1 }
                continue
            }
            remaining.append(argument)
        }
        return remaining
    }
}
