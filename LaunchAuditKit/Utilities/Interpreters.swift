import Foundation

/// General-purpose interpreters, wrappers and command runners.
///
/// When one of these is the registered executable, its signature says nothing
/// about the code that actually runs — the payload is in the arguments. `/bin/sh`
/// is Apple-signed; `/bin/sh -c "curl evil | sh"` is not Apple software.
///
/// `launchctl`, `defaults` and `open` are deliberately absent. They run a fixed
/// operation, not a script, and parsing them as script hosts reported
/// `launchctl limit maxfiles` as a missing script called "limit". See
/// `SystemCommands`.
public enum Interpreters {

    /// Whether an argument array starts with argv[0].
    public enum ArgumentConvention: Sendable {
        /// `arguments[0]` is the process name and is never a real argument.
        /// launchd's `ProgramArguments` always works this way. The value is
        /// arbitrary, so `Program=/bin/sh`, `ProgramArguments=["kworker","-c",…]`
        /// must not be read as a script called `kworker`.
        case includesProcessName
        /// Every element is a real argument (a cron command split by a scanner).
        case argumentsOnly
        /// Unknown. Drops the first element when it names the interpreter, and
        /// otherwise prefers the reading that exposes an inline command.
        case automatic
    }

    // MARK: - Recognition

    /// Grammar used to find the payload in an argument list.
    enum Family: Equatable {
        case shell
        case language(LanguageGrammar)
        case awk
        case java
        case env
        case wrapper(WrapperGrammar)
        /// Tools that fetch, connect or run commands on their own, where the whole
        /// command line is the payload: `curl`, `ssh`, `nc`, `find`, `vim`.
        case commandTool
    }

    struct LanguageGrammar: Equatable {
        /// Single-letter options whose value is program text.
        var inline: Set<Character> = []
        /// Single-letter options that consume the next argument when nothing is
        /// attached.
        var takesValue: Set<Character> = []
        /// Single-letter options whose value is always attached.
        var attachedOnly: Set<Character> = []
        /// Single-letter options whose value is a script file.
        var file: Set<Character> = []
        var longInline: Set<String> = []
        var longTakesValue: Set<String> = []
        /// Options that run a named module rather than a file.
        var module: Set<Character> = []
        /// Leading subcommands to skip (`deno run`, `bun run`).
        var subcommands: Set<String> = []
        var inlineSubcommands: Set<String> = []
    }

    struct WrapperGrammar: Equatable {
        var takesValue: Set<Character> = []
        var longTakesValue: Set<String> = []
        /// Positional arguments before the wrapped command: a transcript file for
        /// `script`, a duration for `timeout`, a user for `login`.
        var leadingPositionals = 0
        /// Options (spelled out, such as `-arch`) that take a value.
        var wordTakesValue: Set<String> = []
        var skipsAssignments = false
        /// `su user -c "…"`.
        var inline: Set<Character> = []
    }

    /// Classic spellings, kept for callers that want a list.
    public static let paths: Set<String> = [
        "/bin/sh", "/bin/bash", "/bin/zsh", "/bin/dash", "/bin/csh", "/bin/tcsh", "/bin/ksh",
        "/usr/bin/env", "/usr/bin/python3", "/usr/bin/perl", "/usr/bin/ruby",
        "/usr/bin/php", "/usr/bin/tclsh", "/usr/bin/expect", "/usr/bin/awk",
        "/usr/bin/osascript", "/usr/bin/automator", "/usr/bin/swift",
        "/usr/bin/curl", "/usr/bin/nscurl", "/usr/bin/ssh", "/usr/bin/nc",
        "/usr/bin/find", "/usr/bin/vim",
        "/usr/bin/login", "/usr/bin/sudo", "/usr/bin/xargs", "/usr/bin/nohup",
        "/usr/bin/arch", "/usr/bin/caffeinate", "/usr/bin/screen", "/usr/bin/script",
    ]

    /// Whether `path` names an interpreter, directly or through a symlink.
    ///
    /// `~/bin/updater -> /bin/sh` is a shell whatever the link is called.
    public static func isInterpreter(_ path: String) -> Bool {
        family(forPath: path) != nil
    }

    static func family(forPath path: String) -> Family? {
        guard !path.isEmpty else { return nil }
        if let direct = family(forExactPath: path) { return direct }
        guard path.hasPrefix("/") else { return nil }
        let resolved = PathUtilities.resolvedPath(path)
        return resolved == path ? nil : family(forExactPath: resolved)
    }

    private static func family(forExactPath path: String) -> Family? {
        let name = (path as NSString).lastPathComponent.lowercased()
        let directory = (path as NSString).deletingLastPathComponent
        // `find`, `script`, `make`, `time`… are ordinary words. A vendor binary
        // with such a name is not the Unix tool, so these only count in a
        // directory where the tool is installed (or as a bare, PATH-searched name).
        let isToolDirectory = directory.isEmpty || toolDirectories.contains(directory)
            || directory.hasSuffix("/bin") && !directory.hasPrefix("/Users/")
        return family(forName: name, allowCommonWords: isToolDirectory)
    }

    private static let toolDirectories: Set<String> = [
        "/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/libexec",
        "/usr/local/bin", "/opt/homebrew/bin", "/opt/local/bin",
    ]

    /// Recognize an Apple signing identifier such as `com.apple.dash`.
    ///
    /// A *copy* of an Apple shell keeps its valid Apple signature under any file
    /// name, so `~/Library/updater` can be `/bin/bash`. The identifier sealed into
    /// that signature still says what it is.
    static func canonicalPath(forAppleIdentifier identifier: String) -> String? {
        let prefix = "com.apple."
        guard identifier.hasPrefix(prefix) else { return nil }
        let name = String(identifier.dropFirst(prefix.count)).lowercased()
        guard !name.contains("."), family(forName: name, allowCommonWords: true) != nil else {
            return nil
        }
        return "/usr/bin/" + name
    }

    private static func matches(_ name: String, _ pattern: String) -> Bool {
        name.range(of: "^(?:\(pattern))$", options: .regularExpression) != nil
    }

    /// Version suffixes: `python3.12`, `perl5.34`, `bash-5.2`, `lua5.4`.
    private static let version = #"-?\d*(?:\.\d+)*"#

    private static func family(forName name: String, allowCommonWords: Bool) -> Family? {
        // Every recognized name starts with a letter and is short; skip the
        // regular expressions for the reverse-DNS names that make up most items.
        guard name.count <= 24, !name.hasPrefix("com."), !name.hasPrefix(".") else { return nil }

        if matches(name, "(?:sh|bash|rbash|zsh|dash|ash|csh|tcsh|ksh|ksh93|mksh|yash|fish|pwsh|busybox)" + version) {
            return .shell
        }
        if matches(name, "(?:python|pythonw|pypy)" + version + "[mtw]?") {
            return .language(LanguageGrammar(
                inline: ["c"], takesValue: ["W", "X", "Q"],
                longTakesValue: ["--check-hash-based-pycs"], module: ["m"]
            ))
        }
        if matches(name, "perl" + version) {
            return .language(LanguageGrammar(
                inline: ["e", "E"], takesValue: ["I"],
                attachedOnly: ["M", "m", "i", "F", "C", "x", "D", "V", "d"]
            ))
        }
        if matches(name, "(?:ruby|jruby|macruby)" + version) {
            return .language(LanguageGrammar(
                inline: ["e"], takesValue: ["r", "I", "C", "E"],
                attachedOnly: ["i", "F", "x", "W", "K", "T"]
            ))
        }
        if matches(name, "php" + version) {
            return .language(LanguageGrammar(
                inline: ["r", "R", "B", "E"], takesValue: ["c", "d", "z", "S", "t"], file: ["f", "F"]
            ))
        }
        if matches(name, "(?:tclsh|wish|expect)" + version) {
            return .language(LanguageGrammar(inline: ["c"], takesValue: ["D"], file: ["f"]))
        }
        if matches(name, "(?:lua|luajit)" + version) {
            return .language(LanguageGrammar(inline: ["e"], takesValue: ["l"]))
        }
        if matches(name, "(?:node|nodejs)" + version) {
            return .language(LanguageGrammar(
                inline: ["e", "p"], takesValue: ["r", "C"],
                longInline: ["--eval", "--print"],
                longTakesValue: ["--require", "--import", "--loader", "--experimental-loader",
                                 "--env-file", "--conditions"]
            ))
        }

        switch name {
        case "deno":
            return .language(LanguageGrammar(
                takesValue: ["c", "L"], longTakesValue: ["--config", "--import-map"],
                subcommands: ["run"], inlineSubcommands: ["eval"]
            ))
        case "bun":
            return .language(LanguageGrammar(
                inline: ["e", "p"], takesValue: ["r"], longInline: ["--eval", "--print"],
                longTakesValue: ["--preload", "--cwd"], subcommands: ["run"]
            ))
        case "osascript":
            return .language(LanguageGrammar(inline: ["e"], takesValue: ["l", "s"]))
        case "jsc":
            return .language(LanguageGrammar(inline: ["e"]))
        case "automator":
            return .language(LanguageGrammar(takesValue: ["i", "D"]))
        case "swift":
            return .language(LanguageGrammar(
                inline: ["e"], takesValue: ["I", "F", "L"], attachedOnly: ["O", "D"]
            ))
        case "awk", "gawk", "nawk", "mawk":
            return .awk
        case "java":
            return .java
        case "env", "genv":
            return .env
        case "curl", "wget", "nscurl", "nc", "ncat", "netcat", "socat", "ssh", "autossh",
             "tftp", "telnet":
            return .commandTool
        case "nohup", "setsid":
            return .wrapper(WrapperGrammar())
        case "sudo", "doas":
            return .wrapper(WrapperGrammar(
                takesValue: ["u", "g", "h", "p", "C", "T", "U", "D", "R", "r", "t", "a"],
                longTakesValue: ["--user", "--group", "--host", "--prompt", "--chdir"],
                skipsAssignments: true
            ))
        case "xargs", "gxargs":
            return .wrapper(WrapperGrammar(takesValue: ["E", "I", "J", "L", "n", "P", "R", "S", "s", "a", "d"]))
        case "caffeinate":
            return .wrapper(WrapperGrammar(takesValue: ["t", "w"]))
        case "sandbox-exec":
            return .wrapper(WrapperGrammar(takesValue: ["f", "n", "p", "D"]))
        case "taskpolicy":
            return .wrapper(WrapperGrammar(takesValue: ["d", "g", "c", "t", "l", "p"]))
        default:
            break
        }

        guard allowCommonWords else { return nil }
        switch name {
        case "arch":
            return .wrapper(WrapperGrammar(wordTakesValue: ["-arch", "-e", "-d"]))
        case "script":
            return .wrapper(WrapperGrammar(takesValue: ["t", "T"], leadingPositionals: 1))
        case "nice", "gnice":
            return .wrapper(WrapperGrammar(takesValue: ["n"]))
        case "time", "gtime":
            return .wrapper(WrapperGrammar(takesValue: ["o", "f"]))
        case "timeout", "gtimeout":
            return .wrapper(WrapperGrammar(
                takesValue: ["s", "k"], longTakesValue: ["--signal", "--kill-after"],
                leadingPositionals: 1
            ))
        case "stdbuf", "gstdbuf":
            return .wrapper(WrapperGrammar(takesValue: ["i", "o", "e"]))
        case "login":
            return .wrapper(WrapperGrammar(takesValue: ["h"], leadingPositionals: 1))
        case "su":
            return .wrapper(WrapperGrammar(takesValue: ["s"], leadingPositionals: 1, inline: ["c"]))
        case "screen":
            return .wrapper(WrapperGrammar(takesValue: ["S", "c", "e", "h", "p", "s", "t", "T"]))
        case "tmux", "watch", "ftp", "find", "gfind", "vim", "vi", "view", "nvim", "emacs",
             "ed", "ex", "make", "gmake", "parallel", "at", "batch":
            return .commandTool
        default:
            return nil
        }
    }

    // MARK: - Payload

    /// Given an interpreter invocation, find the payload it will execute.
    ///
    /// Wrappers (`env`, `nohup`, `arch -arm64`, `sudo`, `caffeinate`, `xargs`,
    /// `script`…) are unwrapped until the real command is reached. Returns `nil`
    /// when nothing recognizable is being run, for example a bare `/bin/sh` that
    /// reads its script from standard input; that is not a clean bill of health.
    public static func payload(
        interpreter: String,
        arguments: [String],
        convention: ArgumentConvention = .automatic
    ) -> InterpreterPayload? {
        resolve(interpreter: interpreter, arguments: arguments, convention: convention).payload
    }

    /// What an invocation ends up running, with the detail the classifier needs.
    struct Resolution: Equatable {
        enum Kind: Equatable {
            /// A file interpreted by `runner`.
            case script(String)
            /// Program text on the command line.
            case inline(String)
            /// A language module (`python -m name`).
            case module(String)
            /// A compiled command started by a wrapper.
            case command(String)
            /// `curl …`, `ssh …`: the command line is the behavior.
            case tool(String)
            /// Reads its program from standard input, or nothing was recognized.
            case none
        }
        var kind: Kind
        /// Name of the innermost interpreter or wrapper.
        var runner: String

        var payload: InterpreterPayload? {
            switch kind {
            case .script(let path), .command(let path): return .script(path)
            case .inline(let text), .tool(let text): return .inlineScript(text)
            case .module(let text): return .inlineScript("-m " + text)
            case .none: return nil
            }
        }
    }

    static func resolve(
        interpreter: String,
        arguments: [String],
        convention: ArgumentConvention = .automatic
    ) -> Resolution {
        let name = (interpreter as NSString).lastPathComponent
        switch convention {
        case .includesProcessName:
            return parse(interpreter, Array(arguments.dropFirst()), depth: 0)
        case .argumentsOnly:
            return parse(interpreter, arguments, depth: 0)
        case .automatic:
            guard let first = arguments.first else { return parse(interpreter, [], depth: 0) }
            let dropped = Array(arguments.dropFirst())
            if first == interpreter || (first as NSString).lastPathComponent == name
                || first == "-" + name {
                return parse(interpreter, dropped, depth: 0)
            }
            let kept = parse(interpreter, arguments, depth: 0)
            // `["kworker", "-c", "curl … | sh"]`: either a script called "kworker"
            // given a `-c` option, or a spoofed argv[0]. Report the dangerous one.
            if case .script(first) = kept.kind {
                let alternative = parse(interpreter, dropped, depth: 0)
                if case .inline = alternative.kind { return alternative }
            }
            return kept
        }
    }

    private static let maximumDepth = 8

    /// What the interpreter is, when its own name hides it: `updater -> /bin/sh`
    /// is reported as `sh`.
    private static func displayName(_ interpreter: String) -> String {
        let isPlain = family(forExactPath: interpreter) != nil
        let path = isPlain ? interpreter : PathUtilities.resolvedPath(interpreter)
        return (path as NSString).lastPathComponent
    }

    private static func parse(_ interpreter: String, _ args: [String], depth: Int) -> Resolution {
        let runner = displayName(interpreter)
        guard depth < maximumDepth, let family = family(forPath: interpreter) else {
            return Resolution(kind: .none, runner: runner)
        }
        switch family {
        case .shell:
            return Resolution(kind: parseShell(args), runner: runner)
        case .language(let grammar):
            return Resolution(kind: parseLanguage(args, grammar), runner: runner)
        case .awk:
            return Resolution(kind: parseAwk(args), runner: runner)
        case .java:
            return Resolution(kind: parseJava(args), runner: runner)
        case .commandTool:
            return Resolution(kind: .tool(([runner] + args).joined(separator: " ")), runner: runner)
        case .env:
            return dispatch(envCommand(args), wrapper: runner, depth: depth)
        case .wrapper(let grammar):
            switch wrappedCommand(args, grammar) {
            case .inline(let body):
                return Resolution(kind: .inline(body), runner: runner)
            case .command(let command):
                return dispatch(command, wrapper: runner, depth: depth)
            }
        }
    }

    /// Continue with the command a wrapper runs.
    private static func dispatch(_ command: [String], wrapper: String, depth: Int) -> Resolution {
        guard let next = command.first else { return Resolution(kind: .none, runner: wrapper) }
        if isInterpreter(next) {
            return parse(next, Array(command.dropFirst()), depth: depth + 1)
        }
        // `launchctl asuser 501 sh -c …` and friends.
        if let inner = SystemCommands.wrappedCommand(executable: next, arguments: Array(command.dropFirst())) {
            return dispatch(inner, wrapper: wrapper, depth: depth + 1)
        }
        return Resolution(kind: .command(absoluteCommand(next)), runner: wrapper)
    }

    /// Resolve a bare command the way launchd's default `PATH` would.
    private static func absoluteCommand(_ name: String) -> String {
        guard !name.contains("/") else { return name }
        for directory in ["/usr/bin", "/bin", "/usr/sbin", "/sbin"] {
            let candidate = directory + "/" + name
            if PathUtilities.exists(candidate) { return candidate }
        }
        return name
    }

    private static func inline(_ parts: some Sequence<String>) -> Resolution.Kind {
        let body = parts.joined(separator: " ")
        return body.isEmpty ? .none : .inline(body)
    }

    /// Shells accept `-c` anywhere inside a cluster (`-lc`, `-xec`), and keep
    /// parsing options after it: `sh -c -x 'cmd'`.
    private static func parseShell(_ args: [String]) -> Resolution.Kind {
        var index = 0
        var sawCommandFlag = false
        var readsStdin = false

        while index < args.count {
            let arg = args[index]
            if arg == "--" { index += 1; break }
            if arg == "-" { index += 1; break }

            if arg.hasPrefix("--") {
                if arg == "--command" { sawCommandFlag = true }
                if arg.hasPrefix("--command=") {
                    return inline([String(arg.dropFirst("--command=".count))])
                }
                if ["--rcfile", "--init-file", "--init-command"].contains(arg) { index += 1 }
                index += 1
                continue
            }
            // PowerShell spells its options as words.
            switch arg.lowercased() {
            case "-command", "-encodedcommand", "-enc", "-ec":
                return inline(args[(index + 1)...])
            case "-file":
                return index + 1 < args.count ? .script(args[index + 1]) : .none
            case "-executionpolicy", "-ep", "-workingdirectory", "-windowstyle":
                index += 2
                continue
            default:
                break
            }

            guard arg.count > 1, arg.hasPrefix("-") || arg.hasPrefix("+") else { break }
            let letters = arg.dropFirst()
            if arg.hasPrefix("-") {
                if letters.contains("c") { sawCommandFlag = true }
                if letters.contains("s") { readsStdin = true }
            }
            // `-o pipefail`, `-euo pipefail`, `-O extglob`.
            if letters.contains("o") || letters.contains("O") { index += 1 }
            index += 1
        }

        let rest = index < args.count ? Array(args[index...]) : []
        if sawCommandFlag { return inline(rest) }
        if readsStdin { return .none }
        return rest.first.map { .script($0) } ?? .none
    }

    private static func parseLanguage(
        _ arguments: [String], _ grammar: LanguageGrammar
    ) -> Resolution.Kind {
        var args = arguments
        if let first = args.first {
            if grammar.inlineSubcommands.contains(first) {
                return inline(args.dropFirst().filter { !$0.hasPrefix("-") })
            }
            if grammar.subcommands.contains(first) { args.removeFirst() }
        }

        var index = 0
        scan: while index < args.count {
            let arg = args[index]
            let rest = args[(index + 1)...]
            if arg == "--" { return rest.first.map { .script($0) } ?? .none }
            if arg == "-" { return .none }
            guard arg.hasPrefix("-") else { return .script(arg) }

            if arg.hasPrefix("--") {
                let parts = arg.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
                let option = String(parts[0])
                if grammar.longInline.contains(option) {
                    return parts.count == 2 ? inline([String(parts[1])] + rest) : inline(rest)
                }
                index += grammar.longTakesValue.contains(option) && parts.count == 1 ? 2 : 1
                continue
            }

            // Walk a cluster such as `-lane`: the first option that takes a value
            // claims the remainder of the argument.
            let letters = Array(arg.dropFirst())
            for (offset, letter) in letters.enumerated() {
                let attached = String(letters[(offset + 1)...])
                if grammar.inline.contains(letter) {
                    return attached.isEmpty ? inline(rest) : inline([attached] + rest)
                }
                if grammar.module.contains(letter) {
                    let module = (attached.isEmpty ? Array(rest) : [attached] + rest)
                        .joined(separator: " ")
                    return module.isEmpty ? .none : .module(module)
                }
                if grammar.file.contains(letter) {
                    if !attached.isEmpty { return .script(attached) }
                    return rest.first.map { .script($0) } ?? .none
                }
                if grammar.takesValue.contains(letter) {
                    index += attached.isEmpty ? 2 : 1
                    continue scan
                }
                if grammar.attachedOnly.contains(letter) { break }
            }
            index += 1
        }
        return .none
    }

    private static func parseAwk(_ args: [String]) -> Resolution.Kind {
        var index = 0
        while index < args.count {
            let arg = args[index]
            if arg == "--" { return inline(args[(index + 1)...].prefix(1)) }
            if arg == "-f" || arg == "--file" {
                return index + 1 < args.count ? .script(args[index + 1]) : .none
            }
            if arg.hasPrefix("-f") { return .script(String(arg.dropFirst(2))) }
            if arg == "-v" || arg == "-F" || arg == "-e" && index + 1 < args.count {
                if arg == "-e" { return inline([args[index + 1]]) }
                index += 2
                continue
            }
            guard arg.hasPrefix("-"), arg.count > 1 else { return inline([arg]) }
            index += 1
        }
        return .none
    }

    private static func parseJava(_ args: [String]) -> Resolution.Kind {
        var index = 0
        while index < args.count {
            let arg = args[index]
            if arg == "-jar" { return index + 1 < args.count ? .script(args[index + 1]) : .none }
            if ["-cp", "-classpath", "--class-path", "-p", "--module-path", "--add-modules"]
                .contains(arg) {
                index += 2
                continue
            }
            guard arg.hasPrefix("-") else {
                return arg.hasSuffix(".java") ? .script(arg) : .module(args[index...].joined(separator: " "))
            }
            index += 1
        }
        return .none
    }

    /// The command `env` runs, past its options and `NAME=value` pairs.
    private static func envCommand(_ arguments: [String]) -> [String] {
        var args = arguments
        while let arg = args.first {
            if arg == "--" { args.removeFirst(); break }
            if arg == "-S" || arg == "--split-string" {
                args.removeFirst()
                guard let packed = args.first else { return [] }
                args = splitWords(packed) + args.dropFirst()
                continue
            }
            if arg.hasPrefix("-S") || arg.hasPrefix("--split-string=") {
                let packed = arg.hasPrefix("-S") ? arg.dropFirst(2)
                    : arg.dropFirst("--split-string=".count)
                args = splitWords(String(packed)) + args.dropFirst()
                continue
            }
            if ["-u", "-P", "-C", "--unset", "--chdir"].contains(arg) {
                args = Array(args.dropFirst(2))
                continue
            }
            if arg.hasPrefix("-") || isAssignment(arg) { args.removeFirst(); continue }
            break
        }
        while let arg = args.first, isAssignment(arg) { args.removeFirst() }
        return args
    }

    private enum Wrapped { case inline(String), command([String]) }

    private static func wrappedCommand(_ args: [String], _ grammar: WrapperGrammar) -> Wrapped {
        var index = 0
        var positionals = grammar.leadingPositionals
        scan: while index < args.count {
            let arg = args[index]
            if arg == "--" { index += 1; break }

            if arg.hasPrefix("-"), arg.count > 1 {
                if grammar.wordTakesValue.contains(arg) { index += 2; continue }
                if arg.hasPrefix("--") {
                    index += grammar.longTakesValue.contains(arg) ? 2 : 1
                    continue
                }
                if grammar.wordTakesValue.isEmpty {
                    let letters = Array(arg.dropFirst())
                    for (offset, letter) in letters.enumerated() {
                        let isLast = offset == letters.count - 1
                        if grammar.inline.contains(letter), isLast {
                            return .inline(args[(index + 1)...].joined(separator: " "))
                        }
                        if grammar.takesValue.contains(letter) {
                            index += isLast ? 2 : 1
                            continue scan
                        }
                    }
                }
                index += 1
                continue
            }
            if arg == "-" { index += 1; continue }
            if grammar.skipsAssignments, isAssignment(arg) { index += 1; continue }
            if positionals > 0 {
                positionals -= 1
                index += 1
                continue
            }
            break
        }
        return .command(index < args.count ? Array(args[index...]) : [])
    }

    private static func isAssignment(_ text: String) -> Bool {
        text.range(of: #"^[A-Za-z_][A-Za-z0-9_]*="#, options: .regularExpression) != nil
    }

    /// Minimal quote-aware splitting for `env -S`.
    private static func splitWords(_ text: String) -> [String] {
        var words: [String] = []
        var current = ""
        var quote: Character?
        var inWord = false
        for character in text {
            if let open = quote {
                if character == open { quote = nil } else { current.append(character) }
            } else if character == "'" || character == "\"" {
                quote = character
                inWord = true
            } else if character.isWhitespace {
                if inWord { words.append(current); current = ""; inWord = false }
            } else {
                current.append(character)
                inWord = true
            }
        }
        if inWord { words.append(current) }
        return words
    }
}

public enum InterpreterPayload: Sendable, Equatable {
    /// A script file the interpreter will run.
    case script(String)
    /// An inline command body passed with `-c` / `-e`, or the command line of a
    /// tool such as `curl` or `ssh` that acts on its own arguments.
    case inlineScript(String)

    public var scriptPath: String? {
        if case .script(let path) = self { return path }
        return nil
    }

    public var displayText: String {
        switch self {
        case .script(let path): return path
        case .inlineScript(let body): return body
        }
    }
}

// MARK: - System commands

/// `launchctl`, `defaults` and `open`: Apple tools that perform a named operation.
///
/// Most uses are routine administration (`launchctl limit maxfiles`,
/// `defaults write`). A few start or hide other code, and only those are findings.
enum SystemCommands {

    struct Finding: Equatable {
        let level: RiskLevel
        let reason: String
    }

    private static func tool(_ executable: String) -> String? {
        let name = (executable as NSString).lastPathComponent
        return ["launchctl", "defaults", "open"].contains(name) ? name : nil
    }

    /// The command `launchctl asuser`, `bsexec` or `submit` hands off to.
    static func wrappedCommand(executable: String, arguments: [String]) -> [String]? {
        guard tool(executable) == "launchctl", let verb = arguments.first else { return nil }
        let rest = Array(arguments.dropFirst())
        switch verb {
        case "asuser", "bsexec":
            return rest.count > 1 ? Array(rest.dropFirst()) : nil
        case "submit":
            guard let separator = rest.firstIndex(of: "--"), separator + 1 < rest.count else {
                return nil
            }
            return Array(rest[(separator + 1)...])
        default:
            return nil
        }
    }

    /// `arguments` excludes argv[0].
    static func finding(executable: String, arguments: [String]) -> Finding? {
        guard let tool = tool(executable), let verb = arguments.first else { return nil }
        let rest = arguments.dropFirst()

        switch tool {
        case "launchctl":
            switch verb {
            case "load", "bootstrap", "start", "kickstart", "enable":
                let target = rest.last { !$0.hasPrefix("-") } ?? "another job"
                return Finding(level: .medium, reason: "Starts another launchd job: \(target)")
            case "setenv":
                guard let name = rest.first, DangerousEnvironment.level(for: name) != nil else {
                    return nil
                }
                return Finding(level: .high,
                               reason: "Sets \(name) for every process launchd starts")
            default:
                return nil
            }

        case "defaults":
            guard let write = arguments.firstIndex(of: "write"),
                  arguments[write...].contains(where: { ["LoginHook", "LogoutHook"].contains($0) })
            else { return nil }
            return Finding(level: .high, reason: "Installs a login or logout hook")

        case "open":
            guard let target = openTarget(arguments) else { return nil }
            let trusted = ["/Applications/", "/System/"]
            let isRemote = target.contains("://") && !target.hasPrefix("file:")
            if !target.hasPrefix("/") || trusted.contains(where: { target.hasPrefix($0) }) {
                return isRemote ? Finding(level: .low, reason: "Opens \(target)") : nil
            }
            return Finding(level: .medium, reason: "Opens \(target), which was not itself verified")

        default:
            return nil
        }
    }

    private static func openTarget(_ arguments: [String]) -> String? {
        var application: String?
        var index = 0
        while index < arguments.count {
            let arg = arguments[index]
            if arg == "--args" { break }
            if arg == "-a" || arg == "-b" {
                if index + 1 < arguments.count { application = arguments[index + 1] }
                index += 2
                continue
            }
            if ["-s", "--env", "-i", "-o", "--stdin", "--stdout", "--stderr", "--arch"].contains(arg) {
                index += 2
                continue
            }
            if !arg.hasPrefix("-") { return arg }
            index += 1
        }
        return application
    }
}

/// Environment variables that make a program load code it did not ship with.
enum DangerousEnvironment {
    static func level(for name: String) -> RiskLevel? {
        switch name {
        case "DYLD_INSERT_LIBRARIES":
            return .critical
        case "DYLD_LIBRARY_PATH", "DYLD_FRAMEWORK_PATH",
             "DYLD_FALLBACK_LIBRARY_PATH", "DYLD_FALLBACK_FRAMEWORK_PATH",
             "DYLD_VERSIONED_LIBRARY_PATH", "DYLD_VERSIONED_FRAMEWORK_PATH",
             "DYLD_ROOT_PATH", "DYLD_IMAGE_SUFFIX", "DYLD_SHARED_CACHE_DIR":
            // Named rather than matched on "DYLD_": Apple's own jobs set harmless
            // tuning variables such as DYLD_PAGEIN_LINKING.
            return .high
        case "BASH_ENV", "ENV", "ZDOTDIR", "PROMPT_COMMAND",
             "PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP",
             "PERL5LIB", "PERL5OPT", "PERL5DB", "RUBYLIB", "RUBYOPT",
             "NODE_OPTIONS", "NODE_PATH", "LUA_INIT", "LUA_PATH", "LUA_CPATH",
             "PHPRC", "PHP_INI_SCAN_DIR",
             "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS",
             "GIT_SSH_COMMAND", "LD_PRELOAD":
            return .medium
        default:
            return nil
        }
    }
}
