import Foundation

public struct ShellProfileScanner: PersistenceScanner {
    public let category = PersistenceCategory.shellProfiles
    public let requiresPrivilege = false

    /// System-wide shell initialization files.
    private static let systemPaths = [
        "/etc/profile",
        "/etc/bashrc",
        "/etc/bash_profile",
        "/etc/bash.bashrc",
        "/etc/zshrc",
        "/etc/zshenv",
        "/etc/zprofile",
        "/etc/zlogin",
        "/etc/zlogout",
        "/etc/csh.cshrc",
        "/etc/csh.login",
        "/etc/csh.logout",
        // Executed on every inbound SSH session.
        "/etc/ssh/sshrc",
    ]

    /// Per-user files, relative to a home directory.
    ///
    /// The original list covered bash and zsh login paths only. Added here:
    /// logout hooks (`.zlogout`, `.bash_logout`), csh/tcsh, fish (including the
    /// auto-sourced `conf.d`), and `~/.ssh/rc`, which runs on every inbound SSH
    /// session.
    private static let userSuffixes = [
        ".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".profile",
        ".zshrc", ".zshenv", ".zprofile", ".zlogin", ".zlogout",
        ".cshrc", ".tcshrc", ".login", ".logout",
        ".config/fish/config.fish",
        ".ssh/rc",
    ]

    /// Directories whose contents are auto-sourced.
    private static let userDirectorySuffixes = [".config/fish/conf.d"]

    /// `path_helper` appends the directories listed here to `PATH` at login-shell
    /// start, after those in `/etc/paths`. A command that exists nowhere earlier is
    /// then found in them.
    private static let pathHelperDirectories = ["/etc/paths.d", "/etc/manpaths.d"]

    /// The base of every login shell's `PATH`, in order. An entry placed before
    /// `/usr/bin` shadows system commands.
    private static let pathsFile = "/etc/paths"

    /// Entries Apple has shipped in `/etc/paths`.
    private static let stockPathEntries: Set<String> = [
        "/usr/local/bin", "/System/Cryptexes/App/usr/bin",
        "/usr/bin", "/bin", "/usr/sbin", "/sbin",
    ]

    public var scanPaths: [String] {
        var paths = Self.systemPaths
        paths.append(Self.pathsFile)
        paths += Self.pathHelperDirectories
        for (_, home) in PathUtilities.scannableHomeDirectories() {
            paths += Self.userSuffixes.map { (home as NSString).appendingPathComponent($0) }
            paths += Self.userDirectorySuffixes.map {
                (home as NSString).appendingPathComponent($0)
            }
        }
        return paths
    }

    public init() {}

    private static let evalSubstitution = "Eval with command substitution"
    private static let evalBacktick = "Eval with backtick substitution"

    /// On its own an `eval "$(tool init)"` is how pyenv, direnv and most version
    /// managers install themselves: worth reading, but not evidence of an attack.
    static func riskLevel(for reasons: [String]) -> RiskLevel {
        if reasons.isEmpty { return .informational }
        return reasons.allSatisfy { $0 == evalSubstitution || $0 == evalBacktick }
            ? .medium : .high
    }

    /// Patterns that indicate potentially suspicious content in shell profiles.
    private static let suspiciousPatterns: [(pattern: String, reason: String)] = [
        ("curl.*\\|.*sh", "Downloads and executes remote script"),
        ("wget.*\\|.*sh", "Downloads and executes remote script"),
        ("curl.*\\|.*bash", "Downloads and pipes to bash"),
        ("base64.*(decode|-d\\b)", "Base64 decoding (potential obfuscation)"),
        ("\\b(eval|(ba|z)?sh\\s+-c)\\b.*\\b(curl|wget)\\b", "Evaluates downloaded code"),
        ("eval.*\\$\\(", evalSubstitution),
        ("eval.*`", evalBacktick),
        ("nc\\s+-l", "Netcat listener (potential reverse shell)"),
        ("ncat.*-e", "Ncat with execute (potential reverse shell)"),
        ("/dev/tcp/", "Bash TCP redirection (potential reverse shell)"),
        ("python.*-c.*import.*socket", "Python socket code (potential reverse shell)"),
        ("DYLD_INSERT_LIBRARIES", "Dynamic library injection variable"),
        ("DYLD_FRAMEWORK_PATH|DYLD_LIBRARY_PATH", "Dynamic loader path override"),
        ("launchctl\\s+(load|bootstrap|enable)", "Loads launchd jobs from a shell profile"),
        ("osascript.*-e", "AppleScript execution from shell"),
        ("openssl.*enc", "OpenSSL encryption/decryption (potential obfuscation)"),
        ("(^|\\s)(source|\\.)\\s+[\"']?(/tmp/|/var/tmp/|/private/tmp/)",
         "Sources a script from a world-writable directory"),
        ("\\bhistory\\s+-c\\b|unset\\s+HISTFILE|HISTFILE=/dev/null",
         "Disables or clears shell history"),
        ("chflags\\s+hidden|\\bxattr\\s+-d\\b", "Hides files or strips quarantine attributes"),
    ]

    /// Pre-compiled regexes — built once at process startup.
    private static let compiledPatterns: [(NSRegularExpression, String)] = {
        suspiciousPatterns.compactMap { entry in
            guard let regex = try? NSRegularExpression(
                pattern: entry.pattern, options: [.caseInsensitive]
            ) else { return nil }
            return (regex, entry.reason)
        }
    }()

    /// Reasons a profile's *code* looks suspicious. Comments are ignored, and so are
    /// the exact `eval` lines that macOS and Homebrew themselves install.
    static func suspiciousReasons(in content: String) -> [String] {
        let code = strippingComments(content)
            .components(separatedBy: .newlines)
            .filter { !isKnownSafeEval($0) }
            .joined(separator: "\n")
        let range = NSRange(location: 0, length: (code as NSString).length)
        var reasons: [String] = []
        for (regex, reason) in compiledPatterns
        where !reasons.contains(reason) && regex.firstMatch(in: code, range: range) != nil {
            reasons.append(reason)
        }
        for entry in pathAdditions(in: code) where isUnsafePathEntry(entry) {
            reasons.append("Adds a world-writable or temporary directory to PATH: \(entry)")
        }
        return reasons
    }

    // MARK: - Shell text

    /// Remove comments and join continued lines.
    ///
    /// Quotes are tracked across the whole file and here-document bodies are left
    /// alone, so a `#` inside a string never hides the code after it.
    static func strippingComments(_ content: String) -> String {
        var output = ""
        var quote: Character?
        var wordStart = true
        var pendingHeredocs: [(delimiter: String, stripTabs: Bool)] = []
        // `Character` treats "\r\n" as one element, so normalize first.
        let text = Array(content.replacingOccurrences(of: "\r\n", with: "\n"))
        var index = 0

        while index < text.count {
            let character = text[index]

            if character == "\\", quote != "'" {
                if index + 1 < text.count, text[index + 1] == "\n" {
                    // Continuation: `curl … \` + `| sh` is one command.
                    output.append(" ")
                } else {
                    output.append(character)
                    if index + 1 < text.count { output.append(text[index + 1]) }
                    wordStart = false
                }
                index += 2
                continue
            }

            if let open = quote {
                if character == open { quote = nil }
                output.append(character)
                index += 1
                continue
            }

            switch character {
            case "'", "\"":
                quote = character
                wordStart = false
            case "#" where wordStart:
                while index < text.count, text[index] != "\n" { index += 1 }
                continue
            case "<" where heredoc(at: index, in: text) != nil:
                if let found = heredoc(at: index, in: text) {
                    pendingHeredocs.append((found.delimiter, found.stripTabs))
                    output += String(text[index..<found.end])
                    index = found.end
                    wordStart = false
                    continue
                }
            case "\n":
                output.append(character)
                index += 1
                for pending in pendingHeredocs {
                    while index < text.count {
                        let end = text[index...].firstIndex(of: "\n") ?? text.count
                        let line = String(text[index..<end])
                        output += line + "\n"
                        index = min(end + 1, text.count)
                        let candidate = pending.stripTabs ? String(line.drop { $0 == "\t" }) : line
                        if candidate == pending.delimiter { break }
                    }
                }
                pendingHeredocs = []
                wordStart = true
                continue
            default:
                wordStart = character.isWhitespace || ";&|()".contains(character)
            }
            output.append(character)
            index += 1
        }
        return output
    }

    /// Parse `<<WORD`, `<<-WORD` or a quoted form at `start`. `<<<` is a
    /// here-string, which has no body.
    private static func heredoc(
        at start: Int, in text: [Character]
    ) -> (delimiter: String, stripTabs: Bool, end: Int)? {
        guard start + 2 < text.count, text[start + 1] == "<", text[start + 2] != "<",
              start == 0 || text[start - 1] != "<" else { return nil }
        var index = start + 2
        let stripTabs = text[index] == "-"
        if stripTabs { index += 1 }
        while index < text.count, text[index] == " " || text[index] == "\t" { index += 1 }
        var delimiter = ""
        while index < text.count, !text[index].isWhitespace, !";&|()<>".contains(text[index]) {
            if !"'\"\\".contains(text[index]) { delimiter.append(text[index]) }
            index += 1
        }
        // `$((1 << 4))` is arithmetic, not a here-document.
        guard let first = delimiter.first, first.isLetter || first == "_" else { return nil }
        return (delimiter, stripTabs, index)
    }

    /// The `eval` lines `path_helper` and Homebrew document, matched whole so that
    /// nothing can be appended to one.
    private static func isKnownSafeEval(_ line: String) -> Bool {
        let helper = "/usr/libexec/path_helper( -[sc])?"
        let brew = "(/opt/homebrew|/usr/local)/bin/brew shellenv( (bash|zsh|sh|csh|tcsh|fish))?"
        return ["eval `\(helper)`", "eval \"\\$\\(\(helper)\\)\"", "eval \"\\$\\(\(brew)\\)\""]
            .contains { matchesWholeLine(line, $0) }
    }

    private static func matchesWholeLine(_ line: String, _ pattern: String) -> Bool {
        line.range(of: "^\\s*(?:" + pattern + ")\\s*;?\\s*$", options: .regularExpression) != nil
    }

    // MARK: - PATH

    private static let pathAssignmentRegexes: [NSRegularExpression] = [
        // PATH=…, with or without export; the value may be quoted.
        #"(?:^|[\s;&|({])PATH\+?=("[^"\n]*"|'[^'\n]*'|[^\s;&|)]*)"#,
        // zsh: path=(…), path+=(…)
        #"(?:^|[\s;&|({])path\+?=\(([^)]*)\)"#,
        // csh: setenv PATH …, set path = (…)
        #"\bsetenv\s+PATH\s+([^\n;]+)"#,
        #"\bset\s+path\s*=\s*\(([^)]*)\)"#,
        // fish: set -gx PATH …, fish_add_path …
        #"\bset\s+(?:-\w+\s+)+PATH\s+([^\n;]+)"#,
        #"\bfish_add_path\s+([^\n;]+)"#,
    ].compactMap { try? NSRegularExpression(pattern: $0, options: [.anchorsMatchLines]) }

    /// Absolute directories a profile puts on `PATH`.
    static func pathAdditions(in code: String) -> [String] {
        let source = code as NSString
        var entries: [String] = []
        for regex in pathAssignmentRegexes {
            for match in regex.matches(in: code, range: NSRange(location: 0, length: source.length)) {
                let value = source.substring(with: match.range(at: 1))
                for piece in value.components(separatedBy: CharacterSet(charactersIn: ": \t\n\"'"))
                where piece.hasPrefix("/") && !entries.contains(piece) {
                    entries.append(piece)
                }
            }
        }
        return entries
    }

    /// Whether anyone could put a command in this directory. The question is about
    /// the directory itself, so ask about a file inside it.
    private static func isUnsafePathEntry(_ directory: String) -> Bool {
        PathUtilities.isInWorldWritableDirectory(
            (directory as NSString).appendingPathComponent("command")
        )
    }

    public func scan() async throws -> ScanOutcome {
        var outcome = ScanOutcome()
        var seenCanonicalPaths = Set<String>()

        var targets: [(path: String, owner: ItemOwner, zdotdir: String?)] =
            Self.systemPaths.map { ($0, .system, nil) }

        for (user, home) in PathUtilities.scannableHomeDirectories() {
            // ZDOTDIR relocates the zsh configuration. Without resolving it, the
            // real `.zshrc` is somewhere else and the scanner reads files that are
            // not the ones being executed.
            let zsh = Self.resolveZDOTDIR(home: home)
            if let unresolved = zsh.unresolved {
                outcome.errors.append(ScanError(
                    category: category,
                    message: "ZDOTDIR for \(user) is computed at run time (\(unresolved)), so "
                        + "the zsh files actually used could not be located",
                    isPermissionDenied: false,
                    lostCoverage: true
                ))
            }
            for suffix in Self.userSuffixes {
                // Only the zsh dotfiles honor ZDOTDIR.
                let base: String = {
                    if suffix == ".zshenv" { return zsh.environmentDirectory }
                    return suffix.hasPrefix(".z") ? zsh.directory : home
                }()
                targets.append((
                    (base as NSString).appendingPathComponent(suffix), .user(user),
                    base == home ? nil : base
                ))
            }
            for directory in Self.userDirectorySuffixes {
                let full = (home as NSString).appendingPathComponent(directory)
                let (files, errors) = entries(in: full)
                outcome.errors += errors
                targets += files.map { ($0, .user(user), nil) }
            }
        }

        for (path, owner, zdotdir) in targets {
            guard PathStatus.of(path) != .absent else { continue }

            // Resolve symlinks and normalize so the same underlying file is
            // never reported twice (e.g. /etc/zshrc -> /private/etc/zshrc).
            let canonicalPath = (path as NSString).resolvingSymlinksInPath
            guard seenCanonicalPaths.insert(canonicalPath).inserted else { continue }

            let filename = (path as NSString).lastPathComponent
            let isSystem = path.hasPrefix("/etc/") || path.hasPrefix("/private/etc/")

            // Size is checked before reading rather than after loading the file.
            let byteSize = SafeRead.size(atPath: path)

            let content: String
            do {
                content = try SafeRead.text(atPath: path, maxBytes: 2 * 1024 * 1024)
            } catch {
                outcome.errors.append(scanError(error, path: path))
                continue
            }

            var riskReasons = Self.suspiciousReasons(in: content)
            var riskLevel = Self.riskLevel(for: riskReasons)

            // Suspicious content vetoes stock classification. Previously the
            // stock check ran *first* and `continue`d on a match, so a
            // `~/.zshrc` whose only line was `source ~/.payload` was never
            // even turned into an item.
            if riskReasons.isEmpty, isSystem, Self.isStockProfile(content) { continue }

            if let byteSize, byteSize > 50_000 {
                riskReasons.append("Unusually large shell profile (\(byteSize) bytes)")
                riskLevel = max(riskLevel, .medium)
            }

            let displayName = isSystem ? "\(filename) (system)" : filename

            let shellType: String = {
                let lower = path.lowercased()
                if lower.contains("fish") { return "fish" }
                if lower.contains("zsh") || lower.contains(".z") { return "zsh" }
                if lower.contains("bash") { return "bash" }
                if lower.contains("csh") { return "csh" }
                if lower.contains("ssh") { return "ssh" }
                return "sh"
            }()

            var metadata: [String: PlistValue] = [
                "ShellType": .string(shellType),
                "Scope": .string(isSystem ? "system" : "user"),
            ]
            if let byteSize { metadata["SizeBytes"] = .string("\(byteSize)") }
            if let zdotdir { metadata["ZDOTDIR"] = .string(zdotdir) }

            outcome.items.append(PersistenceItem(
                category: category,
                name: displayName,
                configPath: path,
                executablePath: nil,
                isEnabled: true,
                runContext: .login,
                owner: owner,
                riskLevel: riskLevel,
                riskReasons: riskReasons,
                timestamps: PathUtilities.timestamps(for: path),
                rawMetadata: metadata
            ))
        }

        scanPathHelperFiles(into: &outcome)
        return outcome
    }

    /// `/etc/paths` and the `paths.d` / `manpaths.d` drop-ins.
    private func scanPathHelperFiles(into outcome: inout ScanOutcome) {
        var files: [String] = PathStatus.of(Self.pathsFile) == .absent ? [] : [Self.pathsFile]
        for directory in Self.pathHelperDirectories {
            let (dropIns, errors) = entries(in: directory)
            outcome.errors += errors
            files += dropIns
        }

        for file in files {
            let content: String
            do {
                content = try SafeRead.text(atPath: file, maxBytes: 64 * 1024)
            } catch {
                outcome.errors.append(scanError(error, path: file))
                continue
            }
            let isBase = file == Self.pathsFile
            let paths = Self.pathHelperEntries(content)
            // An untouched `/etc/paths` is not worth a row, like a stock profile.
            if isBase, paths.allSatisfy(Self.stockPathEntries.contains) { continue }

            let finding = Self.assessPathHelperEntries(paths, isBase: isBase)
            let directory = ((file as NSString).deletingLastPathComponent as NSString)
                .lastPathComponent
            outcome.items.append(PersistenceItem(
                category: category,
                name: "\(directory)/\((file as NSString).lastPathComponent)",
                configPath: file,
                isEnabled: true,
                runContext: .login,
                owner: .system,
                riskLevel: finding.level,
                riskReasons: finding.reasons,
                timestamps: PathUtilities.timestamps(for: file),
                rawMetadata: [
                    "Type": .string(isBase ? "path_helper base list" : "path_helper drop-in"),
                    "Entries": .array(paths.map { .string($0) }),
                ]
            ))
        }
    }

    static func pathHelperEntries(_ content: String) -> [String] {
        content.components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
    }

    /// Judge the directories a path_helper file contributes.
    ///
    /// - Parameter isWritable: whether a non-root account can write the directory.
    static func assessPathHelperEntries(
        _ paths: [String],
        isBase: Bool,
        isWritable: (String) -> Bool = {
            PathUtilities.isWritableByNonRoot($0) && !PathUtilities.isAppleOwnedPath($0)
        }
    ) -> (level: RiskLevel, reasons: [String]) {
        var level = RiskLevel.informational
        var reasons: [String] = []
        let firstSystem = paths.firstIndex(of: "/usr/bin")

        for (index, entry) in paths.enumerated() {
            // `/usr/local/bin` is commonly user-writable, and Apple lists it itself.
            if isBase, stockPathEntries.contains(entry) { continue }
            let isUnsafe = isUnsafePathEntry(entry)
            guard isUnsafe || isWritable(entry) else { continue }

            if isBase, let firstSystem, index < firstSystem {
                reasons.append(
                    "Puts a user-writable directory ahead of the system directories in PATH, "
                        + "so it can replace system commands: \(entry)"
                )
                level = .high
            } else {
                reasons.append("Appends a user-writable directory to PATH: \(entry)")
                level = max(level, isUnsafe ? .high : .medium)
            }
        }
        return (level, reasons)
    }

    // MARK: - ZDOTDIR

    struct ZshLocation: Equatable {
        /// Where `.zshenv` is read from. Only `/etc/zshenv` can move it.
        var environmentDirectory: String
        /// Where `.zprofile`, `.zshrc`, `.zlogin` and `.zlogout` are read from.
        var directory: String
        /// The assigned text, when it depends on something evaluated at run time.
        var unresolved: String?
    }

    /// Follow zsh's own order for one user: `/etc/zshenv`, then that user's
    /// `.zshenv`, then `/etc/zprofile`.
    static func resolveZDOTDIR(
        home: String,
        systemEnvironment: String = "/etc/zshenv",
        systemProfile: String = "/etc/zprofile"
    ) -> ZshLocation {
        var location = ZshLocation(environmentDirectory: home, directory: home, unresolved: nil)

        func apply(_ file: String) {
            // Unreadable files are reported when they are scanned as targets.
            guard let content = try? SafeRead.text(atPath: file, maxBytes: 2 * 1024 * 1024),
                  let assigned = assignedZDOTDIR(in: content) else { return }
            if let directory = expandZDOTDIR(assigned, home: home) {
                location.directory = directory
                location.unresolved = nil
            } else {
                location.unresolved = assigned
            }
        }

        apply(systemEnvironment)
        location.environmentDirectory = location.directory
        apply((location.directory as NSString).appendingPathComponent(".zshenv"))
        apply(systemProfile)
        return location
    }

    /// The last value assigned to `ZDOTDIR`, unquoted but not expanded.
    static func assignedZDOTDIR(in content: String) -> String? {
        let code = strippingComments(content)
        let pattern = #"(?:^|[\s;&|({])ZDOTDIR=("[^"\n]*"|'[^'\n]*'|[^\s;&|)]*)"#
        guard let regex = try? NSRegularExpression(pattern: pattern, options: .anchorsMatchLines),
              let match = regex.matches(
                  in: code, range: NSRange(location: 0, length: (code as NSString).length)
              ).last else { return nil }
        let value = (code as NSString).substring(with: match.range(at: 1))
            .trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
        return value.isEmpty ? nil : value
    }

    /// Expand the forms found in practice, against *this user's* home. Returns nil
    /// when the value depends on anything else.
    static func expandZDOTDIR(_ value: String, home: String) -> String? {
        var result = value
        let configHome = (home as NSString).appendingPathComponent(".config")
        // `${XDG_CONFIG_HOME:-…}` and friends: use the fallback.
        if let regex = try? NSRegularExpression(pattern: #"\$\{\w+:?-([^{}]*)\}"#) {
            result = regex.stringByReplacingMatches(
                in: result, range: NSRange(location: 0, length: (result as NSString).length),
                withTemplate: "$1"
            )
        }
        for (name, replacement) in [("HOME", home), ("XDG_CONFIG_HOME", configHome)] {
            result = result
                .replacingOccurrences(of: "${\(name)}", with: replacement)
                .replacingOccurrences(
                    of: "\\$\(name)(?![A-Za-z0-9_])",
                    with: NSRegularExpression.escapedTemplate(for: replacement),
                    options: .regularExpression
                )
        }
        if result == "~" || result.hasPrefix("~/") { result = home + result.dropFirst() }
        guard result.hasPrefix("/"), !result.contains("$"), !result.contains("`") else { return nil }
        while result.count > 1, result.hasSuffix("/") { result.removeLast() }
        return result
    }

    // MARK: - Stock Profile Detection

    /// Returns `true` when the file content is a stock/default shell profile.
    ///
    /// Applied **only** to files under `/etc`, and only after the suspicious-content
    /// check has come back clean. It used to be applied to user dotfiles too, where
    /// the unanchored patterns below matched far too much: `source /tmp/evil.sh`,
    /// `typeset -x EVIL=1` and even `find / -exec curl …` (the bare `fi` pattern
    /// matches `find`) all classified as stock and were dropped without analysis.
    static func isStockProfile(_ content: String) -> Bool {
        strippingComments(content).components(separatedBy: .newlines).allSatisfy { line in
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            return trimmed.isEmpty || isKnownDefaultLine(trimmed)
        }
    }

    /// Lines Apple ships verbatim in the `/etc` profiles, macOS 14 to 27.
    private static let stockLines: Set<String> = [
        // Structure
        "fi", "else", "then", "done", "esac", "return", "endif", "}", "{",
        // /etc/profile and /etc/zprofile
        "if [ -x /usr/libexec/path_helper ]; then",
        #"if [ "${BASH-no}" != "no" ]; then"#,
        "[ -r /etc/bashrc ] && . /etc/bashrc",
        #"if [ -z "$LANG" ]; then"#,
        // /etc/bashrc
        #"if [ -z "$PS1" ]; then"#,
        "shopt -s checkwinsize",
        #"[ -r "/etc/bashrc_$TERM_PROGRAM" ] && . "/etc/bashrc_$TERM_PROGRAM""#,
        // /etc/zshrc
        #"if [[ ! -x /usr/bin/locale ]] || [[ "$(locale LC_CTYPE)" == "UTF-8" ]]; then"#,
        "disable log",
        "HISTFILE=${ZDOTDIR:-$HOME}/.zsh_history",
        "if [[ -r ${ZDOTDIR:-$HOME}/.zkbd/${TERM}-${VENDOR} ]] ; then",
        "source ${ZDOTDIR:-$HOME}/.zkbd/${TERM}-${VENDOR}",
        "typeset -g -A key",
        #"[ -r "/etc/zshrc_$TERM_PROGRAM" ] && . "/etc/zshrc_$TERM_PROGRAM""#,
        // /etc/csh.cshrc and /etc/csh.login
        "if ($?prompt) then",
        "if ($?tcsh) then",
        #"set promptchars = "%#""#,
        #"set prompt = "[%m:%c3] %n%# ""#,
        #"set prompt = "[%m:%c3] `id -nu`%# ""#,
        "if ( -x /usr/libexec/path_helper ) then",
    ]

    /// Harmless settings whose values vary. None can hold a command separator, a
    /// substitution or a second statement.
    private static let stockPatterns: [String] = [
        #"PS1=(?:'[^'`;&|()<>]*'|"[^"`;&|()<>]*"|[^\s"'`;&|()<>]*)"#,
        #"(?:un)?setopt [A-Za-z_ ]+"#,
        #"(?:HISTSIZE|SAVEHIST)=[0-9]*"#,
        #"export LANG=[A-Za-z0-9_.-]*"#,
        #"autoload -Uz? [A-Za-z_ -]+"#,
        #"bindkey -[ev]"#,
        #"\[\[ -n "\$terminfo\[[a-z0-9]+\]" \]\] && key\[[A-Za-z0-9]+\]=\$terminfo\[[a-z0-9]+\]"#,
        #"\[\[ -n \$\{key\[[A-Za-z0-9]+\]\} \]\] && bindkey "\$\{key\[[A-Za-z0-9]+\]\}" [a-z-]+"#,
    ]

    /// Whether a line is stock boilerplate.
    ///
    /// The whole line has to match. Patterns that anchored only the start, or that
    /// ended in `.*`, accepted `PS1=x; /tmp/evil &`.
    static func isKnownDefaultLine(_ line: String) -> Bool {
        let trimmed = line.trimmingCharacters(in: .whitespaces)
        if stockLines.contains(trimmed) || isKnownSafeEval(trimmed) { return true }
        if stockPatterns.contains(where: { matchesWholeLine(trimmed, $0) }) { return true }

        // A PATH assignment is stock only if it adds nothing but system directories.
        guard matchesWholeLine(trimmed, #"(?:export )?PATH="?[A-Za-z0-9_:/.${}-]*"?"#),
              let equals = trimmed.firstIndex(of: "=") else { return false }
        return trimmed[trimmed.index(after: equals)...]
            .trimmingCharacters(in: CharacterSet(charactersIn: "\"; "))
            .components(separatedBy: ":")
            .allSatisfy { stockPathEntries.contains($0) || $0 == "$PATH" || $0 == "${PATH}" }
    }
}
