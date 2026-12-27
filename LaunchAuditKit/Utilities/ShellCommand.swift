import Foundation

/// Finds the programs a one-line shell command starts, so a cron entry can be
/// judged by what it runs instead of by the shell it is handed to.
///
/// This is not a shell. It understands quoting, separators, redirections and
/// leading assignments, which covers crontab lines as people write them; anything
/// it cannot place is left out, never guessed at.
enum ShellCommand {

    struct Target: Hashable {
        let path: String
        /// Read by an interpreter, as opposed to being executed directly.
        let isInterpreted: Bool
    }

    private static let maximumDepth = 4

    /// Words that may stand in front of a command without being one.
    private static let prefixes: Set<String> = [
        "if", "then", "else", "elif", "while", "until", "do", "!", "{", "time",
        "exec", "command", "builtin",
    ]

    /// Absolute paths of the programs and scripts `command` starts, in order.
    /// `home` is what `~` and `$HOME` stand for.
    static func targets(in command: String, home: String?) -> [Target] {
        var found: [Target] = []
        collect(command, home: home, depth: 0, into: &found)
        var seen = Set<Target>()
        return found.filter { seen.insert($0).inserted }
    }

    private static func collect(
        _ command: String, home: String?, depth: Int, into found: inout [Target]
    ) {
        guard depth < maximumDepth else { return }
        for words in simpleCommands(in: command) {
            let words = words
                .drop { prefixes.contains($0) || isAssignment($0) }
                .map { expandHome($0, home) }
            guard let program = words.first else { continue }

            if Interpreters.isInterpreter(program) {
                let resolution = Interpreters.resolve(
                    interpreter: program, arguments: words, convention: .includesProcessName
                )
                switch resolution.kind {
                case .script(let path) where path.hasPrefix("/"):
                    found.append(Target(path: path, isInterpreted: true))
                case .command(let path) where path.hasPrefix("/"):
                    found.append(Target(path: path, isInterpreted: false))
                case .inline(let body):
                    collect(body, home: home, depth: depth + 1, into: &found)
                default:
                    break
                }
            }
            if program.hasPrefix("/") {
                found.append(Target(path: program, isInterpreted: false))
            }
        }
    }

    private static func isAssignment(_ word: String) -> Bool {
        guard let equals = word.firstIndex(of: "="), equals != word.startIndex else { return false }
        return word[..<equals].allSatisfy { $0 == "_" || ($0.isASCII && ($0.isLetter || $0.isNumber)) }
    }

    private static func expandHome(_ word: String, _ home: String?) -> String {
        guard let home else { return word }
        for prefix in ["~/", "$HOME/", "${HOME}/"] where word.hasPrefix(prefix) {
            return home + "/" + word.dropFirst(prefix.count)
        }
        return word
    }

    /// Split into simple commands, each a list of words. Redirection targets are
    /// dropped: `>> /tmp/job.log` is where output goes, not something that runs.
    static func simpleCommands(in text: String) -> [[String]] {
        var commands: [[String]] = []
        var words: [String] = []
        var word = ""
        var hasWord = false
        var skipsNextWord = false
        var quote: Character?

        func endWord() {
            guard hasWord else { return }
            if skipsNextWord { skipsNextWord = false } else { words.append(word) }
            word = ""
            hasWord = false
        }
        func endCommand() {
            endWord()
            skipsNextWord = false
            if !words.isEmpty { commands.append(words) }
            words = []
        }

        // Attacker-controlled input: bound the work.
        let characters = Array(text.prefix(16 * 1024))
        var index = 0
        while index < characters.count {
            let character = characters[index]
            index += 1
            if let open = quote {
                if character == open {
                    quote = nil
                } else if character == "\\", open == "\"", index < characters.count {
                    word.append(characters[index])
                    index += 1
                } else {
                    word.append(character)
                }
                continue
            }
            switch character {
            case "'", "\"":
                quote = character
                hasWord = true
            case "\\":
                guard index < characters.count else { break }
                word.append(characters[index])
                hasWord = true
                index += 1
            case ">", "<":
                // A file descriptor number belongs to the redirection.
                if hasWord, word.allSatisfy(\.isNumber) { word = ""; hasWord = false }
                endWord()
                while index < characters.count, ">&<|".contains(characters[index]) { index += 1 }
                skipsNextWord = true
            case "&" where index < characters.count && characters[index] == ">":
                endWord()
            case ";", "|", "&", "\n", "(", ")", "`":
                endCommand()
            case " ", "\t":
                endWord()
            default:
                word.append(character)
                hasWord = true
            }
        }
        endCommand()
        return commands
    }
}
