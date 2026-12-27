import Foundation

/// Recognizes command lines that fetch and run code, or hide what they run.
///
/// Matches whole words. Plain substring search found "nc " in `rsync -a` and
/// missed `curl … | /bin/bash`.
enum CommandHeuristics {

    struct Suspicion: Equatable {
        let reason: String
        /// Fetches code *and* runs it, or runs content it first decodes. Strong
        /// enough to report wherever in the arguments it appears.
        let isRemoteExecution: Bool
    }

    private static let shells =
        #"(?:\S*/)?(?:sh|bash|zsh|dash|ksh|csh|tcsh|fish|python[\d.]*|perl[\d.]*|ruby|php|node|osascript)"#

    private static let fetches = regex([
        #"(?<![\w.-])(?:curl|wget|nscurl|nc|ncat|netcat|socat|tftp|ftp|telnet)(?![\w.-])"#,
        #"/dev/(?:tcp|udp)/"#,
        #"\burllib|\burlopen\b|\brequests\.(?:get|post)\b|\bsocket\.socket\b"#,
        #"\bnet::http\b|\blwp::|\bio::socket\b|\bopen-uri\b"#,
        #"\bnsurl|\bxmlhttprequest\b|\bfetch\s*\(|\binvoke-webrequest\b|\bopenssl\s+s_client\b"#,
    ])

    private static let executes = regex([
        #"\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:\S*/env\s+|env\s+)?"# + shells + #"(?![\w.-])"#,
        #"(?:&&|;)\s*(?:sudo\s+)?(?:"# + shells + #"|source|\.)\s"#,
        #"\b(?:sh|bash|zsh)\s+(?:-\S+\s+)*<\("#,
        #"\b(?:sh|bash|zsh|dash)\s+-\w*c\b"#,
        #"\beval\b|\bosascript\b|\bdo shell script\b"#,
        #"\bexec\s*\(|\bos\.system\b|\bsubprocess\b|\bsystem\s*\("#,
        #"\bchmod\s+(?:\+x|[0-7]*[1357][0-7]*)\b"#,
        #"\bnc(?:at)?\s+(?:\S+\s+)*-\w*e\b"#,
        #"/dev/(?:tcp|udp)/"#,
    ])

    private static let decodes = regex([
        #"\bbase64\s+(?:-\w*[dD]\b|--decode\b)"#,
        #"\bb64decode\b|\bxxd\s+-\w*r"#,
        #"\bopenssl\s+(?:enc|base64)\b.*\s-d\b"#,
        #"\bfrombase64string\b"#,
    ])

    private static let evaluates = regex([#"\beval\b"#])

    static func suspicion(in command: String) -> Suspicion? {
        guard !command.isEmpty else { return nil }
        let isFetching = matches(fetches, command)
        let isExecuting = matches(executes, command)

        if isFetching && isExecuting {
            return Suspicion(reason: "Downloads and executes remote code", isRemoteExecution: true)
        }
        if matches(decodes, command) {
            return Suspicion(reason: "Decodes and runs obfuscated content",
                             isRemoteExecution: isExecuting)
        }
        if isFetching {
            return Suspicion(reason: "Contacts the network on execution", isRemoteExecution: false)
        }
        if matches(evaluates, command) {
            return Suspicion(reason: "Evaluates dynamically constructed code",
                             isRemoteExecution: false)
        }
        return nil
    }

    private static func regex(_ alternatives: [String]) -> NSRegularExpression? {
        try? NSRegularExpression(
            pattern: alternatives.map { "(?:\($0))" }.joined(separator: "|"),
            options: [.caseInsensitive]
        )
    }

    private static func matches(_ expression: NSRegularExpression?, _ text: String) -> Bool {
        // Attacker-controlled input: bound the work.
        let sample = String(text.prefix(16 * 1024))
        let range = NSRange(sample.startIndex..., in: sample)
        return expression?.firstMatch(in: sample, range: range) != nil
    }
}
