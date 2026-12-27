import Foundation

public struct CSVExporter: Sendable {

    public init() {}

    public func export(_ result: ScanResult) -> String {
        var lines: [String] = []

        // Header
        lines.append([
            "Stable ID", "Category", "ATT&CK", "Name", "Label", "Risk Level", "Status",
            "Signed", "Notarized", "Ad-hoc", "Team ID", "Source",
            "Executable Path", "Interpreted Payload", "Config Path", "Run Context",
            "Owner", "Arguments", "Risk Reasons", "Mitigating Factors",
            "Risky Entitlements", "Created", "Modified",
            // Added later: new columns go at the end, so existing readers keep theirs.
            "Signature Status", "Notarization Status", "Claimed Team ID (unverified)",
            "Partial Scan",
        ].map { escapeCSV($0) }.joined(separator: ","))

        // Data rows
        for item in result.items {
            let signing = item.signingInfo
            let fields: [String] = [
                item.stableID,
                item.category.displayName,
                item.category.attackTechniques.joined(separator: " "),
                item.name,
                item.label ?? "",
                item.riskLevel.displayName,
                item.isEnabled ? "Enabled" : "Disabled",
                // Three states, named explicitly. An empty cell for "never verified"
                // was indistinguishable from "no data".
                item.signatureSummary == .unverified
                    ? "Not verified" : (signing?.isSigned == true ? "Yes" : "No"),
                signing?.isNotarized == true ? "Yes" : "",
                signing?.isAdHocSigned == true ? "Yes" : "",
                signing?.teamIdentifier ?? "",
                item.source.displayName,
                item.executablePath ?? "",
                item.interpretedPayload?.displayText ?? "",
                item.configPath ?? "",
                item.runContext.rawValue,
                item.owner.displayName,
                item.arguments.joined(separator: " "),
                item.riskReasons.joined(separator: "; "),
                item.riskMitigations.joined(separator: "; "),
                (signing?.entitlements ?? []).joined(separator: "; "),
                item.timestamps.created?.formatted(.iso8601) ?? "",
                item.timestamps.modified?.formatted(.iso8601) ?? "",
                signing?.status.displayName ?? "Not verified",
                signing?.notarization.displayName ?? "",
                signing?.claimedTeamIdentifier ?? "",
                result.isPartial ? "Yes" : "No",
            ]
            lines.append(fields.map { escapeCSV($0) }.joined(separator: ","))
        }

        // A UTF-8 BOM so Excel does not mangle non-ASCII names.
        return "\u{FEFF}" + lines.joined(separator: "\r\n") + "\r\n"
    }

    /// Escape a value for CSV, and neutralize spreadsheet formula triggers.
    ///
    /// RFC 4180 quoting alone is not enough. Every text field here originates in a
    /// file an attacker may control — `item.name` is the launchd `Label` — and a
    /// value beginning `=`, `+`, `-`, `@`, tab or CR is executed as a formula when
    /// the report is opened in Excel or Numbers. `=HYPERLINK(...)` exfiltrates the
    /// surrounding rows on a single click; legacy DDE payloads reach code execution.
    /// None of those payloads need to contain a comma or a quote, so they used to be
    /// emitted completely unguarded.
    ///
    /// Prefixing with an apostrophe forces the cell to be read as text.
    ///
    /// Everything here is decided on unicode scalars. `String.contains` compares
    /// grapheme clusters, so `","` + U+0301 was not seen as a comma, and CRLF — one
    /// `Character` in Swift — was seen as neither `\r` nor `\n`. Spreadsheets split
    /// on code points, so both shifted columns or rows.
    func escapeCSV(_ value: String) -> String {
        var out = String.UnicodeScalarView()
        var needsQuotes = false

        if let first = value.unicodeScalars.first,
           "=+-@\t\r".unicodeScalars.contains(first) {
            out.append("'")
        }
        for scalar in value.unicodeScalars {
            switch scalar {
            case "\"":
                needsQuotes = true
                out.append("\"")
                out.append("\"")
            // `\r` is included: a bare carriage return splits the row for strict
            // readers.
            case ",", "\n", "\r":
                needsQuotes = true
                out.append(scalar)
            default:
                out.append(scalar)
            }
        }
        guard needsQuotes else { return String(out) }
        return "\"" + String(out) + "\""
    }
}
