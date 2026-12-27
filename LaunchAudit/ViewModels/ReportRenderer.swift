import Foundation
import UniformTypeIdentifiers

enum ExportFormat: String, Sendable, CaseIterable {
    case json, csv, html

    var displayName: String {
        switch self {
        case .json: return "JSON"
        case .csv: return "CSV"
        case .html: return "HTML Report"
        }
    }

    var contentType: UTType {
        switch self {
        case .json: return .json
        case .csv: return .commaSeparatedText
        case .html: return .html
        }
    }
}

/// Which items an export contains.
enum ExportScope: Hashable, Sendable {
    case everything, filtered, selection
}

enum ReportRenderer {
    enum Failure: LocalizedError {
        case emptyReport
        var errorDescription: String? { "The report came out empty, so nothing was saved." }
    }

    /// Render a report. Slow for a full scan: call it off the main actor.
    static func render(_ result: ScanResult, as format: ExportFormat) throws -> Data {
        let data: Data
        switch format {
        case .json: data = try JSONExporter().export(result)
        case .csv: data = Data(CSVExporter().export(result).utf8)
        case .html: data = Data(HTMLExporter().export(result).utf8)
        }
        // A zero-byte file must never be reported as "Saved".
        guard !data.isEmpty else { throw Failure.emptyReport }
        return data
    }
}
