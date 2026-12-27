import SwiftUI
import UniformTypeIdentifiers

struct ExportView: View {
    @Environment(ScanViewModel.self) private var viewModel
    @Environment(\.dismiss) private var dismiss

    /// Rendered when Export is clicked. It used to be rebuilt, on the main thread,
    /// every time this view was evaluated.
    @State private var document: ExportDocument?
    @State private var isShowingSavePanel = false
    @State private var renderTask: Task<Void, Never>?
    @State private var savedURL: URL?
    @State private var errorMessage: String?

    var body: some View {
        @Bindable var viewModel = viewModel
        VStack(alignment: .leading, spacing: 16) {
            Text("Export Scan Results")
                .font(.title2.bold())
                .accessibilityAddTraits(.isHeader)

            Picker("Format", selection: $viewModel.exportFormat) {
                ForEach(ExportFormat.allCases, id: \.self) { Text($0.displayName).tag($0) }
            }
            .pickerStyle(.segmented)
            .disabled(isRendering)

            Text(formatDescription)
                .font(.callout)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)

            // The window usually shows a filtered view, so the choice is explicit,
            // and either way the report records which filters produced it.
            Picker("Include", selection: $viewModel.exportScope) {
                Text("All \(viewModel.lastResult?.items.count ?? 0) items")
                    .tag(ExportScope.everything)
                Text("Only what the current filters show (\(viewModel.filteredItems.count))")
                    .tag(ExportScope.filtered)
                if !viewModel.selectedItemIDs.isEmpty {
                    Text("Only the selection (\(viewModel.selectedItemIDs.count))")
                        .tag(ExportScope.selection)
                }
            }
            .pickerStyle(.radioGroup)
            .disabled(isRendering)

            if viewModel.lastResult?.isPartial == true {
                message("This scan was stopped before it finished. The report says so.",
                        symbol: "exclamationmark.triangle.fill", tint: RiskLevel.medium.glyphColor)
            }
            if let savedURL {
                message("Saved to \(savedURL.lastPathComponent)",
                        symbol: "checkmark.circle.fill", tint: RiskLevel.low.glyphColor)
            }
            if let errorMessage {
                message(errorMessage, symbol: "exclamationmark.octagon.fill",
                        tint: RiskLevel.critical.glyphColor)
            }

            HStack {
                Button(savedURL == nil ? "Cancel" : "Done") { dismiss() }
                    .keyboardShortcut(.cancelAction)

                Spacer()

                if isRendering {
                    ProgressView()
                        .controlSize(.small)
                        .accessibilityLabel("Preparing the report")
                }
                if let savedURL {
                    Button("Reveal in Finder") {
                        NSWorkspace.shared.activateFileViewerSelecting([savedURL])
                    }
                }
                Button("Export…", action: export)
                    .keyboardShortcut(.defaultAction)
                    .buttonStyle(.borderedProminent)
                    .disabled(viewModel.lastResult == nil || isRendering)
            }
        }
        .padding()
        .frame(width: 440)
        .onChange(of: viewModel.exportFormat) { clearOutcome() }
        .onChange(of: viewModel.exportScope) { clearOutcome() }
        .onDisappear { renderTask?.cancel() }
        // `fileExporter` handles sheet attachment, the save panel, the error path
        // and dismissal ordering.
        .fileExporter(
            isPresented: $isShowingSavePanel,
            document: document,
            contentType: viewModel.exportFormat.contentType,
            defaultFilename: defaultFilename
        ) { result in
            document = nil
            switch result {
            case .success(let url):
                savedURL = url
                errorMessage = nil
            case .failure(let error):
                fail(error)
            }
        }
    }

    private var isRendering: Bool { renderTask != nil }

    private func message(_ text: String, symbol: String, tint: Color) -> some View {
        Label {
            Text(text).fixedSize(horizontal: false, vertical: true)
        } icon: {
            Image(systemName: symbol).foregroundStyle(tint)
        }
        .font(.callout)
    }

    // MARK: - Export

    /// Render off the main actor, then ask where to save.
    private func export() {
        guard renderTask == nil,
              let result = viewModel.resultForExport(scope: viewModel.exportScope) else { return }
        clearOutcome()
        let format = viewModel.exportFormat
        renderTask = Task {
            defer { renderTask = nil }
            do {
                let data = try await Task.detached {
                    try ReportRenderer.render(result, as: format)
                }.value
                guard !Task.isCancelled else { return }
                document = ExportDocument(data: data)
                isShowingSavePanel = true
            } catch {
                fail(error)
            }
        }
    }

    private func clearOutcome() {
        savedURL = nil
        errorMessage = nil
    }

    private func fail(_ error: Error) {
        savedURL = nil
        errorMessage = "The report could not be saved: \(error.localizedDescription)"
    }

    private var defaultFilename: String {
        let host = viewModel.lastResult?.hostname ?? "scan"
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "yyyy-MM-dd-HHmm"
        return "launchaudit-\(host.replacingOccurrences(of: "/", with: "-"))-"
            + formatter.string(from: Date())
    }

    private var formatDescription: String {
        switch viewModel.exportFormat {
        case .json:
            return "Full scan data in JSON, including a schema version and a stable "
                + "identifier per item so two scans can be compared."
        case .csv:
            return "One row per item, with risk findings and signing state. "
                + "Opens in Numbers or Excel."
        case .html:
            return "A self-contained report with a coverage summary, findings and a "
                + "risk legend — readable by someone who did not run the scan."
        }
    }
}

/// A rendered report, for `fileExporter`.
struct ExportDocument: FileDocument {
    static var readableContentTypes: [UTType] { ExportFormat.allCases.map(\.contentType) }

    let data: Data

    init(data: Data) { self.data = data }

    init(configuration: ReadConfiguration) throws {
        data = configuration.file.regularFileContents ?? Data()
    }

    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: data)
    }
}
