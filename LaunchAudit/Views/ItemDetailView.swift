import SwiftUI

/// The inspector's content for one item. The only detail view: a separate popover
/// used to show more of the configuration and less of the assessment.
struct ItemDetailView: View {
    let item: PersistenceItem

    /// Checked off the main actor when the item appears; `true` until then.
    @State private var canReveal = true

    private var revealPath: String? { item.configPath ?? item.executablePath }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                header
                Divider()
                riskSection
                identitySection
                pathsSection
                signingSection
                ForEach(MetadataSection.sections(for: item), id: \.title) { section in
                    MetadataGroup(title: section.title, rows: section.rows, isExpanded: true)
                }
                if let path = FilePreview.path(for: item) {
                    FilePreviewGroup(path: path)
                }
                aboutSection
                timestampsSection
                if !item.rawMetadata.isEmpty {
                    MetadataGroup(
                        title: "Raw Metadata",
                        rows: item.rawMetadata.sorted { $0.key < $1.key }
                            .map { MetadataSection.Row(label: $0.key, value: $0.value) },
                        isExpanded: false
                    )
                }
            }
            .padding()
        }
        .task(id: revealPath) {
            guard let path = revealPath else { return }
            canReveal = await Task.detached { Finder.canReveal(path) }.value
        }
    }

    // MARK: - Header

    private var header: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .top, spacing: 10) {
                Image(systemName: item.category.sfSymbol)
                    .font(.title2)
                    .foregroundStyle(.tint)
                    .accessibilityHidden(true)
                VerbatimText(
                    text: item.name,
                    font: .systemFont(
                        ofSize: NSFont.preferredFont(forTextStyle: .title3).pointSize,
                        weight: .semibold
                    ),
                    maximumLines: 2
                )
                .help(item.name)
                .accessibilityAddTraits(.isHeader)
            }

            FlowLayout(spacing: 6) {
                RiskBadge(level: item.riskLevel)
                Text(item.category.displayName)
                    .font(.caption)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 2)
                    .background(.quaternary, in: Capsule())
            }

            // On their own row, where the default inspector width fits them. Beside
            // the title both were cut short ("com.adob…nc.helper", "Reveal in F…").
            ViewThatFits(in: .horizontal) {
                actionButtons.labelStyle(.titleAndIcon)
                actionButtons.labelStyle(.iconOnly)
            }
        }
    }

    private var actionButtons: some View {
        HStack {
            if let path = revealPath {
                Button { Finder.reveal(path) } label: {
                    Label("Reveal in Finder", systemImage: "folder")
                }
                .disabled(!canReveal)
                .help(canReveal ? "Show \(path) in Finder" : Finder.missingFileHelp)
            }
            Button { Pasteboard.copy(ItemText.describe(item)) } label: {
                Label("Copy Info", systemImage: "doc.on.doc")
            }
            .help("Copy a summary of this item")
        }
        .controlSize(.small)
        .fixedSize()
    }

    // MARK: - Sections

    private var riskSection: some View {
        DetailSection(title: "Risk Assessment") {
            if !item.riskReasons.isEmpty {
                subheading("Why this is flagged")
                ForEach(item.riskReasons, id: \.self) { reason in
                    finding(reason, symbol: item.riskLevel.sfSymbol, tint: item.riskLevel.glyphColor)
                }
            }

            // Mitigating facts get their own heading. Concatenating them into the
            // warning list meant a Critical item appeared to list its own
            // reassurances as reasons to worry.
            if !item.riskMitigations.isEmpty {
                subheading("Mitigating factors")
                ForEach(item.riskMitigations, id: \.self) { note in
                    finding(note, symbol: "checkmark.circle.fill", tint: RiskLevel.low.glyphColor)
                }
            }

            if item.riskReasons.isEmpty && item.riskMitigations.isEmpty {
                Text("Nothing notable was found for this item.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }
        }
    }

    private var identitySection: some View {
        DetailSection(title: "Identity") {
            DetailGrid {
                if let label = item.label {
                    DetailRow(key: "Label", value: label, copyable: true)
                }
                DetailRow(key: "Owner", value: item.owner.displayName)
                DetailRow(key: "Status", value: item.isEnabled ? "Enabled" : "Disabled")
                DetailRow(key: "Runs", value: item.runContext.displayName)
                DetailRow(key: "Developer", value: item.source.displayName)
            }
        }
    }

    @ViewBuilder
    private var pathsSection: some View {
        if item.configPath != nil || item.executablePath != nil || !item.arguments.isEmpty {
            DetailSection(title: "Paths") {
                DetailGrid {
                    if let config = item.configPath {
                        DetailRow(key: "Config", value: config, monospaced: true, copyable: true)
                    }
                    if let executable = item.executablePath {
                        DetailRow(key: "Executable", value: executable,
                                  monospaced: true, copyable: true)
                    }
                    if !item.arguments.isEmpty {
                        DetailRow(key: "Arguments", value: item.arguments.joined(separator: " "),
                                  monospaced: true, copyable: true)
                    }
                    if let payload = item.interpretedPayload {
                        // For an interpreter-fronted item this — not the executable —
                        // is the code that runs.
                        DetailRow(key: "Payload", value: payload.displayText,
                                  monospaced: true, copyable: true)
                    } else if item.isInterpreterFronted {
                        DetailRow(
                            key: "Payload",
                            value: "Unknown. The executable is an interpreter, and what it runs "
                                + "could not be determined. Its signature says nothing about that."
                        )
                    }
                }
            }
        }
    }

    @ViewBuilder
    private var signingSection: some View {
        let state = item.signingState
        if item.signingInfo != nil || item.executablePath != nil {
            DetailSection(title: "Code Signing") {
                finding(state.explanation, symbol: state.sfSymbol, tint: state.tint)

                if let signing = item.signingInfo {
                    DetailGrid {
                        DetailRow(key: "Signature", value: signing.status.displayName)
                        if signing.notarization != .notApplicable {
                            DetailRow(key: "Notarized", value: signing.notarization.detailText)
                        }
                        if let team = signing.teamIdentifier {
                            DetailRow(key: "Team ID", value: team, monospaced: true, copyable: true)
                        }
                        if let claimed = signing.claimedTeamIdentifier,
                           claimed != signing.teamIdentifier {
                            DetailRow(key: "Claimed Team ID", value: "\(claimed) (not proven)",
                                      monospaced: true)
                        }
                        if let bundleID = signing.bundleIdentifier {
                            DetailRow(key: "Identifier", value: bundleID,
                                      monospaced: true, copyable: true)
                        }
                        if !signing.signingAuthority.isEmpty {
                            DetailRow(key: "Certificates",
                                      value: signing.signingAuthority.joined(separator: "\n"))
                        }
                        if let cdHash = signing.cdHash {
                            DetailRow(key: "CDHash", value: cdHash, monospaced: true, copyable: true)
                        }
                        if !signing.entitlements.isEmpty {
                            DetailRow(key: "Risky Entitlements",
                                      value: signing.entitlements.joined(separator: "\n"),
                                      monospaced: true)
                        }
                        if let code = signing.statusCode, code != 0 {
                            DetailRow(key: "Error Code", value: String(code), monospaced: true)
                        }
                    }
                }
            }
        }
    }

    /// What this mechanism is, and what to do next. A verdict with no
    /// interpretation left users unable to tell a real finding from noise.
    private var aboutSection: some View {
        DetailSection(title: "About This Mechanism") {
            Text(item.category.description)
                .font(.callout)
                .fixedSize(horizontal: false, vertical: true)

            subheading("What’s normal")
            Text(item.category.whatIsNormal)
                .font(.callout)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            if let hint = item.category.investigationHint {
                subheading("How to investigate")
                HStack(alignment: .top, spacing: 6) {
                    VerbatimText(text: hint, font: VerbatimText.monospaced(.callout),
                                 accessibilityLabel: "Command: \(hint)")
                        .frame(maxWidth: .infinity, alignment: .leading)
                    CopyButton(label: "Copy this command", text: hint)
                }
            }

            if !item.category.attackTechniques.isEmpty {
                DetailGrid {
                    DetailRow(key: "MITRE ATT&CK",
                              value: item.category.attackTechniques.joined(separator: ", "),
                              copyable: true)
                }
            }
        }
    }

    @ViewBuilder
    private var timestampsSection: some View {
        if item.timestamps.created != nil || item.timestamps.modified != nil {
            DetailSection(title: "Timestamps") {
                DetailGrid {
                    if let created = item.timestamps.created {
                        DetailRow(key: "Created", value: created.formatted(.dateTime))
                    }
                    if let modified = item.timestamps.modified {
                        DetailRow(key: "Modified", value: modified.formatted(.dateTime))
                    }
                }
            }
        }
    }

    // MARK: - Pieces

    private func subheading(_ text: String) -> some View {
        Text(text)
            .font(.subheadline.weight(.semibold))
            .accessibilityAddTraits(.isHeader)
    }

    private func finding(_ text: String, symbol: String, tint: Color) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 6) {
            Image(systemName: symbol)
                .foregroundStyle(tint)
                .font(.caption)
                .accessibilityHidden(true)
            Text(text)
                .font(.callout)
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
    }
}

// MARK: - Several items

/// The inspector's content when more than one row is selected.
struct MultipleSelectionView: View {
    @Environment(ScanViewModel.self) private var viewModel
    let items: [PersistenceItem]

    var body: some View {
        let paths = items.compactMap { $0.configPath ?? $0.executablePath }
        ContentUnavailableView {
            Label("\(items.count) Items Selected", systemImage: "square.stack")
        } description: {
            Text("Select a single item to view its details.")
        } actions: {
            Button("Copy as Text") { Pasteboard.copy(ItemText.describe(items)) }
            Button("Copy Paths") { Pasteboard.copy(paths.joined(separator: "\n")) }
                .disabled(paths.isEmpty)
            Button("Export Selected…") { viewModel.presentExport(scope: .selection) }
        }
    }
}

// MARK: - Sections and rows

struct DetailSection<Content: View>: View {
    let title: String
    @ViewBuilder let content: Content

    var body: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 8) {
                content
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(4)
        } label: {
            Text(title)
                .font(.headline)
                .accessibilityAddTraits(.isHeader)
        }
    }
}

/// Two columns shared by every `DetailRow` inside, so the values line up.
struct DetailGrid<Content: View>: View {
    @ViewBuilder let content: Content

    var body: some View {
        Grid(alignment: .topLeading, horizontalSpacing: 10, verticalSpacing: 6) { content }
    }
}

/// One key and value. Belongs in a `DetailGrid`.
struct DetailRow: View {
    let key: String
    let value: String
    var monospaced = false
    var copyable = false

    var body: some View {
        GridRow {
            Text(key)
                .font(.callout)
                .foregroundStyle(.secondary)
                .frame(maxWidth: 90, alignment: .leading)
                .fixedSize(horizontal: false, vertical: true)
                // Spoken with the value instead.
                .accessibilityHidden(true)

            HStack(alignment: .top, spacing: 4) {
                Group {
                    if monospaced || copyable {
                        VerbatimText(
                            text: value,
                            font: monospaced ? VerbatimText.monospaced(.callout)
                                : .preferredFont(forTextStyle: .callout),
                            accessibilityLabel: "\(key): \(value)"
                        )
                    } else {
                        Text(value)
                            .font(.callout)
                            .textSelection(.enabled)
                            .fixedSize(horizontal: false, vertical: true)
                            .accessibilityLabel("\(key): \(value)")
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)

                // Separate from the text for VoiceOver: combining the row made
                // this button unreachable.
                if copyable { CopyButton(label: "Copy \(key)", text: value) }
            }
        }
    }
}

/// Metadata rows in a disclosure group, keys above values: plist keys are often
/// longer than the inspector's whole key column.
private struct MetadataGroup: View {
    let title: String
    let rows: [MetadataSection.Row]
    @State var isExpanded: Bool

    var body: some View {
        GroupBox {
            DisclosureGroup(isExpanded: $isExpanded) {
                VStack(alignment: .leading, spacing: 8) {
                    ForEach(rows, id: \.label) { row in
                        let text = row.value.expandedText()
                        VStack(alignment: .leading, spacing: 1) {
                            HStack {
                                Text(verbatim: row.label)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                    .accessibilityHidden(true)
                                Spacer(minLength: 0)
                                CopyButton(label: "Copy \(row.label)", text: text)
                            }
                            VerbatimText(text: text, font: VerbatimText.monospaced(.callout),
                                         accessibilityLabel: "\(row.label): \(text)")
                        }
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.top, 6)
            } label: {
                Text(title)
                    .font(.headline)
                    .accessibilityAddTraits(.isHeader)
            }
            .padding(4)
        }
    }
}

/// The start of the script an item runs. Read when opened rather than when
/// selected: the file may be somewhere macOS asks permission for.
private struct FilePreviewGroup: View {
    let path: String

    @State private var isExpanded = false
    @State private var preview: FilePreview?

    private struct Request: Hashable {
        let path: String
        let isExpanded: Bool
    }

    var body: some View {
        GroupBox {
            DisclosureGroup(isExpanded: $isExpanded) {
                VStack(alignment: .leading, spacing: 6) {
                    if let preview {
                        if let text = preview.text {
                            ScrollView {
                                VerbatimText(text: text, font: VerbatimText.monospaced(.caption1),
                                             accessibilityLabel: "File contents: \(text)")
                                    .frame(maxWidth: .infinity, alignment: .leading)
                            }
                            .frame(height: 220)
                        }
                        if let note = preview.note {
                            Text(verbatim: note)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    } else {
                        ProgressView().controlSize(.small)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.top, 6)
            } label: {
                Text("File Preview")
                    .font(.headline)
                    .accessibilityAddTraits(.isHeader)
                    .help(path)
            }
            .padding(4)
        }
        .task(id: Request(path: path, isExpanded: isExpanded)) {
            guard isExpanded else { return }
            preview = nil
            let path = path
            preview = await Task.detached { FilePreview.load(path: path) }.value
        }
    }
}
