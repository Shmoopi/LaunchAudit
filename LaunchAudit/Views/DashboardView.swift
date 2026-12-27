import SwiftUI
import Charts

struct DashboardView: View {
    @Environment(ScanViewModel.self) private var viewModel

    private var stats: DashboardStats { viewModel.dashboardStats }

    var body: some View {
        if let result = viewModel.lastResult {
            dashboardContent(result)
        } else if viewModel.isScanning {
            // The progress strip above says how far along the scan is. A
            // dashboard of zeros here read as "your Mac has nothing on it".
            ContentUnavailableView(
                viewModel.isCancelling ? "Stopping…" : "Scanning…",
                systemImage: "magnifyingglass",
                description: Text("Results will appear here when the scan finishes.")
            )
        } else {
            // Before the first scan there is nothing to summarize.
            ContentUnavailableView {
                Label("No Scan Yet", systemImage: "shield.lefthalf.filled")
            } description: {
                Text("LaunchAudit inspects every place macOS can be told to run "
                     + "something automatically — at boot, at login, on a schedule, "
                     + "or in response to an event.")
            } actions: {
                Button("Run a Scan") { viewModel.startScan() }
                    .buttonStyle(.borderedProminent)
            }
        }
    }

    private func dashboardContent(_ result: ScanResult) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                // Privilege banner — shown inside the scroll content rather
                // than above the ScrollView. Putting it above (as a sibling
                // or via safeAreaInset) caused the ScrollView's content to
                // be hidden behind it: contentOffset 0 was the natural top
                // of the content, but that top was now occluded, so the
                // user couldn't scroll further up to reveal it.
                if viewModel.shouldShowPrivilegeBanner {
                    PrivilegeBanner()
                }

                header(result)

                summaryCards

                // Side by side when there is room. The column can be as narrow as
                // 240pt with the inspector open.
                ViewThatFits(in: .horizontal) {
                    HStack(alignment: .top, spacing: 20) { charts }
                    VStack(alignment: .leading, spacing: 20) { charts }
                }

                attentionNeededSection

                coverageSection(result)
            }
            .groupBoxStyle(CardGroupBoxStyle())
            .padding()
        }
        .background(.background)
    }

    private func header(_ result: ScanResult) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text("Audit Summary")
                .font(.title2.bold())
                .accessibilityAddTraits(.isHeader)
            Text("Last scan: \(result.scanDate.formatted(date: .abbreviated, time: .shortened)), "
                 + "in \(String(format: "%.1f", result.scanDuration)) seconds")
                .font(.callout)
                .foregroundStyle(.secondary)
        }
    }

    @ViewBuilder
    private var charts: some View {
        RiskDistributionView(stats: stats) { viewModel.showItems(risk: .exactly($0)) }
            .frame(minWidth: 0, idealWidth: 320, maxWidth: .infinity)
        CategoryBreakdownView(data: stats.topCategories) {
            viewModel.sidebarSelection = .category($0)
        }
        .frame(minWidth: 0, idealWidth: 360, maxWidth: .infinity)
    }

    // MARK: - Summary Cards

    /// Each card opens a list with exactly as many rows as the number on it.
    private var summaryCards: some View {
        LazyVGrid(columns: [GridItem(.adaptive(minimum: 96), spacing: 12)], spacing: 12) {
            SummaryCard(
                title: "Total Items", value: stats.total,
                icon: "list.bullet", color: .accentColor,
                help: "Show all items"
            ) { viewModel.showItems() }

            riskCard(.critical)
            riskCard(.high)

            // Rare, and serious enough not to be folded into "unsigned".
            if stats.failedSignature > 0 {
                SummaryCard(
                    title: "Bad Signature", value: stats.failedSignature,
                    icon: SigningState.revoked.sfSymbol, color: SigningState.revoked.tint,
                    help: "Show items modified after signing, revoked, or signed by "
                        + "someone unproven"
                ) { viewModel.showItems(signing: .failed) }
            }
            SummaryCard(
                title: "Unsigned", value: stats.unsigned,
                icon: SigningState.unsigned.sfSymbol, color: SigningState.unsigned.tint,
                help: "Show items with no code signature"
            ) { viewModel.showItems(signing: .unsigned) }
            SummaryCard(
                title: "Not Verified", value: stats.notVerified,
                icon: SigningState.unverified.sfSymbol, color: SigningState.unverified.tint,
                help: "Show items whose signature could not be checked, which is not the "
                    + "same as unsigned"
            ) { viewModel.showItems(signing: .notVerified) }
            SummaryCard(
                title: "Third-Party", value: stats.thirdParty,
                icon: "person.2", color: .secondary,
                help: "Show items from an identified developer other than Apple"
            ) { viewModel.showItems(developer: .thirdParty) }
            SummaryCard(
                title: "Unknown Developer", value: stats.unknownDeveloper,
                icon: "person.crop.circle.badge.questionmark", color: .secondary,
                help: "Show items whose developer could not be identified"
            ) { viewModel.showItems(developer: .unknown) }
        }
    }

    private func riskCard(_ level: RiskLevel) -> some View {
        SummaryCard(
            title: level.displayName, value: stats.count(level),
            icon: level.sfSymbol, color: level.glyphColor,
            help: "Show \(level.displayName.lowercased()) risk items"
        ) { viewModel.showItems(risk: .exactly(level)) }
    }

    // MARK: - Attention Needed

    @ViewBuilder
    private var attentionNeededSection: some View {
        if !stats.attentionItems.isEmpty {
            GroupBox("Attention Needed") {
                LazyVStack(spacing: 0) {
                    ForEach(stats.attentionItems) { AttentionRow(item: $0) }
                }
            }
        }
    }

    // MARK: - Coverage

    /// Which results are incomplete.
    ///
    /// Based on what could not be read, not on whether this process is root: it
    /// never is in the app, so the panel used to claim that privileged categories
    /// were skipped even when the helper had read every one.
    @ViewBuilder
    private func coverageSection(_ result: ScanResult) -> some View {
        let blocked = result.categoriesBlockedByPermissions
        if !blocked.isEmpty || !result.errors.isEmpty || !result.hadAuthoritativeLaunchdState {
            GroupBox {
                VStack(alignment: .leading, spacing: 8) {
                    if !blocked.isEmpty {
                        coverageRow(
                            symbol: "lock.fill",
                            title: "^[\(blocked.count) category](inflect: true) could not be fully read",
                            detail: "Turn on the privileged helper, or run `sudo launchaudit scan` in Terminal, for full coverage."
                        )
                    }
                    if !result.hadAuthoritativeLaunchdState {
                        coverageRow(
                            symbol: "questionmark.circle",
                            title: "launchd enable/disable state is unverified",
                            detail: "launchd’s override database could not be read, so Enabled and Disabled come from each plist and can be wrong."
                        )
                    }
                    ForEach(result.errors) { error in
                        CoverageErrorRow(error: error) {
                            if let category = error.category {
                                viewModel.sidebarSelection = .category(category)
                            }
                        }
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            } label: {
                Label("Scan Coverage", systemImage: "exclamationmark.shield")
            }
        }
    }

    /// `LocalizedStringKey`, not `String`, so the Markdown is rendered.
    private func coverageRow(
        symbol: String, title: LocalizedStringKey, detail: LocalizedStringKey
    ) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Image(systemName: symbol)
                .foregroundStyle(.secondary)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(title).fontWeight(.medium)
                Text(detail)
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 6)
        .accessibilityElement(children: .combine)
    }
}

// MARK: - Risk Distribution

/// The risk donut and its legend. Hover state lives here, so moving the mouse over
/// the chart redraws the chart rather than the whole dashboard.
private struct RiskDistributionView: View {
    let stats: DashboardStats
    let onSelect: (RiskLevel) -> Void

    @State private var hoveredRiskLevel: RiskLevel?
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        GroupBox("Risk Distribution") {
            if stats.total > 0 {
                donutChart
                    .frame(height: 200)
                    // The legend below says the same in buttons.
                    .accessibilityHidden(true)
                legend
            } else {
                Text("No items to show.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }
        }
    }

    private var donutChart: some View {
        let slices = stats.riskSlices
        return Chart {
            ForEach(slices, id: \.level) { slice in
                SectorMark(
                    angle: .value("Count", slice.count),
                    innerRadius: .ratio(hoveredRiskLevel == slice.level ? 0.45 : 0.5),
                    outerRadius: .ratio(hoveredRiskLevel == slice.level ? 1.0 : 0.92),
                    angularInset: hoveredRiskLevel == slice.level ? 2.0 : 0.5
                )
                .foregroundStyle(slice.level.color)
                .opacity(hoveredRiskLevel == nil || hoveredRiskLevel == slice.level ? 1.0 : 0.35)
                .annotation(position: .overlay) {
                    // A sliver has no room for its number; the legend has it.
                    if Double(slice.count) / Double(stats.total) >= 0.04 {
                        Text("\(slice.count)")
                            .font(.caption2.bold())
                            .foregroundStyle(slice.level.onColor)
                    }
                }
            }
        }
        .chartOverlay { _ in
            GeometryReader { geo in
                Rectangle()
                    .fill(Color.clear)
                    .contentShape(Rectangle())
                    .onContinuousHover { phase in
                        let level: RiskLevel?
                        switch phase {
                        case .active(let loc):
                            level = resolveSector(at: loc, in: geo.size, slices: slices)
                        case .ended:
                            level = nil
                        }
                        // Continuous hover fires on every mouse movement; only an
                        // actual change of sector should cause a redraw.
                        if level != hoveredRiskLevel { hoveredRiskLevel = level }
                    }
                    .onTapGesture { loc in
                        if let level = resolveSector(at: loc, in: geo.size, slices: slices) {
                            onSelect(level)
                        }
                    }
            }
        }
        .animation(reduceMotion ? nil : .easeInOut(duration: 0.15), value: hoveredRiskLevel)
        .help(hoveredRiskLevel.map { "Show \($0.displayName.lowercased()) risk items" } ?? "")
    }

    /// Convert a point inside the chart frame to the risk level whose sector it falls in.
    private func resolveSector(
        at location: CGPoint,
        in size: CGSize,
        slices: [(level: RiskLevel, count: Int)]
    ) -> RiskLevel? {
        let center = CGPoint(x: size.width / 2, y: size.height / 2)
        let dx = location.x - center.x
        let dy = location.y - center.y
        let distance = sqrt(dx * dx + dy * dy)
        let outerRadius = min(size.width, size.height) / 2
        let innerRadius = outerRadius * 0.5

        // Outside the donut ring
        guard distance >= innerRadius * 0.8, distance <= outerRadius * 1.05 else { return nil }

        // atan2 gives angle from positive-x axis; chart starts from top (negative-y)
        var angle = atan2(dx, -dy) // radians from 12-o'clock, clockwise
        if angle < 0 { angle += 2 * .pi }

        let target = angle / (2 * .pi) * Double(slices.reduce(0) { $0 + $1.count })
        var cumulative = 0.0
        for slice in slices {
            cumulative += Double(slice.count)
            if target <= cumulative { return slice.level }
        }
        return slices.last?.level
    }

    private var legend: some View {
        FlowLayout(spacing: 6) {
            ForEach(RiskLevel.allCases.reversed(), id: \.self) { level in
                let count = stats.count(level)
                Button {
                    onSelect(level)
                } label: {
                    HStack(spacing: 4) {
                        // The level's own glyph rather than a dot: a dot says which
                        // level only by its color.
                        Image(systemName: level.sfSymbol)
                            .foregroundStyle(level.glyphColor)
                        Text("\(level.displayName) (\(count))")
                    }
                    .font(.caption)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 3)
                    .background(
                        hoveredRiskLevel == level ? level.color.opacity(0.15) : Color.clear,
                        in: RoundedRectangle(cornerRadius: 4)
                    )
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .disabled(count == 0)
                .onHover { inside in
                    if inside { hoveredRiskLevel = level } else if hoveredRiskLevel == level { hoveredRiskLevel = nil }
                }
                .help("Show \(level.displayName.lowercased()) risk items")
                .accessibilityLabel("\(level.accessibilityDescription), \(count)")
            }
        }
    }
}

// MARK: - Category Breakdown

private struct CategoryBreakdownView: View {
    let data: [(category: PersistenceCategory, count: Int)]
    let onSelect: (PersistenceCategory) -> Void

    @State private var hoveredCategory: PersistenceCategory?

    var body: some View {
        GroupBox("Items by Category (Top 10)") {
            if !data.isEmpty {
                Chart(data, id: \.category) { item in
                    BarMark(
                        x: .value("Count", item.count),
                        y: .value("Category", item.category.displayName)
                    )
                    .foregroundStyle(
                        Color.accentColor.opacity(hoveredCategory == item.category ? 1 : 0.7)
                    )
                }
                .frame(height: 250)

                FlowLayout(spacing: 6) {
                    ForEach(data, id: \.category) { item in
                        chip(item.category)
                    }
                }
                .padding(.top, 4)
            } else {
                Text("No items to show.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }
        }
    }

    private func chip(_ category: PersistenceCategory) -> some View {
        Button {
            onSelect(category)
        } label: {
            HStack(spacing: 4) {
                Image(systemName: category.sfSymbol)
                    .font(.caption2)
                Text(category.displayName)
                    .font(.caption)
                    .lineLimit(1)
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 4)
            .background(
                Color.accentColor.opacity(hoveredCategory == category ? 0.15 : 0),
                in: RoundedRectangle(cornerRadius: 6)
            )
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .onHover { inside in
            if inside { hoveredCategory = category } else if hoveredCategory == category { hoveredCategory = nil }
        }
        .help("View \(category.displayName)")
    }
}

// MARK: - Attention Row

private struct AttentionRow: View {
    @Environment(ScanViewModel.self) private var viewModel
    let item: PersistenceItem

    var body: some View {
        Button { viewModel.reveal(item) } label: {
            HStack(spacing: 8) {
                RiskBadge(level: item.riskLevel)
                    .frame(width: 78, alignment: .leading)
                VStack(alignment: .leading, spacing: 1) {
                    Text(item.name)
                        .lineLimit(1)
                        .truncationMode(.middle)
                    Text([item.category.displayName, item.riskReasons.first]
                        .compactMap { $0 }.joined(separator: " — "))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                Spacer(minLength: 0)
                Image(systemName: "chevron.right")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .accessibilityHidden(true)
            }
        }
        .buttonStyle(RowButtonStyle())
        .help(item.riskReasons.joined(separator: "\n"))
        .contextMenu {
            Button("View Details") { viewModel.inspect(item) }
            Button("Go to \(item.category.displayName)") {
                viewModel.sidebarSelection = .category(item.category)
            }
            if let path = item.configPath ?? item.executablePath {
                Divider()
                RevealMenuItem(path: path)
                Button("Copy Path") { Pasteboard.copy(path) }
            }
        }
    }
}

// MARK: - Coverage Error Row

private struct CoverageErrorRow: View {
    let error: ScanError
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Image(systemName: error.isPermissionDenied
                      ? "lock.fill" : "exclamationmark.triangle")
                    .foregroundStyle(.secondary)
                VStack(alignment: .leading, spacing: 2) {
                    Text(error.category?.displayName ?? "Scan")
                        .fontWeight(.medium)
                    Text(error.message)
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.leading)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: 0)
                if error.category != nil {
                    Image(systemName: "chevron.right")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }
        }
        .buttonStyle(RowButtonStyle())
        .disabled(error.category == nil)
        .accessibilityLabel(
            "\(error.category?.displayName ?? "Scan") coverage issue: \(error.message)"
        )
        .help(error.category.map { "Go to \($0.displayName)" } ?? error.message)
    }
}

// MARK: - Summary Card

private struct SummaryCard: View {
    let title: String
    let value: Int
    let icon: String
    let color: Color
    let help: String
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            VStack(spacing: 6) {
                Image(systemName: icon)
                    .font(.title2)
                    .foregroundStyle(color)
                    // Symbols differ in height; without this the cards did too.
                    .frame(height: 24)
                Text("\(value)")
                    .font(.title.bold())
                    .monospacedDigit()
                Text(title)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .minimumScaleFactor(0.7)
                    // Scaled-down text is shorter, and would make its card shorter.
                    .frame(height: 14)
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 12)
            .padding(.horizontal, 6)
        }
        .buttonStyle(CardButtonStyle(tint: color))
        .help(help)
        .accessibilityLabel("\(title), \(value)")
        .accessibilityHint(help)
    }
}
