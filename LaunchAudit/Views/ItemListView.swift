import SwiftUI

struct ItemListView: View {
    enum Scope: Hashable {
        case everything
        case category(PersistenceCategory)

        var category: PersistenceCategory? {
            if case .category(let value) = self { return value }
            return nil
        }
    }

    @Environment(ScanViewModel.self) private var viewModel
    let scope: Scope

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            header
            Divider()

            if items.isEmpty {
                emptyState
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollViewReader { proxy in
                    table(items)
                        .task(id: viewModel.scrollTarget) {
                            guard let target = viewModel.scrollTarget else { return }
                            // The table may have been created by the same change
                            // that asked for the scroll; let it lay out first.
                            try? await Task.sleep(for: .milliseconds(50))
                            guard !Task.isCancelled else { return }
                            proxy.scrollTo(target, anchor: .center)
                            viewModel.scrollTarget = nil
                        }
                }
            }
        }
    }

    // MARK: - Header

    private var header: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 8) {
                Image(systemName: scope.category?.sfSymbol ?? "list.bullet.rectangle")
                    .font(.title3)
                    .accessibilityHidden(true)
                Text(scope.category?.displayName ?? "All Items")
                    .font(.title3.bold())
                    .accessibilityAddTraits(.isHeader)
                Text("^[\(items.count) item](inflect: true)")
                    .foregroundStyle(.secondary)
                    .monospacedDigit()
                Spacer()
            }
            .lineLimit(1)

            if let category = scope.category {
                Text(category.description)
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)

                if let note = coverageNote(for: category) {
                    Label(note, systemImage: viewModel.coverage(for: category).sfSymbol)
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .help(viewModel.coverageMessages(for: category).joined(separator: "\n"))
                }
            }
        }
        .padding()
    }

    private func coverageNote(for category: PersistenceCategory) -> String? {
        switch viewModel.coverage(for: category) {
        case .complete:
            return nil
        case .blocked:
            return "This category could not be fully scanned. It needs administrator "
                + "privileges or another permission."
        case .failed:
            return viewModel.coverageMessages(for: category).first
                ?? "This category could not be fully scanned."
        case .notScanned:
            return "The scan was stopped before this category was checked."
        }
    }

    // MARK: - Empty states

    /// An empty list has several quite different meanings, and a security tool must
    /// not conflate them.
    @ViewBuilder
    private var emptyState: some View {
        if viewModel.lastResult == nil {
            ContentUnavailableView {
                Label("No Scan Yet", systemImage: "magnifyingglass")
            } description: {
                Text("Run a scan to see what is configured to launch on this Mac.")
            } actions: {
                Button("Scan Now") { viewModel.startScan() }
                    .buttonStyle(.borderedProminent)
                    .disabled(viewModel.isScanning)
            }
        } else if !viewModel.filter.query.isEmpty {
            searchEmptyState
        } else if viewModel.hasActiveFilters, unfilteredCount > 0 {
            ContentUnavailableView {
                Label("No Matching Items", systemImage: "line.3.horizontal.decrease.circle")
            } description: {
                // One literal, so it stays a `LocalizedStringKey`: a `String` skips
                // Markdown and prints the inflection syntax verbatim.
                Text("^[\(unfilteredCount) item](inflect: true) found, but none match the active filters.")
            } actions: {
                Button("Clear Filters") { viewModel.clearFilters() }
                    .buttonStyle(.borderedProminent)
            }
        } else if let category = scope.category, viewModel.coverage(for: category) != .complete {
            ContentUnavailableView {
                Label("Coverage Incomplete",
                      systemImage: viewModel.coverage(for: category).sfSymbol)
            } description: {
                Text("This category was not fully scanned. This is not the same as finding "
                     + "nothing.")
            } actions: {
                if viewModel.isCoverageBlocked(for: category) {
                    HelperActionButton()
                } else {
                    Button("Scan Again") { viewModel.startScan() }
                        .disabled(viewModel.isScanning)
                }
            }
        } else if let category = scope.category {
            ContentUnavailableView {
                Label("Nothing in \(category.displayName)", systemImage: category.sfSymbol)
            } description: {
                Text(category.whatIsNormal)
            }
        } else {
            ContentUnavailableView(
                "No Items",
                systemImage: "checkmark.circle",
                description: Text("Nothing was found.")
            )
        }
    }

    /// Says where the matches are when they are not here.
    private var searchEmptyState: some View {
        ContentUnavailableView {
            Label("No Results for “\(viewModel.filter.query)”", systemImage: "magnifyingglass")
        } description: {
            if scope.category != nil, !viewModel.filteredItems.isEmpty {
                Text("There are matches in other categories.")
            } else if viewModel.searchMatchCount > 0 {
                Text("^[\(viewModel.searchMatchCount) match](inflect: true) hidden by the other filters.")
            } else {
                Text("Search covers names, paths, arguments, developers, team IDs, findings and metadata.")
            }
        } actions: {
            if scope.category != nil, !viewModel.filteredItems.isEmpty {
                Button("Search All Items (\(viewModel.filteredItems.count))") {
                    viewModel.sidebarSelection = .allItems
                }
                .buttonStyle(.borderedProminent)
            } else if viewModel.searchMatchCount > 0 {
                Button("Show All Matches (\(viewModel.searchMatchCount))") {
                    viewModel.clearFiltersKeepingSearch()
                    viewModel.sidebarSelection = .allItems
                }
                .buttonStyle(.borderedProminent)
            } else {
                Button("Clear Search") { viewModel.searchText = "" }
            }
        }
    }

    // MARK: - Table

    private var tableSelection: Binding<Set<PersistenceItem.ID>> {
        Binding { viewModel.selectedItemIDs } set: { viewModel.select($0) }
    }

    /// Two concrete tables rather than one with a conditional column.
    ///
    /// A `if` inside `TableColumnBuilder` makes the column list's generic type
    /// depend on a runtime condition, which the type checker cannot resolve in
    /// reasonable time. The shared behavior lives in `tableBehavior` so the two
    /// branches cannot drift.
    @ViewBuilder
    private func table(_ rows: [PersistenceItem]) -> some View {
        @Bindable var viewModel = viewModel
        if scope.category == nil {
            Table(rows, selection: tableSelection, sortOrder: $viewModel.sortOrder) {
                riskColumn
                categoryColumn
                nameColumn
                statusColumn
                signingColumn
                developerColumn
                pathColumn
            }
            .modifier(tableBehavior)
        } else {
            Table(rows, selection: tableSelection, sortOrder: $viewModel.sortOrder) {
                riskColumn
                nameColumn
                statusColumn
                signingColumn
                developerColumn
                pathColumn
            }
            .modifier(tableBehavior)
        }
    }

    private var tableBehavior: TableBehavior {
        TableBehavior(
            menu: { ids in AnyView(contextMenu(for: ids)) },
            primaryAction: { ids in
                viewModel.select(ids)
                // Said outright: the selection may not have changed, and the
                // inspector may have been closed since.
                viewModel.openInspector()
            }
        )
    }

    private struct TableBehavior: ViewModifier {
        let menu: (Set<PersistenceItem.ID>) -> AnyView
        let primaryAction: (Set<PersistenceItem.ID>) -> Void

        func body(content: Content) -> some View {
            content
                .alternatingRowBackgrounds(.disabled)
                .contextMenu(forSelectionType: PersistenceItem.ID.self) { ids in
                    menu(ids)
                } primaryAction: { ids in
                    primaryAction(ids)
                }
        }
    }

    @ViewBuilder
    private func contextMenu(for ids: Set<PersistenceItem.ID>) -> some View {
        let items = items.filter { ids.contains($0.id) }
        if !items.isEmpty {
            let paths = items.compactMap { $0.configPath ?? $0.executablePath }

            if items.count == 1 {
                Button("View Details") { viewModel.inspect(items[0]) }
                if let path = paths.first { RevealMenuItem(path: path) }
                Divider()
            }
            if !paths.isEmpty {
                Button(paths.count == 1 ? "Copy Path" : "Copy \(paths.count) Paths") {
                    Pasteboard.copy(paths.joined(separator: "\n"))
                }
            }
            Button(items.count == 1 ? "Copy Details" : "Copy \(items.count) Items as Text") {
                Pasteboard.copy(ItemText.describe(items))
            }
            if let hint = items.first?.category.investigationHint, items.count == 1 {
                Divider()
                Button("Copy Investigation Command") { Pasteboard.copy(hint) }
            }
        }
    }

    // MARK: - Table Columns (broken out to help the type checker)

    private var riskColumn: some TableColumnContent<PersistenceItem, ItemComparator> {
        TableColumn("Risk", sortUsing: ItemComparator(.risk)) { (item: PersistenceItem) in
            RiskBadge(level: item.riskLevel, compact: true)
        }
        .width(min: 90, ideal: 110)
    }

    private var categoryColumn: some TableColumnContent<PersistenceItem, ItemComparator> {
        TableColumn("Category", sortUsing: ItemComparator(.category)) { (item: PersistenceItem) in
            Label(item.category.displayName, systemImage: item.category.sfSymbol)
                .font(.caption)
                .lineLimit(1)
        }
        .width(min: 110, ideal: 150)
    }

    private var nameColumn: some TableColumnContent<PersistenceItem, ItemComparator> {
        TableColumn("Name", sortUsing: ItemComparator(.name)) { (item: PersistenceItem) in
            VStack(alignment: .leading, spacing: 1) {
                Text(item.name)
                    .lineLimit(1)
                    // Reverse-DNS names carry their meaning at the end.
                    .truncationMode(.middle)
                    .help(item.name)
                if let label = item.label, label != item.name {
                    Text(label)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
            }
        }
        .width(min: 150, ideal: 250)
    }

    private var statusColumn: some TableColumnContent<PersistenceItem, ItemComparator> {
        TableColumn("Status", sortUsing: ItemComparator(.status)) { (item: PersistenceItem) in
            Label {
                Text(item.isEnabled ? "Enabled" : "Disabled").font(.caption)
            } icon: {
                Image(systemName: item.isEnabled ? "play.circle.fill" : "pause.circle")
                    .foregroundStyle(item.isEnabled ? .primary : .secondary)
            }
            .accessibilityLabel(item.isEnabled ? "Enabled" : "Disabled")
        }
        .width(min: 80, ideal: 90)
    }

    private var signingColumn: some TableColumnContent<PersistenceItem, ItemComparator> {
        TableColumn("Signature", sortUsing: ItemComparator(.signing)) { (item: PersistenceItem) in
            SigningCellView(state: item.signingState)
        }
        .width(min: 100, ideal: 130)
    }

    private var developerColumn: some TableColumnContent<PersistenceItem, ItemComparator> {
        TableColumn("Developer", sortUsing: ItemComparator(.developer)) { (item: PersistenceItem) in
            Text(item.source.displayName)
                .font(.caption)
                .lineLimit(1)
                .truncationMode(.middle)
                .foregroundStyle(item.source.isApple ? .secondary : .primary)
                .help(item.source.displayName)
        }
        .width(min: 80, ideal: 120)
    }

    private var pathColumn: some TableColumnContent<PersistenceItem, ItemComparator> {
        TableColumn("Path", sortUsing: ItemComparator(.path)) { (item: PersistenceItem) in
            let path = item.configPath ?? item.executablePath ?? "—"
            Text(path)
                .font(.system(.caption, design: .monospaced))
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .truncationMode(.middle)
                .help(path)
        }
        .width(min: 100, ideal: 200)
    }

    /// Already filtered and sorted by the view model.
    private var items: [PersistenceItem] {
        switch scope {
        case .everything: return viewModel.filteredItems
        case .category(let category): return viewModel.filteredItems(for: category)
        }
    }

    private var unfilteredCount: Int {
        switch scope {
        case .everything: return viewModel.lastResult?.items.count ?? 0
        case .category(let category): return viewModel.unfilteredCount(for: category)
        }
    }
}

extension CategoryCoverage {
    var sfSymbol: String {
        switch self {
        case .complete: return "checkmark.circle"
        case .blocked: return "lock.fill"
        case .failed: return "exclamationmark.triangle"
        case .notScanned: return "circle.dashed"
        }
    }

    var accessibilityDescription: String? {
        switch self {
        case .complete: return nil
        case .blocked: return "coverage incomplete, needs privileges"
        case .failed: return "coverage incomplete, an error occurred"
        case .notScanned: return "not scanned"
        }
    }
}
