import SwiftUI

/// What the sidebar can have selected.
///
/// Dashboard used to be a `Button` inside a `List(selection:)` that only tracked
/// `PersistenceCategory?`, so it could never show the standard selection
/// highlight — the window used two different selection languages at once. Modeling
/// both cases in one enum lets the `List` do its own job.
enum SidebarSelection: Hashable {
    case dashboard
    /// Every item, across all categories.
    ///
    /// Without this there was no way to see the whole inventory or to search it:
    /// the only lists were per-category, so finding `com.evil.updater` meant first
    /// guessing which of 36 categories it lived in.
    case allItems
    case category(PersistenceCategory)
}

struct SidebarView: View {
    @Environment(ScanViewModel.self) private var viewModel

    var body: some View {
        @Bindable var viewModel = viewModel
        List(selection: $viewModel.sidebarSelection) {
            Label("Dashboard", systemImage: "gauge.with.dots.needle.33percent")
                .tag(SidebarSelection.dashboard)

            Label("All Items", systemImage: "list.bullet.rectangle")
                .badge(viewModel.filteredItems.count)
                .tag(SidebarSelection.allItems)
                .accessibilityElement(children: .ignore)
                .accessibilityLabel("All Items, \(countText(viewModel.filteredItems.count))")

            ForEach(CategoryGroup.allCases) { group in
                let categories = viewModel.visibleCategories(in: group)
                // Hide a whole section when nothing in it survives the filter.
                if !categories.isEmpty {
                    Section(group.rawValue) {
                        ForEach(categories) { category in
                            categoryRow(category)
                                .tag(SidebarSelection.category(category))
                        }
                    }
                }
            }
        }
        .listStyle(.sidebar)
        .edgeBar(.bottom) {
            if viewModel.hiddenCategoryCount > 0 {
                hiddenCategoriesFooter
            }
        }
    }

    private var hiddenCategoriesFooter: some View {
        BarStrip(dividerEdge: .top) {
            Button {
                viewModel.hideEmptyCategories = false
            } label: {
                Label(
                    "^[\(viewModel.hiddenCategoryCount) category](inflect: true) with nothing to show",
                    systemImage: "eye.slash"
                )
                .font(.caption)
                .frame(maxWidth: .infinity, alignment: .leading)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .foregroundStyle(.secondary)
            .help("Show every category. Those that could not be scanned are never hidden.")
        }
    }

    private func categoryRow(_ category: PersistenceCategory) -> some View {
        let count = viewModel.itemCount(for: category)
        let maxRisk = viewModel.highestRisk(for: category)
        let coverage = viewModel.coverage(for: category)

        return Label {
            HStack(spacing: 4) {
                Text(category.displayName)
                    .lineLimit(1)
                if coverage != .complete {
                    // A zero that means "could not look" must not read like a zero
                    // that means "clean".
                    Image(systemName: coverage.sfSymbol)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .accessibilityHidden(true)
                }
                if let risk = maxRisk, risk >= .medium {
                    // A glyph, not a bare colored dot: risk encoded by hue alone is
                    // invisible to a color-blind reader and to VoiceOver.
                    RiskIndicator(level: risk)
                }
            }
        } icon: {
            Image(systemName: category.sfSymbol)
        }
        // The native sidebar count: right-aligned and styled automatically in the
        // selected row.
        .badge(count)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(
            [
                "\(category.displayName), \(countText(count))",
                maxRisk.flatMap { $0 >= .medium ? "highest risk \($0.displayName)" : nil },
                coverage.accessibilityDescription,
            ].compactMap { $0 }.joined(separator: ", ")
        )
        .help(category.description)
    }

    private func countText(_ count: Int) -> String {
        count == 1 ? "1 item" : "\(count) items"
    }
}
