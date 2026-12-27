import SwiftUI

struct ContentView: View {
    @Environment(ScanViewModel.self) private var viewModel

    var body: some View {
        @Bindable var viewModel = viewModel
        mainContent
            .navigationTitle("LaunchAudit")
            .navigationSubtitle(subtitle)
            .sheet(isPresented: $viewModel.isWelcomePresented) { WelcomeView() }
            .sheet(isPresented: $viewModel.isExportPresented) { ExportView() }
            .modifier(HelperDialogs())
            // Only the first launch shows anything by itself. Scanning on every
            // window appearance meant the app shelled out to `ps`, `osascript` and
            // `profiles` before the user had asked for anything.
            .onAppear { viewModel.presentWelcomeIfNeeded() }
            .task { await viewModel.refreshHelperStatus() }
            // The helper is approved in System Settings, so look again on return.
            .onReceive(NotificationCenter.default.publisher(
                for: NSApplication.didBecomeActiveNotification
            )) { _ in
                Task { await viewModel.refreshHelperStatus() }
            }
    }

    /// Plain text only: `navigationSubtitle` does not render Markdown.
    private var subtitle: String {
        if viewModel.isCancelling { return "Stopping…" }
        if viewModel.isScanning { return "Scanning…" }
        guard let result = viewModel.lastResult else { return "" }
        let time = result.scanDate.formatted(date: .abbreviated, time: .shortened)
        return result.isPartial ? "Partial scan, \(time)" : "Last scanned \(time)"
    }

    private var mainContent: some View {
        NavigationSplitView {
            SidebarView()
                .navigationSplitViewColumnWidth(min: 220, ideal: 250)
        } detail: {
            // The inspector is our own trailing panel inside the detail column,
            // not SwiftUI's `.inspector`. On this macOS the system inspector adds
            // its width to the window's minimum size even while hidden, and while
            // shown that minimum follows its live width as it animates or is
            // dragged. With `.windowResizability(.contentMinSize)` the window
            // resized itself on ordinary clicks, grew past the screen edge, and
            // during a zoom renegotiated sizes until AppKit aborted with "more
            // Update Constraints in Window passes than there are views in the
            // window". This panel shares the column's space and never resizes
            // the window.
            TrailingInspector(isPresented: viewModel.isInspectorPresented) {
                detailContent
                    .edgeBar(.top) { bars }
            } panel: {
                inspectorContent
            }
            // A fixed minimum, independent of the content. Several detail views
            // contain wrapping text whose height depends on the width it is
            // given; left to report its own minimum, the column's minimum height
            // changed with every width step of a window zoom or resize, which
            // re-triggered split-view layout without end.
            .frame(minWidth: 420, maxWidth: .infinity, minHeight: 300, maxHeight: .infinity)
        }
        .toolbar { toolbarContent }
    }

    @ViewBuilder
    private var detailContent: some View {
        switch viewModel.sidebarSelection {
        case .dashboard, nil:
            DashboardView()
        case .allItems:
            ItemListView(scope: .everything)
        case .category(let category):
            ItemListView(scope: .category(category))
        }
    }

    @ViewBuilder
    private var inspectorContent: some View {
        let items = viewModel.selectedItems
        if items.count > 1 {
            MultipleSelectionView(items: items)
        } else if let item = items.first {
            ItemDetailView(item: item)
                // A new item starts at the top. The same item from a newer scan has
                // the same stable ID, and keeps its place.
                .id(item.stableID)
        } else {
            ContentUnavailableView(
                "No Selection",
                systemImage: "doc.text.magnifyingglass",
                description: Text("Select an item to view its details.")
            )
        }
    }

    // MARK: - Bars

    private var isShowingDashboard: Bool {
        viewModel.sidebarSelection == .dashboard || viewModel.sidebarSelection == nil
    }

    /// Strips under the toolbar: progress, what is wrong with the results on
    /// screen, and which filters explain the numbers.
    private var bars: some View {
        VStack(spacing: 0) {
            if viewModel.isScanning {
                ScanProgressBar(progress: viewModel.scanProgress)
            }
            if let result = viewModel.lastResult {
                if result.isPartial {
                    MessageStrip(
                        text: partialText(result),
                        symbol: "exclamationmark.triangle.fill",
                        tint: RiskLevel.medium.glyphColor
                    ) {
                        Button("Scan Again") { viewModel.startScan() }
                            .disabled(viewModel.isScanning)
                    }
                }
            }
            if let notice = viewModel.notice {
                MessageStrip(text: notice, symbol: "info.circle") {
                    Button("Dismiss") { viewModel.notice = nil }
                }
            }
            // There is nothing to filter before the first scan.
            if viewModel.lastResult != nil {
                if isShowingDashboard {
                    // Only the Apple filter applies to the dashboard's numbers, so
                    // only that one is offered as an explanation for them.
                    if viewModel.filter.hideApple {
                        MessageStrip(text: "Apple system items hidden",
                                     symbol: "line.3.horizontal.decrease.circle.fill") {
                            Button("Show Them") { viewModel.filter.hideApple = false }
                        }
                    }
                } else if viewModel.hasActiveFilters {
                    MessageStrip(
                        text: viewModel.activeFilterDescriptions.joined(separator: " · "),
                        symbol: "line.3.horizontal.decrease.circle.fill"
                    ) {
                        Button("Clear Filters") { viewModel.clearFilters() }
                    }
                }
            }
        }
    }

    private func partialText(_ result: ScanResult) -> String {
        let total = PersistenceCategory.allCases.count
        let checked = result.scannedCategories.count
        return "Partial scan — stopped before completion. " + (checked < total
            ? "\(checked) of \(total) categories were checked."
            : "Some code signatures were not checked.")
    }

    // MARK: - Toolbar

    @ToolbarContentBuilder
    private var toolbarContent: some ToolbarContent {
        @Bindable var viewModel = viewModel

        // Last to go into the overflow menu: a running scan must stay stoppable.
        if #available(macOS 26.1, *) {
            ToolbarItem(placement: .primaryAction) { scanButton }
                .visibilityPriority(.high)
        } else {
            ToolbarItem(placement: .primaryAction) { scanButton }
        }

        ToolbarItemGroup(placement: .primaryAction) {
            FilterMenu(viewModel: viewModel)

            Button {
                viewModel.presentExport()
            } label: {
                Label("Export", systemImage: "square.and.arrow.up")
            }
            .help("Export the scan results")
            .disabled(viewModel.lastResult == nil)
        }

        // Search is global — it used to look only inside the selected category,
        // so you had to already know where an item lived in order to find it.
        //
        // An ordinary toolbar item rather than `.searchable`, so the inspector
        // toggle can sit to its right, at the trailing edge beside the panel it
        // opens. SwiftUI always appends the `.searchable` field after every other
        // item, and `DefaultToolbarItem(kind: .search)` does not move it in a Mac
        // window toolbar.
        ToolbarItem(placement: .primaryAction) {
            ToolbarSearchField(text: $viewModel.searchText,
                               prompt: "Search all items",
                               focusRequests: viewModel.searchFocusRequests)
                .frame(minWidth: 160, idealWidth: 240, maxWidth: 280)
                .help("Search names, paths, arguments, developers, team IDs, findings and metadata")
        }

        // Without it the field and the button share one glass capsule.
        if #available(macOS 26, *) {
            ToolbarSpacer(.fixed, placement: .primaryAction)
        }

        ToolbarItem(placement: .primaryAction) {
            Toggle(isOn: $viewModel.isInspectorPresented) {
                Label("Inspector", systemImage: "sidebar.trailing")
            }
            .toggleStyle(.button)
            .help(viewModel.isInspectorPresented ? "Hide the inspector" : "Show the inspector")
        }
    }

    /// One button whose label swaps between Scan and Stop, so the toolbar never
    /// changes shape mid-scan.
    @ViewBuilder
    private var scanButton: some View {
        if viewModel.isScanning {
            Button { viewModel.cancelScan() } label: {
                Label(viewModel.isCancelling ? "Stopping…" : "Stop Scan", systemImage: "stop.circle")
            }
            .disabled(viewModel.isCancelling)
            .help(viewModel.isCancelling ? "Stopping…" : "Stop the scan")
        } else {
            Button { viewModel.startScan() } label: {
                Label("Scan", systemImage: "arrow.clockwise")
            }
            .help("Run a new scan")
        }
    }
}

/// The toolbar's Filter menu.
private struct FilterMenu: View {
    @Bindable var viewModel: ScanViewModel

    var body: some View {
        Menu {
            Toggle("Hide Apple System Items", isOn: $viewModel.filter.hideApple)
            Toggle("Hide Empty Categories", isOn: $viewModel.hideEmptyCategories)
            Divider()
            Picker("Risk", selection: $viewModel.filter.risk) {
                Text("Any Risk").tag(RiskFilter.any)
                ForEach(RiskLevel.allCases.dropFirst().reversed(), id: \.self) { level in
                    // "Low" on its own reads as "only Low"; the filter is a floor.
                    Text("\(level.displayName) and Above").tag(RiskFilter.atLeast(level))
                }
                // Set from the dashboard; listed so the menu shows what is active.
                if case .exactly(let level) = viewModel.filter.risk {
                    Text("\(level.displayName) Only").tag(RiskFilter.exactly(level))
                }
            }
            Picker("Signature", selection: $viewModel.filter.signing) {
                ForEach(SigningFilter.allCases, id: \.self) { Text($0.displayName).tag($0) }
            }
            Picker("Developer", selection: $viewModel.filter.developer) {
                ForEach(DeveloperFilter.allCases, id: \.self) { Text($0.displayName).tag($0) }
            }
            Divider()
            Button("Clear All Filters") { viewModel.clearFilters() }
                .disabled(!viewModel.hasActiveFilters)
        } label: {
            Label("Filter", systemImage: viewModel.hasActiveFilters
                  ? "line.3.horizontal.decrease.circle.fill"
                  : "line.3.horizontal.decrease.circle")
        }
        .help("Filter which items are shown")
    }
}

/// Alerts, and the questions asked before installing or removing the helper.
private struct HelperDialogs: ViewModifier {
    @Environment(ScanViewModel.self) private var viewModel

    func body(content: Content) -> some View {
        @Bindable var viewModel = viewModel
        content
            .alert("Turn On the Privileged Helper?",
                   isPresented: $viewModel.isConfirmingHelperInstall) {
                Button("Turn On") { Task { await viewModel.turnOnHelper() } }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("Only administrators can read \(HelperWording.readsSentence).\n\n"
                     + "\(HelperWording.behavior)\n\n\(HelperWording.approval)")
            }
            .alert("Remove the Privileged Helper?",
                   isPresented: $viewModel.isConfirmingHelperRemoval) {
                Button("Remove", role: .destructive) { Task { await viewModel.removeHelper() } }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("Scans will no longer include \(HelperWording.readsSentence). LaunchAudit "
                     + "will not install the helper again unless you turn it back on.")
            }
            .alert(
                viewModel.alert?.title ?? "",
                isPresented: Binding { viewModel.alert != nil } set: { if !$0 { viewModel.alert = nil } },
                presenting: viewModel.alert
            ) { _ in
                Button("OK") {}
            } message: { alert in
                Text(alert.message)
            }
    }
}

/// Full-width scan progress, pinned under the toolbar while a scan runs.
///
/// Observes `ScanProgressModel` directly so its updates redraw only this strip,
/// not the window around it.
struct ScanProgressBar: View {
    let progress: ScanProgressModel

    var body: some View {
        BarStrip {
            HStack(spacing: 10) {
                Text(progress.statusText)
                    .font(.callout)
                    .monospacedDigit()
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.tail)
                    .frame(maxWidth: .infinity, alignment: .leading)

                ProgressView(value: progress.fractionComplete)
                    .progressViewStyle(.linear)
                    .controlSize(.small)
                    .frame(minWidth: 40, maxWidth: 140)

                Text(progress.fractionComplete, format: .percent.precision(.fractionLength(0)))
                    .font(.callout)
                    .monospacedDigit()
                    .foregroundStyle(.secondary)
                    .frame(width: 40, alignment: .trailing)
            }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(progress.statusText)
        .accessibilityValue(Text(progress.fractionComplete, format: .percent.precision(.fractionLength(0))))
    }
}

/// A resizable panel on the trailing edge of the detail column.
///
/// Laid out inside a `GeometryReader`, so neither the content nor the panel can
/// push a minimum size up to the window: the panel's width is clamped to the
/// space the column already has.
struct TrailingInspector<Content: View, Panel: View>: View {
    let isPresented: Bool
    @ViewBuilder let content: Content
    @ViewBuilder let panel: Panel

    @AppStorage("inspectorWidth") private var storedWidth: Double = 380
    @State private var dragStartWidth: Double?
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private let panelRange: ClosedRange<Double> = 300...560
    /// Space always left for the main content when the panel is open.
    private let minimumContentWidth: Double = 240

    var body: some View {
        GeometryReader { geometry in
            let available = geometry.size.width
            HStack(spacing: 0) {
                content
                    .frame(maxWidth: .infinity, maxHeight: .infinity)

                if isPresented {
                    resizeHandle(available: available)
                    panel
                        .frame(width: panelWidth(storedWidth, available: available))
                        .frame(maxHeight: .infinity)
                        .modifier(InspectorBackground())
                        .transition(reduceMotion ? .opacity : .move(edge: .trailing))
                        .accessibilityElement(children: .contain)
                        .accessibilityLabel("Inspector")
                }
            }
            .animation(reduceMotion ? nil : .easeInOut(duration: 0.2), value: isPresented)
        }
    }

    private func panelWidth(_ proposed: Double, available: Double) -> Double {
        let upper = min(panelRange.upperBound, available - minimumContentWidth)
        let lower = min(panelRange.lowerBound, upper)
        return max(0, min(max(proposed, lower), upper))
    }

    /// The divider doubles as the drag handle; the hit area is wider than the line.
    private func resizeHandle(available: Double) -> some View {
        let width = panelWidth(storedWidth, available: available)
        func resize(by delta: Double) {
            storedWidth = panelWidth(width + delta, available: available)
        }
        return Divider()
            .overlay {
                Color.clear
                    .frame(width: 8)
                    .contentShape(Rectangle())
                    .modifier(ColumnResizePointer(isDragging: dragStartWidth != nil))
                    .gesture(
                        DragGesture(minimumDistance: 1, coordinateSpace: .global)
                            .onChanged { value in
                                let start = dragStartWidth ?? width
                                dragStartWidth = start
                                storedWidth = panelWidth(start - value.translation.width, available: available)
                            }
                            .onEnded { _ in dragStartWidth = nil }
                    )
                    // Reachable by Tab when keyboard navigation is on.
                    .focusable(interactions: .activate)
                    .onKeyPress(.leftArrow) { resize(by: 20); return .handled }
                    .onKeyPress(.rightArrow) { resize(by: -20); return .handled }
                    .accessibilityElement()
                    .accessibilityLabel("Inspector width")
                    .accessibilityValue("\(Int(width)) points")
                    .accessibilityAdjustableAction { direction in
                        switch direction {
                        case .increment: resize(by: 20)
                        case .decrement: resize(by: -20)
                        @unknown default: break
                        }
                    }
            }
            // Above the panel, whose background would cover half the hit area.
            .zIndex(1)
    }
}

/// The material behind the inspector.
///
/// The panel is laid out by hand, so nothing gives it the background a system
/// inspector gets. It is a surface beside the content rather than a control
/// floating over it, so on macOS 26 it is a thin material, not glass.
private struct InspectorBackground: ViewModifier {
    func body(content: Content) -> some View {
        if #available(macOS 26, *) {
            content.background(.thinMaterial)
        } else {
            content.background(.regularMaterial)
        }
    }
}

/// The left-right resize pointer.
private struct ColumnResizePointer: ViewModifier {
    let isDragging: Bool

    func body(content: Content) -> some View {
        if #available(macOS 15, *) {
            content.pointerStyle(.columnResize)
        } else {
            content.modifier(PushedResizeCursor(isDragging: isDragging))
        }
    }
}

/// `pointerStyle` for macOS 14, balancing every push of the cursor with a pop.
private struct PushedResizeCursor: ViewModifier {
    let isDragging: Bool
    @State private var isPushed = false
    @State private var isHovering = false

    func body(content: Content) -> some View {
        content
            .onHover { isHovering = $0; update() }
            .onChange(of: isDragging) { update() }
            .onDisappear { isHovering = false; pop() }
    }

    private func update() {
        if isHovering || isDragging {
            guard !isPushed else { return }
            NSCursor.resizeLeftRight.push()
            isPushed = true
        } else {
            pop()
        }
    }

    private func pop() {
        guard isPushed else { return }
        NSCursor.pop()
        isPushed = false
    }
}

/// The native `NSSearchField` as a toolbar item: system look, clear button, and
/// Escape to clear. Edit > Find focuses it by incrementing `focusRequests`.
struct ToolbarSearchField: NSViewRepresentable {
    @Binding var text: String
    let prompt: String
    let focusRequests: Int

    func makeNSView(context: Context) -> NSSearchField {
        let field = NSSearchField()
        field.placeholderString = prompt
        field.setAccessibilityLabel("Search items")
        field.delegate = context.coordinator
        // The clear button sends the action without a text-change notification.
        field.target = context.coordinator
        field.action = #selector(Coordinator.searchFieldChanged(_:))
        context.coordinator.field = field
        context.coordinator.handledFocusRequests = focusRequests
        return field
    }

    func updateNSView(_ field: NSSearchField, context: Context) {
        context.coordinator.text = $text
        // Keep in step with changes made elsewhere, such as Clear Filters.
        if field.stringValue != text { field.stringValue = text }
        if context.coordinator.handledFocusRequests != focusRequests {
            context.coordinator.handledFocusRequests = focusRequests
            // Not during a view update: taking focus can change view state.
            DispatchQueue.main.async { [weak field] in
                guard let field else { return }
                field.window?.makeFirstResponder(field)
            }
        }
    }

    func makeCoordinator() -> Coordinator { Coordinator(text: $text) }

    @MainActor
    final class Coordinator: NSObject, NSSearchFieldDelegate {
        var text: Binding<String>
        weak var field: NSSearchField?
        var handledFocusRequests = 0

        init(text: Binding<String>) { self.text = text }

        func controlTextDidChange(_ notification: Notification) {
            if let field { text.wrappedValue = field.stringValue }
        }

        @objc func searchFieldChanged(_ sender: NSSearchField) {
            text.wrappedValue = sender.stringValue
        }
    }
}
