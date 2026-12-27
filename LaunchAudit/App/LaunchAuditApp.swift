import SwiftUI

struct LaunchAuditApp: App {
    @NSApplicationDelegateAdaptor private var appDelegate: AppDelegate
    @State private var viewModel = ScanViewModel()

    var body: some Scene {
        // One window. With a `WindowGroup`, ⌘N opened more that all shared this
        // view model: filters were mirrored, and Export put a sheet on each.
        Window("LaunchAudit", id: "main") {
            ContentView()
                .environment(viewModel)
        }
        .windowStyle(.titleBar)
        .defaultSize(width: 1200, height: 800)
        // Let the split view's own column minimums drive the window's minimum size
        // instead of pinning the content view to 900×600, which fought them.
        .windowResizability(.contentMinSize)
        .commands {
            // Views rather than inline buttons, so each menu section tracks only
            // the view-model properties it reads.
            CommandGroup(replacing: .newItem) { ScanCommands(viewModel: viewModel) }
            CommandGroup(replacing: .importExport) { ExportCommands(viewModel: viewModel) }
            CommandGroup(after: .appInfo) { HelperCommands(viewModel: viewModel) }
            CommandGroup(replacing: .textEditing) {
                Button("Find…") { viewModel.focusSearch() }
                    .keyboardShortcut("f", modifiers: .command)
            }
            CommandGroup(after: .sidebar) { ViewCommands(viewModel: viewModel) }
            CommandGroup(replacing: .help) { HelpCommands(viewModel: viewModel) }
        }
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    /// The app is its one window: nothing runs in the background, and with the
    /// window closed there would be only a menu bar left. Closing it quits.
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
}

// MARK: - Menus

private struct ScanCommands: View {
    let viewModel: ScanViewModel

    var body: some View {
        Button("New Scan") { viewModel.startScan() }
            .keyboardShortcut("r", modifiers: .command)
            .disabled(viewModel.isScanning)
        Button("Stop Scan") { viewModel.cancelScan() }
            .keyboardShortcut(".", modifiers: .command)
            .disabled(!viewModel.isScanning || viewModel.isCancelling)
    }
}

private struct ExportCommands: View {
    let viewModel: ScanViewModel

    var body: some View {
        Group {
            Button("Export as JSON…") { viewModel.presentExport(format: .json) }
                .keyboardShortcut("e", modifiers: [.command, .shift])
            Button("Export as CSV…") { viewModel.presentExport(format: .csv) }
            Button("Export as HTML Report…") { viewModel.presentExport(format: .html) }
        }
        .disabled(viewModel.lastResult == nil)
    }
}

private struct HelperCommands: View {
    let viewModel: ScanViewModel

    var body: some View {
        if viewModel.privilegeStatus == .notInstalled || viewModel.privilegeStatus == .unknown {
            Button("Turn On Privileged Helper…") { viewModel.isConfirmingHelperInstall = true }
                .disabled(viewModel.isScanning)
        } else {
            Button("Remove Privileged Helper…") { viewModel.isConfirmingHelperRemoval = true }
                .disabled(!viewModel.canRemoveHelper)
        }
    }
}

private struct ViewCommands: View {
    @Bindable var viewModel: ScanViewModel

    var body: some View {
        Button("Dashboard") { viewModel.sidebarSelection = .dashboard }
            .keyboardShortcut("1", modifiers: .command)
        Button("All Items") { viewModel.sidebarSelection = .allItems }
            .keyboardShortcut("2", modifiers: .command)
        Button(viewModel.isInspectorPresented ? "Hide Inspector" : "Show Inspector") {
            viewModel.isInspectorPresented.toggle()
        }
        .keyboardShortcut("i", modifiers: [.command, .option])

        Divider()

        Toggle("Hide Apple System Items", isOn: $viewModel.filter.hideApple)
            .keyboardShortcut("h", modifiers: [.command, .shift])
        Toggle("Hide Empty Categories", isOn: $viewModel.hideEmptyCategories)
        Button("Clear All Filters") { viewModel.clearFilters() }
            .disabled(!viewModel.hasActiveFilters)

        Divider()
    }
}

private struct HelpCommands: View {
    let viewModel: ScanViewModel
    @Environment(\.openURL) private var openURL

    var body: some View {
        Button("LaunchAudit Help") {
            openURL(URL(string: "https://github.com/shmoopi/LaunchAudit#readme")!)
        }
        Button("Show Welcome Screen") { viewModel.isWelcomePresented = true }
        Divider()
        Button("Open Login Items & Extensions Settings") { viewModel.openLoginItemsSettings() }
        Button("Report an Issue") {
            openURL(URL(string: "https://github.com/shmoopi/LaunchAudit/issues/new/choose")!)
        }
    }
}
