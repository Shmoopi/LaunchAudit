import SwiftUI

struct WelcomeView: View {
    @Environment(ScanViewModel.self) private var viewModel

    /// Off until the user turns it on: installing a root helper is their decision,
    /// not a side effect of starting a scan.
    @State private var useHelper = false

    var body: some View {
        ScrollView(.vertical, showsIndicators: true) {
            VStack(spacing: 20) {
                // App icon and title
                VStack(spacing: 8) {
                    Image(nsImage: NSApp.applicationIconImage)
                        .resizable()
                        .scaledToFit()
                        .frame(width: 64, height: 64)
                        .accessibilityHidden(true)

                    Text("Welcome to LaunchAudit")
                        .font(.title2.bold())
                        .accessibilityAddTraits(.isHeader)

                    Text("Comprehensive macOS persistence auditor")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                .padding(.top, 16)

                // What it does
                GroupBox {
                    VStack(alignment: .leading, spacing: 12) {
                        Label("What LaunchAudit Does", systemImage: "magnifyingglass")
                            .font(.subheadline.bold())
                            .accessibilityAddTraits(.isHeader)

                        Text("Scans your Mac for every known persistence mechanism \u{2014} software registered to run automatically at boot, login, on a schedule, or in response to system events.")
                            .font(.caption)
                            .fixedSize(horizontal: false, vertical: true)

                        VStack(alignment: .leading, spacing: 6) {
                            FeatureRow(
                                icon: "checklist",
                                title: "\(PersistenceCategory.allCases.count) Persistence Categories",
                                detail: "Launch daemons, login items, cron jobs, kernel extensions, browser extensions, and more"
                            )
                            FeatureRow(
                                icon: "checkmark.seal",
                                title: "Code Signature Verification",
                                detail: "Validates signing status, notarization, and developer identity"
                            )
                            FeatureRow(
                                icon: "exclamationmark.shield",
                                title: "Risk Analysis",
                                detail: "Scores each item from Informational to Critical"
                            )
                            FeatureRow(
                                icon: "square.and.arrow.up",
                                title: "Exportable Reports",
                                detail: "Export as JSON, CSV, or self-contained HTML"
                            )
                        }
                    }
                    .padding(2)
                }

                // Why permissions are needed
                GroupBox {
                    VStack(alignment: .leading, spacing: 10) {
                        Label("Administrator Access", systemImage: "lock.shield")
                            .font(.subheadline.bold())
                            .accessibilityAddTraits(.isHeader)

                        Text("LaunchAudit never changes anything. Most of a scan needs no special access, but only administrators can read:")
                            .font(.caption)
                            .fixedSize(horizontal: false, vertical: true)

                        VStack(alignment: .leading, spacing: 4) {
                            ForEach(HelperWording.reads, id: \.self) { PermissionRow(title: $0) }
                        }

                        if viewModel.privilegeStatus == .enabled {
                            Label("The privileged helper is turned on", systemImage: "checkmark.circle.fill")
                                .font(.caption.bold())
                        } else {
                            Toggle("Read these too, using a privileged helper", isOn: $useHelper)
                                .font(.caption.bold())
                        }

                        Text("\(HelperWording.behavior) \(HelperWording.approval)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)

                        Text("Without it, those areas are reported as incomplete. You can turn it on or remove it at any time from the LaunchAudit menu.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .padding(2)
                }

                VStack(spacing: 8) {
                    Button { viewModel.beginAudit(useHelper: useHelper) } label: {
                        Label("Begin Audit", systemImage: "play.fill")
                            .font(.headline)
                            .frame(maxWidth: 220)
                            .padding(.vertical, 4)
                    }
                    .controlSize(.large)
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
                    .disabled(viewModel.isScanning)

                    // An escape hatch. "Begin Audit" used to be the only control,
                    // and with no `.cancelAction` button Escape did nothing either —
                    // so a first-run user who wanted to read the docs first, or who
                    // was not ready to approve a background item, was stuck.
                    Button("Not Now") { viewModel.dismissWelcome() }
                        .buttonStyle(.link)
                        .keyboardShortcut(.cancelAction)
                }
                .padding(.bottom, 16)
            }
            .padding(.horizontal, 24)
        }
        .scrollBounceBehavior(.basedOnSize)
        .frame(width: 460, height: 600)
    }
}

// MARK: - Subviews

private struct FeatureRow: View {
    let icon: String
    let title: String
    let detail: String

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: icon)
                .foregroundStyle(.tint)
                .accessibilityHidden(true)
                .frame(width: 16)
                .font(.caption)
            VStack(alignment: .leading, spacing: 1) {
                Text(title).font(.caption.bold())
                Text(detail)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }
}

private struct PermissionRow: View {
    let title: String

    var body: some View {
        HStack(spacing: 6) {
            Image(systemName: "lock.fill")
                .foregroundStyle(.secondary)
                .font(.caption2)
                .accessibilityHidden(true)
            Text(title)
                .font(.caption)
        }
    }
}
