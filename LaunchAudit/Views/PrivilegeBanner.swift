import SwiftUI

/// Says that some areas need administrator access, and offers what to do about it.
///
/// Pairs with `ScanViewModel.shouldShowPrivilegeBanner` for visibility.
struct PrivilegeBanner: View {
    @Environment(ScanViewModel.self) private var viewModel

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: "lock.shield.fill")
                .font(.title2)
                .foregroundStyle(RiskLevel.high.glyphColor)
                .frame(width: 28)
                .accessibilityHidden(true)

            VStack(alignment: .leading, spacing: 6) {
                Text(headline)
                    .font(.headline)
                    .accessibilityAddTraits(.isHeader)

                // From Markdown, so that commands are set as code instead of
                // showing literal backticks.
                ForEach(paragraphs, id: \.self) { paragraph in
                    Text(LocalizedStringKey(paragraph))
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }

                if let failure = viewModel.privilegeFailureMessage {
                    Text(verbatim: failure)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                }

                FlowLayout(spacing: 10) {
                    HelperActionButton(isExplained: true)
                        .buttonStyle(.borderedProminent)
                    if viewModel.privilegeStatus != .notInstalled {
                        Button { viewModel.startScan() } label: {
                            Label("Scan Again", systemImage: "arrow.clockwise")
                        }
                        .buttonStyle(.bordered)
                        .disabled(viewModel.isScanning)
                    }
                }
                .controlSize(.small)
                .padding(.top, 2)
            }

            Spacer(minLength: 8)

            Button {
                viewModel.dismissPrivilegeBanner()
            } label: {
                Image(systemName: "xmark")
                    .font(.caption.bold())
                    .foregroundStyle(.secondary)
                    .padding(4)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .help(dismissHelp)
            .accessibilityLabel("Dismiss")
            .accessibilityHint(dismissHelp)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 12)
        .background(Color.orange.opacity(0.10), in: CardMetrics.shape)
        .overlay(CardMetrics.shape.strokeBorder(Color.orange.opacity(0.35), lineWidth: 1))
        .accessibilityElement(children: .contain)
    }

    private var dismissHelp: String {
        viewModel.privilegeStatus == .notInstalled
            ? "Dismiss. You can turn the helper on later from the LaunchAudit menu."
            : "Dismiss until the next scan"
    }

    private var headline: String {
        switch viewModel.privilegeStatus {
        case .failed: return "The privileged helper is unavailable"
        case .requiresApproval: return "The privileged helper needs your approval"
        default: return "Some areas need administrator access"
        }
    }

    private var paragraphs: [String] {
        switch viewModel.privilegeStatus {
        case .failed:
            return [
                "LaunchAudit could not start its helper, so it could not read "
                    + "\(HelperWording.readsSentence). Those categories are reported as "
                    + "incomplete rather than empty.",
                HelperWording.alternative,
            ]
        case .requiresApproval:
            return [
                "Only administrators can read \(HelperWording.readsSentence). Approve the helper "
                    + "in System Settings → General → Login Items & Extensions, then scan again.",
                HelperWording.behavior,
                HelperWording.alternative,
            ]
        default:
            return [
                "Only administrators can read \(HelperWording.readsSentence). LaunchAudit can "
                    + "install a small helper to do that.",
                "\(HelperWording.behavior) \(HelperWording.approval)",
                HelperWording.alternative,
            ]
        }
    }
}

/// The next step toward administrator access, whatever that currently is.
struct HelperActionButton: View {
    @Environment(ScanViewModel.self) private var viewModel
    /// Whether what the helper does is already on screen beside the button. If
    /// not, the button asks first.
    var isExplained = false

    var body: some View {
        switch viewModel.privilegeStatus {
        case .notInstalled, .unknown:
            Button(isExplained ? "Turn On Helper" : "Turn On Helper…") {
                if isExplained {
                    Task { await viewModel.turnOnHelper() }
                } else {
                    viewModel.isConfirmingHelperInstall = true
                }
            }
            .disabled(viewModel.isScanning)
        case .requiresApproval, .failed:
            Button("Open Login Items Settings", systemImage: "arrow.up.right.square") {
                viewModel.openLoginItemsSettings()
            }
        case .enabled:
            Button("Scan Again", systemImage: "arrow.clockwise") { viewModel.startScan() }
                .disabled(viewModel.isScanning)
        }
    }
}
