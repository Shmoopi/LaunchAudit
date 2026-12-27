import SwiftUI

extension SigningState {
    /// Short name for the table cell.
    var cellTitle: String {
        switch self {
        case .apple: return "Apple"
        case .notarized: return "Notarized"
        case .appStore: return "App Store"
        case .notarizationUnconfirmed, .signed: return "Signed"
        case .notNotarized: return "Not notarized"
        case .adHoc: return "Ad-hoc"
        case .untrusted: return "Untrusted"
        case .modified: return "Modified"
        case .revoked: return "Revoked"
        case .unsigned: return "Unsigned"
        case .unverified: return "Not verified"
        }
    }

    /// Second line for states whose title alone would leave out what matters.
    var qualifier: String? {
        self == .notarizationUnconfirmed ? "Notarization not confirmed offline" : nil
    }

    /// Distinct glyphs per state, not just distinct tints.
    var sfSymbol: String {
        switch self {
        case .apple: return "apple.logo"
        case .notarized: return "checkmark.seal.fill"
        case .appStore: return "bag.fill"
        case .notarizationUnconfirmed, .signed: return "checkmark.seal"
        case .notNotarized: return "seal.fill"
        case .adHoc: return "person.fill.questionmark"
        case .untrusted: return "person.crop.circle.badge.xmark"
        case .modified: return "exclamationmark.octagon.fill"
        case .revoked: return "xmark.shield.fill"
        case .unsigned: return "xmark.seal.fill"
        case .unverified: return "questionmark.circle"
        }
    }

    var tint: Color {
        switch self {
        case .apple, .signed, .unverified: return .secondary
        case .notarized, .appStore, .notarizationUnconfirmed: return RiskLevel.low.glyphColor
        case .notNotarized: return RiskLevel.medium.glyphColor
        case .adHoc, .unsigned: return RiskLevel.high.glyphColor
        case .untrusted, .modified, .revoked: return RiskLevel.critical.glyphColor
        }
    }
}

struct SigningCellView: View {
    let state: SigningState
    /// Increased in a selected row, where the tints are unreadable on the accent color.
    @Environment(\.backgroundProminence) private var backgroundProminence

    var body: some View {
        Label {
            VStack(alignment: .leading, spacing: 1) {
                Text(state.cellTitle)
                    .font(.caption)
                    .fontWeight(state.isFailedSignature ? .semibold : .regular)
                if let qualifier = state.qualifier {
                    Text(qualifier)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
            }
        } icon: {
            Image(systemName: state.sfSymbol)
                .foregroundStyle(backgroundProminence == .increased
                                 ? AnyShapeStyle(.primary) : AnyShapeStyle(state.tint))
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Signature: " + [state.cellTitle, state.qualifier]
            .compactMap { $0 }.joined(separator: ", "))
        .help(state.explanation)
    }
}

extension NotarizationStatus {
    /// `displayName`, except that "unknown" says why.
    var detailText: String {
        self == .unknownOffline ? "Notarization not confirmed offline" : displayName
    }
}

extension RunContext {
    var displayName: String {
        switch self {
        case .boot: return "At boot"
        case .login: return "At login"
        case .scheduled: return "On a schedule"
        case .onDemand: return "On demand"
        case .triggered: return "When triggered by an event"
        case .always: return "Always running"
        case .manual: return "Only when started manually"
        case .unknown: return "Unknown"
        }
    }
}
