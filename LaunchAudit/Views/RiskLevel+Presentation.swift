import SwiftUI
import AppKit

/// Presentation for `RiskLevel`. Lives in the app layer so `LaunchAuditKit`
/// stays free of UI framework dependencies.
extension RiskLevel {

    /// Fill color for badges, dots and chart marks.
    ///
    /// These are deliberately darker than the generic system accent colors: white
    /// text on `.systemYellow` measures about 1.4:1 and on `.systemOrange` about
    /// 2.1:1, both far below the 4.5:1 minimum for the 11pt text used in badges.
    /// Every pairing below clears 5:1.
    var color: Color {
        switch self {
        case .critical: return Color(red: 0.72, green: 0.11, blue: 0.11)
        case .high: return Color(red: 0.65, green: 0.33, blue: 0.00)
        case .medium: return Color(red: 0.99, green: 0.80, blue: 0.16)
        case .low: return Color(red: 0.13, green: 0.50, blue: 0.20)
        case .informational: return Color(nsColor: .tertiaryLabelColor)
        }
    }

    /// Text/glyph color to use on top of `color`.
    var onColor: Color {
        switch self {
        case .critical, .high, .low: return .white
        case .medium: return Color(red: 0.16, green: 0.12, blue: 0.00)
        case .informational: return Color(nsColor: .labelColor)
        }
    }

    /// Color for a bare glyph or text on a window, card or sidebar background.
    ///
    /// Not `color`, which is a fill for `onColor` text: used bare, its yellow was
    /// about 1.5:1 on white and its red about 2.5:1 on a dark sidebar. Every
    /// variant here clears 4.5:1 on the backgrounds the app draws on; see
    /// `RiskPaletteTests`.
    var glyphColor: Color {
        Color(nsColor: NSColor(name: nil) { appearance in
            let match = appearance.bestMatch(from: [
                .aqua, .darkAqua, .accessibilityHighContrastAqua, .accessibilityHighContrastDarkAqua,
            ])
            let rgb = self.glyphRGB(
                dark: match == .darkAqua || match == .accessibilityHighContrastDarkAqua,
                highContrast: match == .accessibilityHighContrastAqua
                    || match == .accessibilityHighContrastDarkAqua
            )
            return NSColor(srgbRed: rgb.red, green: rgb.green, blue: rgb.blue, alpha: 1)
        })
    }

    func glyphRGB(dark: Bool, highContrast: Bool) -> (red: Double, green: Double, blue: Double) {
        switch (self, dark, highContrast) {
        case (.critical, false, false): return (0.72, 0.11, 0.11)
        case (.critical, false, true): return (0.55, 0.00, 0.00)
        case (.critical, true, false): return (1.00, 0.54, 0.50)
        case (.critical, true, true): return (1.00, 0.73, 0.71)
        case (.high, false, false): return (0.62, 0.31, 0.00)
        case (.high, false, true): return (0.45, 0.21, 0.00)
        case (.high, true, false): return (1.00, 0.64, 0.30)
        case (.high, true, true): return (1.00, 0.76, 0.52)
        case (.medium, false, false): return (0.48, 0.36, 0.00)
        case (.medium, false, true): return (0.34, 0.25, 0.00)
        case (.medium, true, false): return (1.00, 0.84, 0.30)
        case (.medium, true, true): return (1.00, 0.91, 0.55)
        case (.low, false, false): return (0.10, 0.44, 0.17)
        case (.low, false, true): return (0.03, 0.31, 0.09)
        case (.low, true, false): return (0.42, 0.83, 0.47)
        case (.low, true, true): return (0.62, 0.93, 0.66)
        case (.informational, false, false): return (0.37, 0.37, 0.39)
        case (.informational, false, true): return (0.24, 0.24, 0.26)
        case (.informational, true, false): return (0.70, 0.70, 0.72)
        case (.informational, true, true): return (0.85, 0.85, 0.87)
        }
    }

    /// A distinct glyph per level.
    ///
    /// Risk must not be encoded by hue alone: the sidebar's colored dots are
    /// indistinguishable to a deuteranopic viewer and vanish in a grayscale print
    /// of an exported report.
    var sfSymbol: String {
        switch self {
        case .critical: return "exclamationmark.octagon.fill"
        case .high: return "exclamationmark.triangle.fill"
        case .medium: return "exclamationmark.circle.fill"
        case .low: return "checkmark.circle.fill"
        case .informational: return "info.circle"
        }
    }

    /// Spoken description for assistive technology.
    var accessibilityDescription: String {
        switch self {
        case .critical: return "Critical risk"
        case .high: return "High risk"
        case .medium: return "Medium risk"
        case .low: return "Low risk"
        case .informational: return "Informational"
        }
    }
}

/// The standard risk badge, used everywhere a level is shown inline.
struct RiskBadge: View {
    let level: RiskLevel
    var compact: Bool = false

    var body: some View {
        Label {
            Text(level.displayName)
        } icon: {
            Image(systemName: level.sfSymbol)
        }
        .labelStyle(.titleAndIcon)
        .font(.caption2.weight(.semibold))
        .foregroundStyle(level.onColor)
        .padding(.horizontal, compact ? 5 : 7)
        .padding(.vertical, 2)
        .background(level.color, in: Capsule())
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(level.accessibilityDescription)
    }
}

/// Compact risk indicator for dense contexts such as the sidebar, where the
/// glyph carries the meaning rather than the color.
struct RiskIndicator: View {
    let level: RiskLevel
    /// Increased inside a selected row, whose accent-colored background none of
    /// the glyph colors was chosen for.
    @Environment(\.backgroundProminence) private var backgroundProminence

    var body: some View {
        Image(systemName: level.sfSymbol)
            .font(.caption2)
            .foregroundStyle(backgroundProminence == .increased
                             ? AnyShapeStyle(.primary) : AnyShapeStyle(level.glyphColor))
            .accessibilityLabel(level.accessibilityDescription)
    }
}
