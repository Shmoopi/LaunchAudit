import AppKit
import SwiftUI

// MARK: - Pasteboard and Finder

enum Pasteboard {
    @MainActor static func copy(_ text: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }
}

enum Finder {
    static let missingFileHelp =
        "The file is no longer there, or this account cannot see it"

    static func canReveal(_ path: String) -> Bool {
        FileManager.default.fileExists(atPath: path)
    }

    @MainActor static func reveal(_ path: String) {
        NSWorkspace.shared.selectFile(path, inFileViewerRootedAtPath: "")
    }
}

/// "Reveal in Finder" for a context menu. Disabled, and saying why, when the file
/// has gone: the command used to do nothing at all.
struct RevealMenuItem: View {
    let path: String

    var body: some View {
        let exists = Finder.canReveal(path)
        Button(exists ? "Reveal in Finder" : "Reveal in Finder (File Not Found)") {
            Finder.reveal(path)
        }
        .disabled(!exists)
    }
}

// MARK: - Text

/// Selectable text that wraps between any two characters and never hyphenates.
///
/// SwiftUI's `Text` hyphenates long words, so `com.sketchy.updater` was shown as
/// "com.sketchy.up-" / "dater". That is misleading in a tool whose job is reporting
/// exact identifiers, and zero-width break characters would end up in whatever the
/// user copied. AppKit can wrap by character without adding anything.
struct VerbatimText: NSViewRepresentable {
    let text: String
    var font: NSFont = .preferredFont(forTextStyle: .callout)
    /// Zero for no limit. The last line is truncated.
    var maximumLines = 0
    var accessibilityLabel: String?

    static func monospaced(_ style: NSFont.TextStyle) -> NSFont {
        .monospacedSystemFont(
            ofSize: NSFont.preferredFont(forTextStyle: style).pointSize, weight: .regular
        )
    }

    func makeNSView(context: Context) -> NSTextField {
        let field = NSTextField(wrappingLabelWithString: "")
        field.isSelectable = true
        field.lineBreakMode = .byCharWrapping
        field.cell?.truncatesLastVisibleLine = true
        field.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        field.setContentHuggingPriority(.defaultLow, for: .horizontal)
        return field
    }

    func updateNSView(_ field: NSTextField, context: Context) {
        if field.stringValue != text { field.stringValue = text }
        if field.font != font { field.font = font }
        field.maximumNumberOfLines = maximumLines
        field.setAccessibilityLabel(accessibilityLabel)
    }

    func sizeThatFits(
        _ proposal: ProposedViewSize, nsView field: NSTextField, context: Context
    ) -> CGSize? {
        guard let cell = field.cell else { return nil }
        let unbounded = NSRect(x: 0, y: 0, width: 100_000, height: 100_000)
        let natural = cell.cellSize(forBounds: unbounded)
        let width = max(proposal.width ?? natural.width, 40)
        guard width < natural.width else { return natural }
        var bounds = unbounded
        bounds.size.width = width
        return CGSize(width: width, height: cell.cellSize(forBounds: bounds).height)
    }
}

/// Small borderless copy button.
struct CopyButton: View {
    let label: String
    let text: String

    var body: some View {
        Button { Pasteboard.copy(text) } label: {
            Image(systemName: "doc.on.doc").font(.caption)
        }
        .buttonStyle(.borderless)
        .help(label)
        .accessibilityLabel(label)
    }
}

// MARK: - Bars

extension View {
    /// Pin a bar to an edge of a scrolling column.
    ///
    /// On macOS 26 the system draws the edge effect, and an opaque band with a
    /// divider would sit on top of it. Earlier systems need both.
    @ViewBuilder
    func edgeBar(_ edge: VerticalEdge, @ViewBuilder content: () -> some View) -> some View {
        if #available(macOS 26, *) {
            safeAreaBar(edge: edge, spacing: 0, content: content)
        } else {
            safeAreaInset(edge: edge, spacing: 0, content: content)
        }
    }
}

/// One strip inside an `edgeBar`.
struct BarStrip<Content: View>: View {
    var dividerEdge: VerticalEdge = .bottom
    @ViewBuilder let content: Content

    var body: some View {
        if #available(macOS 26, *) {
            padded
        } else {
            VStack(spacing: 0) {
                if dividerEdge == .top { Divider() }
                padded.background(.bar)
                if dividerEdge == .bottom { Divider() }
            }
        }
    }

    private var padded: some View {
        content
            .padding(.horizontal, 12)
            .padding(.vertical, 6)
            .frame(maxWidth: .infinity, alignment: .leading)
    }
}

/// A message about the results, with something to do about it.
struct MessageStrip<Actions: View>: View {
    let text: String
    let symbol: String
    var tint: Color = .secondary
    @ViewBuilder let actions: Actions

    var body: some View {
        BarStrip {
            HStack(spacing: 8) {
                Image(systemName: symbol)
                    .foregroundStyle(tint)
                    .accessibilityHidden(true)
                Text(text)
                    .font(.callout)
                    .lineLimit(2)
                    .help(text)
                Spacer(minLength: 0)
                actions.controlSize(.small)
            }
            // `.combine` here would swallow the buttons.
            .accessibilityElement(children: .contain)
        }
    }
}

// MARK: - Cards

enum CardMetrics {
    /// One radius for the cards and everything drawn around them. `GroupBox` has
    /// its own, which changed in macOS 26, so an outline drawn over it never fit.
    static var cornerRadius: CGFloat {
        if #available(macOS 26, *) { return 12 }
        return 8
    }

    static var shape: RoundedRectangle {
        RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
    }
}

/// A titled dashboard section on the shared card background.
struct CardGroupBoxStyle: GroupBoxStyle {
    func makeBody(configuration: Configuration) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            configuration.label
                .font(.headline)
                .accessibilityAddTraits(.isHeader)
            configuration.content
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.quinary, in: CardMetrics.shape)
    }
}

/// A card that is a button: hover, press and focus are drawn on the card's shape.
struct CardButtonStyle: ButtonStyle {
    let tint: Color

    func makeBody(configuration: Configuration) -> some View {
        Card(configuration: configuration, tint: tint)
    }

    private struct Card: View {
        let configuration: Configuration
        let tint: Color
        @State private var isHovered = false

        var body: some View {
            configuration.label
                .background(configuration.isPressed ? .quaternary : .quinary, in: CardMetrics.shape)
                // A stroke rather than a scale-and-shadow effect, which forced an
                // offscreen render pass per card.
                .overlay(CardMetrics.shape.strokeBorder(isHovered ? tint : .clear, lineWidth: 2))
                .contentShape(CardMetrics.shape)
                .contentShape(.focusEffect, CardMetrics.shape)
                .onHover { isHovered = $0 }
        }
    }
}

/// A full-width row that is a button, highlighted on hover.
struct RowButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        Row(configuration: configuration)
    }

    private struct Row: View {
        let configuration: Configuration
        @State private var isHovered = false
        @Environment(\.isEnabled) private var isEnabled

        var body: some View {
            configuration.label
                .padding(.vertical, 4)
                .padding(.horizontal, 6)
                .background(
                    Color.primary.opacity(
                        !isEnabled ? 0 : configuration.isPressed ? 0.12 : isHovered ? 0.06 : 0
                    ),
                    in: shape
                )
                .contentShape(shape)
                .contentShape(.focusEffect, shape)
                .onHover { isHovered = $0 }
        }

        private var shape: RoundedRectangle { RoundedRectangle(cornerRadius: 6, style: .continuous) }
    }
}

// MARK: - Flow layout

/// Lays views out left to right, wrapping to as many rows as they need.
struct FlowLayout: Layout {
    var spacing: CGFloat = 6

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        arrange(width: proposal.width ?? .infinity, subviews: subviews).size
    }

    func placeSubviews(
        in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()
    ) {
        let frames = arrange(width: bounds.width, subviews: subviews).frames
        for (subview, frame) in zip(subviews, frames) {
            subview.place(
                at: CGPoint(x: bounds.minX + frame.minX, y: bounds.minY + frame.minY),
                proposal: ProposedViewSize(frame.size)
            )
        }
    }

    private func arrange(width: CGFloat, subviews: Subviews) -> (frames: [CGRect], size: CGSize) {
        var frames: [CGRect] = []
        var origin = CGPoint.zero
        var rowHeight: CGFloat = 0
        var usedWidth: CGFloat = 0

        for subview in subviews {
            var size = subview.sizeThatFits(.unspecified)
            // Wider than a whole row: give it the row, not more.
            if size.width > width {
                size = subview.sizeThatFits(ProposedViewSize(width: width, height: nil))
            }
            if origin.x > 0, origin.x + size.width > width {
                origin = CGPoint(x: 0, y: origin.y + rowHeight + spacing)
                rowHeight = 0
            }
            frames.append(CGRect(origin: origin, size: size))
            rowHeight = max(rowHeight, size.height)
            usedWidth = max(usedWidth, origin.x + size.width)
            origin.x += size.width + spacing
        }
        return (frames, CGSize(width: usedWidth, height: origin.y + rowHeight))
    }
}
