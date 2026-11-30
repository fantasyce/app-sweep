import SwiftUI

/// Original "Nordic Studio" tokenized UI primitives:
/// Every screen, toolbar, list, modal, and popover must consume these unified primitives —
/// zero ad-hoc `.bordered`, `.link`, `.segmented`, or `.roundedBorder` system leftovers.
struct PaperPalette {
    let scheme: ColorScheme
    var paper: Color { color("F5F7FA", "11141A") }
    var surface: Color { color("FFFFFF", "191E27") }
    var sidebar: Color { color("ECEFF4", "151922") }
    var linen: Color { color("EDF1F6", "1F2531") }
    var ink: Color { color("111827", "F1F5F9") }
    var secondary: Color { color("5C6678", "94A3B8") }
    var line: Color { color("E2E8F0", "293140") }
    var accent: Color { color("0D8A7E", "2DD4BF") }
    var accentDeep: Color { color("096B62", "14B8A6") }
    var sage: Color { color("E6F5F3", "143030") }
    var coral: Color { color("FDEEEB", "3C2124") }
    var warning: Color { color("D97706", "F59E0B") }
    var dangerText: Color { color("C23B2B", "F87171") }
    var onAccent: Color { color("FFFFFF", "052522") }

    private func color(_ light: String, _ dark: String) -> Color {
        let value = UInt64(scheme == .dark ? dark : light, radix: 16)!
        return Color(red: Double((value >> 16) & 255) / 255, green: Double((value >> 8) & 255) / 255, blue: Double(value & 255) / 255)
    }
}

struct PaperBackground: View {
    @Environment(\.colorScheme) private var scheme
    var sidebar = false
    var body: some View {
        if sidebar {
            VisualEffectBackground(material: .sidebar, blendingMode: .behindWindow)
                .allowsHitTesting(false).accessibilityHidden(true)
        } else {
            PaperPalette(scheme: scheme).paper
                .allowsHitTesting(false).accessibilityHidden(true)
        }
    }
}

// MARK: - Unified Studio Card Surface

struct StudioCardModifier: ViewModifier {
    @Environment(\.colorScheme) private var scheme
    var cornerRadius: CGFloat = 12
    var highlighted: Bool = false
    var interactive: Bool = false
    @State private var hovered = false

    func body(content: Content) -> some View {
        let palette = PaperPalette(scheme: scheme)
        content
            .background(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .fill(palette.surface)
            )
            .overlay(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .stroke(
                        highlighted
                            ? palette.accent.opacity(scheme == .dark ? 0.55 : 0.45)
                            : (hovered && interactive ? palette.accent.opacity(0.32) : palette.line),
                        lineWidth: highlighted ? 1.25 : 1
                    )
            )
            .shadow(
                color: Color.black.opacity(scheme == .dark ? (hovered && interactive ? 0.32 : 0.20) : (hovered && interactive ? 0.075 : 0.03)),
                radius: hovered && interactive ? 10 : 5,
                y: hovered && interactive ? 4 : 2
            )
            .scaleEffect(hovered && interactive ? 1.005 : 1.0)
            .animation(.spring(response: 0.24, dampingFraction: 0.82), value: hovered)
            .onHover { inside in
                if interactive { hovered = inside }
            }
    }
}

extension View {
    func studioCard(cornerRadius: CGFloat = 12, highlighted: Bool = false, interactive: Bool = false) -> some View {
        modifier(StudioCardModifier(cornerRadius: cornerRadius, highlighted: highlighted, interactive: interactive))
    }
}

struct PencilFrame: Shape {
    func path(in rect: CGRect) -> Path {
        RoundedRectangle(cornerRadius: 10, style: .continuous).path(in: rect.insetBy(dx: 0.5, dy: 0.5))
    }
}

// MARK: - Unified Button Hierarchy (Primary / Secondary / Ghost)

/// Primary Studio CTA button (Alpine Teal gradient + hover lift + tactile press spring).
struct PaperButton: ButtonStyle {
    @Environment(\.colorScheme) private var scheme
    @Environment(\.isEnabled) private var isEnabled
    @State private var hovered = false
    var caution = false
    var compact = false

    func makeBody(configuration: Configuration) -> some View {
        let palette = PaperPalette(scheme: scheme)
        let fill: AnyShapeStyle = caution
            ? AnyShapeStyle(palette.coral)
            : AnyShapeStyle(
                LinearGradient(
                    colors: [palette.accent, palette.accentDeep],
                    startPoint: .top,
                    endPoint: .bottom
                )
            )

        configuration.label
            .font(SketchFont.body(compact ? 12.5 : 13.5, weight: .semibold))
            .padding(.horizontal, compact ? 13 : 18)
            .padding(.vertical, compact ? 6.5 : 9)
            .foregroundColor(caution ? palette.dangerText : palette.onAccent)
            .background(fill)
            .overlay(
                RoundedRectangle(cornerRadius: compact ? 8 : 9, style: .continuous)
                    .stroke(
                        caution
                            ? palette.dangerText.opacity(0.28)
                            : Color.white.opacity(scheme == .dark ? 0.16 : 0.26),
                        lineWidth: 1
                    )
            )
            .clipShape(RoundedRectangle(cornerRadius: compact ? 8 : 9, style: .continuous))
            .shadow(
                color: (caution ? palette.dangerText : palette.accent).opacity(isEnabled ? (hovered ? 0.26 : 0.14) : 0.0),
                radius: hovered ? 9 : 4,
                y: hovered ? 3.5 : 1.5
            )
            .scaleEffect(configuration.isPressed ? 0.97 : (hovered && isEnabled ? 1.012 : 1.0))
            .opacity(isEnabled ? (configuration.isPressed ? 0.9 : 1.0) : 0.42)
            .contentShape(Rectangle())
            .animation(.spring(response: 0.22, dampingFraction: 0.78), value: configuration.isPressed)
            .animation(.spring(response: 0.22, dampingFraction: 0.78), value: hovered)
            .onHover { hovered = $0 }
    }
}

/// Secondary Studio button — replaces all dated `.buttonStyle(.bordered)` controls.
struct StudioSecondaryButton: ButtonStyle {
    @Environment(\.colorScheme) private var scheme
    @Environment(\.isEnabled) private var isEnabled
    @State private var hovered = false
    var compact = false
    var destructive = false

    func makeBody(configuration: Configuration) -> some View {
        let palette = PaperPalette(scheme: scheme)
        configuration.label
            .font(SketchFont.body(compact ? 12 : 13, weight: .medium))
            .padding(.horizontal, compact ? 10 : 14)
            .padding(.vertical, compact ? 5.5 : 8)
            .foregroundColor(destructive ? palette.dangerText : palette.ink)
            .background(
                RoundedRectangle(cornerRadius: compact ? 7.5 : 8.5, style: .continuous)
                    .fill(hovered && isEnabled ? (destructive ? palette.coral : palette.linen) : palette.surface)
            )
            .overlay(
                RoundedRectangle(cornerRadius: compact ? 7.5 : 8.5, style: .continuous)
                    .stroke(
                        hovered && isEnabled
                            ? (destructive ? palette.dangerText.opacity(0.4) : palette.accent.opacity(0.4))
                            : palette.line,
                        lineWidth: 1
                    )
            )
            .scaleEffect(configuration.isPressed ? 0.975 : 1.0)
            .opacity(isEnabled ? 1.0 : 0.42)
            .contentShape(Rectangle())
            .animation(.spring(response: 0.20, dampingFraction: 0.82), value: hovered)
            .animation(.spring(response: 0.18, dampingFraction: 0.80), value: configuration.isPressed)
            .onHover { hovered = $0 }
    }
}

/// Ghost / inline text button — replaces all dated blue `.buttonStyle(.link)` controls.
struct StudioGhostButton: ButtonStyle {
    @Environment(\.colorScheme) private var scheme
    @Environment(\.isEnabled) private var isEnabled
    @State private var hovered = false
    var destructive = false

    func makeBody(configuration: Configuration) -> some View {
        let palette = PaperPalette(scheme: scheme)
        let tint = destructive ? palette.dangerText : palette.accent
        configuration.label
            .font(SketchFont.body(12.5, weight: .medium))
            .padding(.horizontal, 8)
            .padding(.vertical, 4.5)
            .foregroundColor(tint)
            .background(
                RoundedRectangle(cornerRadius: 7, style: .continuous)
                    .fill(hovered && isEnabled ? (destructive ? palette.coral : palette.sage) : Color.clear)
            )
            .scaleEffect(configuration.isPressed ? 0.97 : 1.0)
            .opacity(isEnabled ? 1.0 : 0.42)
            .contentShape(Rectangle())
            .animation(.easeOut(duration: 0.14), value: hovered)
            .onHover { hovered = $0 }
    }
}

// MARK: - Unified Studio Segmented Pill Control (Replaces Dated AppKit .segmented Pickers)

struct StudioSegmentedControl<SelectionValue: Hashable>: View {
    struct Option: Identifiable {
        let value: SelectionValue
        let title: String
        var id: SelectionValue { value }
    }

    @Binding var selection: SelectionValue
    let options: [Option]
    var disabled: Bool = false

    @Environment(\.colorScheme) private var scheme
    @Namespace private var pillNS

    var body: some View {
        let palette = PaperPalette(scheme: scheme)
        HStack(spacing: 3) {
            ForEach(options) { opt in
                let isSelected = selection == opt.value
                Button {
                    guard !disabled else { return }
                    withAnimation(.spring(response: 0.28, dampingFraction: 0.84)) {
                        selection = opt.value
                    }
                } label: {
                    Text(opt.title)
                        .font(SketchFont.body(12.5, weight: isSelected ? .semibold : .medium))
                        .foregroundColor(isSelected ? palette.ink : palette.secondary)
                        .padding(.horizontal, 12)
                        .padding(.vertical, 6)
                        .background {
                            if isSelected {
                                RoundedRectangle(cornerRadius: 7.5, style: .continuous)
                                    .fill(palette.surface)
                                    .overlay(
                                        RoundedRectangle(cornerRadius: 7.5, style: .continuous)
                                            .stroke(palette.line, lineWidth: 0.8)
                                    )
                                    .shadow(color: Color.black.opacity(scheme == .dark ? 0.24 : 0.06), radius: 3, y: 1)
                                    .matchedGeometryEffect(id: "studioSegment", in: pillNS)
                            }
                        }
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .disabled(disabled)
            }
        }
        .padding(3)
        .background(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .fill(palette.linen)
                .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).stroke(palette.line.opacity(0.8), lineWidth: 1))
        )
        .opacity(disabled ? 0.55 : 1.0)
    }
}

// MARK: - Unified Studio Search Field

struct StudioSearchField: View {
    let placeholder: String
    @Binding var text: String
    var disabled: Bool = false

    @Environment(\.colorScheme) private var scheme

    var body: some View {
        let palette = PaperPalette(scheme: scheme)
        HStack(spacing: 7) {
            Image(systemName: "magnifyingglass")
                .font(.system(size: 12, weight: .medium))
                .foregroundColor(palette.secondary)
            TextField(placeholder, text: $text)
                .textFieldStyle(.plain)
                .font(SketchFont.body(12.5))
                .foregroundColor(palette.ink)
                .disabled(disabled)
            if !text.isEmpty {
                Button {
                    text = ""
                } label: {
                    Image(systemName: "xmark.circle.fill")
                        .font(.system(size: 12))
                        .foregroundColor(palette.secondary.opacity(0.8))
                }
                .buttonStyle(.plain)
            }
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 6.5)
        .background(
            RoundedRectangle(cornerRadius: 8.5, style: .continuous)
                .fill(palette.surface)
                .overlay(RoundedRectangle(cornerRadius: 8.5, style: .continuous).stroke(palette.line, lineWidth: 1))
        )
    }
}

// MARK: - Unified Studio Badge

struct StudioBadge: View {
    enum Tone { case neutral, accent, warning, caution }
    let text: String
    var tone: Tone = .neutral
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        let palette = PaperPalette(scheme: scheme)
        let bg: Color
        let fg: Color
        switch tone {
        case .neutral: bg = palette.linen; fg = palette.secondary
        case .accent: bg = palette.sage; fg = palette.accent
        case .warning: bg = palette.warning.opacity(scheme == .dark ? 0.22 : 0.14); fg = palette.warning
        case .caution: bg = palette.coral; fg = palette.dangerText
        }
        return Text(text)
            .font(SketchFont.body(11, weight: .medium))
            .foregroundColor(fg)
            .padding(.horizontal, 7.5)
            .padding(.vertical, 2.5)
            .background(bg)
            .clipShape(Capsule())
    }
}

enum SketchFont {
    static func register() { }
    static func body(_ size: CGFloat = 14, weight: Font.Weight = .regular) -> Font {
        .system(size: size, weight: weight, design: .default)
    }
    static func mono(_ size: CGFloat = 12, weight: Font.Weight = .medium) -> Font {
        .system(size: size, weight: weight, design: .monospaced)
    }
}

func byteText(_ bytes: Int64) -> String { ByteCountFormatter.string(fromByteCount: bytes, countStyle: .file) }
