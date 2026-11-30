import SwiftUI
import AppKit

// MARK: - Native macOS Vibrancy Wrapper

struct VisualEffectBackground: NSViewRepresentable {
    let material: NSVisualEffectView.Material
    var blendingMode: NSVisualEffectView.BlendingMode = .behindWindow
    var state: NSVisualEffectView.State = .followsWindowActiveState

    func makeNSView(context: Context) -> NSVisualEffectView {
        let view = NSVisualEffectView()
        view.material = material
        view.blendingMode = blendingMode
        view.state = state
        return view
    }

    func updateNSView(_ view: NSVisualEffectView, context: Context) {
        view.material = material
        view.blendingMode = blendingMode
        view.state = state
    }
}

// MARK: - Original Brand Mark ("Swept Aperture" — Swiss Precision Geometry, Zero AI Sparkles)

struct AppSweepMark: View {
    var size: CGFloat = 24
    var accent: Color = Color(red: 0.055, green: 0.541, blue: 0.494)
    var monochrome: Bool = false

    var body: some View {
        Canvas { ctx, canvasSize in
            let s = min(canvasSize.width, canvasSize.height)
            let center = CGPoint(x: canvasSize.width / 2, y: canvasSize.height / 2)
            let outerR = s * 0.42
            let innerR = s * 0.24
            let strokeW = max(1.5, s * 0.105)

            // Outer 270-degree precision gauge arc (leaves a clean 90° swept aperture at top-right)
            var outerArc = Path()
            outerArc.addArc(
                center: center,
                radius: outerR,
                startAngle: .degrees(10),
                endAngle: .degrees(280),
                clockwise: false
            )
            let outerStyle = StrokeStyle(lineWidth: strokeW, lineCap: .round)
            if monochrome {
                ctx.stroke(outerArc, with: .color(.primary), style: outerStyle)
            } else {
                ctx.stroke(
                    outerArc,
                    with: .linearGradient(
                        Gradient(colors: [accent, accent.opacity(0.68)]),
                        startPoint: CGPoint(x: center.x - outerR, y: center.y + outerR),
                        endPoint: CGPoint(x: center.x + outerR, y: center.y - outerR)
                    ),
                    style: outerStyle
                )
            }

            // Inner concentric counter-arc
            var innerArc = Path()
            innerArc.addArc(
                center: center,
                radius: innerR,
                startAngle: .degrees(125),
                endAngle: .degrees(315),
                clockwise: false
            )
            ctx.stroke(
                innerArc,
                with: .color(monochrome ? .primary.opacity(0.65) : accent.opacity(0.55)),
                style: StrokeStyle(lineWidth: max(1.2, strokeW * 0.78), lineCap: .round)
            )

            // Precision diagonal sweep needle pointing into the cleared aperture
            let angle = CGFloat(-40.0 * .pi / 180.0)
            let tip = CGPoint(x: center.x + cos(angle) * (outerR * 0.94), y: center.y + sin(angle) * (outerR * 0.94))
            var needle = Path()
            needle.move(to: center)
            needle.addLine(to: tip)
            ctx.stroke(
                needle,
                with: .color(monochrome ? .primary : accent),
                style: StrokeStyle(lineWidth: max(1.4, strokeW * 0.85), lineCap: .round)
            )

            // Crisp center pivot dot
            let dotR = max(1.4, strokeW * 0.62)
            let dotRect = CGRect(x: center.x - dotR, y: center.y - dotR, width: dotR * 2, height: dotR * 2)
            ctx.fill(Path(ellipseIn: dotRect), with: .color(monochrome ? .primary : accent))
        }
        .frame(width: size, height: size)
        .accessibilityHidden(true)
    }

    /// Generates an Apple HIG-compliant monochrome template NSImage (18×18pt) for macOS Menu Bar.
    @MainActor
    static func menuBarTemplateImage(pointSize: CGFloat = 17) -> NSImage {
        let img = NSImage(size: NSSize(width: pointSize, height: pointSize), flipped: false) { rect in
            guard let cg = NSGraphicsContext.current?.cgContext else { return false }
            let s = min(rect.width, rect.height)
            let center = CGPoint(x: rect.midX, y: rect.midY)
            let outerR = s * 0.41
            let innerR = s * 0.22
            let strokeW: CGFloat = 1.75

            cg.setStrokeColor(NSColor.black.cgColor)
            cg.setFillColor(NSColor.black.cgColor)
            cg.setLineCap(.round)

            // Outer 265° precision arc (macOS flipped=false uses standard math angles: 0° right, +CCW)
            // Leave aperture open at upper-right (+10° to +80°)
            cg.setLineWidth(strokeW)
            cg.beginPath()
            cg.addArc(center: center, radius: outerR, startAngle: 82 * .pi / 180, endAngle: -10 * .pi / 180, clockwise: false)
            cg.strokePath()

            // Inner subtle secondary arc
            cg.setLineWidth(1.3)
            cg.setAlpha(0.72)
            cg.beginPath()
            cg.addArc(center: center, radius: innerR, startAngle: 120 * .pi / 180, endAngle: 265 * .pi / 180, clockwise: false)
            cg.strokePath()

            // Precision sweep blade pointing into upper-right aperture (+38°)
            cg.setAlpha(1.0)
            cg.setLineWidth(1.65)
            let angle = 38.0 * CGFloat.pi / 180.0
            cg.beginPath()
            cg.move(to: center)
            cg.addLine(to: CGPoint(x: center.x + cos(angle) * (outerR * 0.96), y: center.y + sin(angle) * (outerR * 0.96)))
            cg.strokePath()

            // Pivot dot
            let dotR: CGFloat = 1.45
            cg.fillEllipse(in: CGRect(x: center.x - dotR, y: center.y - dotR, width: dotR * 2, height: dotR * 2))
            return true
        }
        img.isTemplate = true
        return img
    }
}

// MARK: - Ambient Atmospheric Canvas Backdrop

struct AmbientCanvasBackdrop: View {
    let tint: Color
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        let palette = PaperPalette(scheme: scheme)
        ZStack {
            palette.paper
            RadialGradient(
                gradient: Gradient(colors: [
                    tint.opacity(scheme == .dark ? 0.13 : 0.085),
                    tint.opacity(scheme == .dark ? 0.04 : 0.025),
                    Color.clear
                ]),
                center: UnitPoint(x: 0.86, y: 0.08),
                startRadius: 20,
                endRadius: 520
            )
            RadialGradient(
                gradient: Gradient(colors: [
                    palette.accent.opacity(scheme == .dark ? 0.07 : 0.045),
                    Color.clear
                ]),
                center: UnitPoint(x: 0.15, y: 0.92),
                startRadius: 10,
                endRadius: 420
            )
        }
        .allowsHitTesting(false)
        .accessibilityHidden(true)
    }
}

// MARK: - Kinetic Orbital Sweep Scanner (120Hz Hardware-Accelerated Canvas)

struct OrbitalSweepScanner: View {
    var active: Bool
    var cleaningMode: Bool = false
    var size: CGFloat = 148
    var accent: Color = Color(red: 0.055, green: 0.541, blue: 0.494)
    var centerSymbol: String? = nil

    @Environment(\.colorScheme) private var scheme

    var body: some View {
        let palette = PaperPalette(scheme: scheme)
        TimelineView(.animation(minimumInterval: 1.0 / 60.0, paused: !active)) { timeline in
            scannerContent(date: timeline.date, palette: palette)
        }
        .frame(width: size * 1.15, height: size * 1.15)
    }

    private func scannerContent(date: Date, palette: PaperPalette) -> some View {
        let t = active ? date.timeIntervalSinceReferenceDate : 0
        let speed = cleaningMode ? 2.15 : 1.15
        let angle = (t * speed).truncatingRemainder(dividingBy: .pi * 2)
        let pulse = active ? (0.5 + 0.5 * sin(t * 2.6)) : 0.0

        return ZStack {
            // Soft ambient breathing halo
            Circle()
                .fill(
                    RadialGradient(
                        colors: [
                            accent.opacity(active ? (0.16 + 0.09 * pulse) : 0.09),
                            accent.opacity(0.0)
                        ],
                        center: .center,
                        startRadius: size * 0.20,
                        endRadius: size * 0.66
                    )
                )
                .frame(width: size * 1.32, height: size * 1.32)

            Canvas { ctx, cSize in
                let center = CGPoint(x: cSize.width / 2, y: cSize.height / 2)
                let outerR = size * 0.46
                let midR = size * 0.37

                // Outer architectural hairline track
                var track = Path()
                track.addEllipse(in: CGRect(x: center.x - outerR, y: center.y - outerR, width: outerR * 2, height: outerR * 2))
                ctx.stroke(track, with: .color(palette.line.opacity(scheme == .dark ? 0.9 : 0.95)), style: StrokeStyle(lineWidth: 1.5))

                // Subtle inner dashed tick ring
                var innerTrack = Path()
                innerTrack.addEllipse(in: CGRect(x: center.x - midR, y: center.y - midR, width: midR * 2, height: midR * 2))
                ctx.stroke(
                    innerTrack,
                    with: .color(accent.opacity(active ? 0.28 : 0.16)),
                    style: StrokeStyle(lineWidth: 1, dash: [3, 6])
                )

                if active {
                    // Sweeping radar wedge glow
                    let startDeg = angle * 180 / .pi
                    var sweepArc = Path()
                    sweepArc.addArc(
                        center: center,
                        radius: outerR,
                        startAngle: .degrees(startDeg - 92),
                        endAngle: .degrees(startDeg),
                        clockwise: false
                    )
                    ctx.stroke(
                        sweepArc,
                        with: .conicGradient(
                            Gradient(colors: [accent.opacity(0.0), accent.opacity(0.45), accent]),
                            center: center,
                            angle: .degrees(startDeg - 92)
                        ),
                        style: StrokeStyle(lineWidth: cleaningMode ? 4.0 : 3.2, lineCap: .round)
                    )

                    // Luminous leading orb on outer track
                    let tipX = center.x + cos(angle) * outerR
                    let tipY = center.y + sin(angle) * outerR
                    let orbR: CGFloat = cleaningMode ? 4.2 : 3.6
                    ctx.fill(
                        Path(ellipseIn: CGRect(x: tipX - orbR, y: tipY - orbR, width: orbR * 2, height: orbR * 2)),
                        with: .color(accent)
                    )

                    // Counter-rotating inner telemetry arc
                    let innerDeg = -startDeg * 0.7
                    var counterArc = Path()
                    counterArc.addArc(
                        center: center,
                        radius: midR,
                        startAngle: .degrees(innerDeg),
                        endAngle: .degrees(innerDeg + 65),
                        clockwise: false
                    )
                    ctx.stroke(
                        counterArc,
                        with: .color(accent.opacity(0.65)),
                        style: StrokeStyle(lineWidth: 2.0, lineCap: .round)
                    )
                }
            }
            .frame(width: size, height: size)

            // Frosted studio medallion center
            Circle()
                .fill(palette.surface)
                .frame(width: size * 0.56, height: size * 0.56)
                .overlay(
                    Circle()
                        .stroke(
                            LinearGradient(
                                colors: [Color.white.opacity(scheme == .dark ? 0.16 : 0.9), palette.line],
                                startPoint: .top,
                                endPoint: .bottom
                            ),
                            lineWidth: 1
                        )
                )
                .shadow(color: Color.black.opacity(scheme == .dark ? 0.30 : 0.07), radius: 14, y: 6)

            if let centerSymbol {
                Image(systemName: centerSymbol)
                    .font(.system(size: size * 0.23, weight: .medium))
                    .foregroundColor(accent)
                    .scaleEffect(active ? (0.96 + 0.06 * pulse) : 1.0)
            } else {
                AppSweepMark(size: size * 0.30, accent: accent)
                    .rotationEffect(.radians(active ? sin(t * 1.4) * 0.14 : 0))
            }
        }
    }
}

// MARK: - Tactile Completion Burst Animation

struct CompletionBurstView: View {
    var accent: Color
    var size: CGFloat = 108
    @State private var appeared = false

    var body: some View {
        ZStack {
            Circle()
                .stroke(accent.opacity(appeared ? 0.0 : 0.45), lineWidth: 2.5)
                .frame(width: appeared ? size * 1.45 : size * 0.6, height: appeared ? size * 1.45 : size * 0.6)
                .animation(.easeOut(duration: 0.9), value: appeared)

            Circle()
                .fill(accent.opacity(0.13))
                .frame(width: size, height: size)
                .scaleEffect(appeared ? 1.0 : 0.72)
                .animation(.spring(response: 0.48, dampingFraction: 0.68), value: appeared)

            Circle()
                .fill(accent)
                .frame(width: size * 0.68, height: size * 0.68)
                .scaleEffect(appeared ? 1.0 : 0.55)
                .shadow(color: accent.opacity(0.32), radius: 14, y: 5)
                .animation(.spring(response: 0.42, dampingFraction: 0.64), value: appeared)

            Image(systemName: "checkmark")
                .font(.system(size: size * 0.30, weight: .bold))
                .foregroundColor(.white)
                .scaleEffect(appeared ? 1.0 : 0.3)
                .opacity(appeared ? 1.0 : 0.0)
                .animation(.spring(response: 0.45, dampingFraction: 0.62).delay(0.08), value: appeared)
        }
        .frame(width: size * 1.35, height: size * 1.35)
        .onAppear { appeared = true }
    }
}

// MARK: - Radial Progress Ring (Used in Menu Bar Popover & Bento Cards)

struct RadialMetricRing: View {
    var ratio: Double
    var color: Color
    var trackColor: Color
    var lineWidth: CGFloat = 5
    var size: CGFloat = 42

    var body: some View {
        let clamped = min(1.0, max(0.0, ratio))
        ZStack {
            Circle()
                .stroke(trackColor, lineWidth: lineWidth)
            Circle()
                .trim(from: 0, to: clamped)
                .stroke(
                    color,
                    style: StrokeStyle(lineWidth: lineWidth, lineCap: .round)
                )
                .rotationEffect(.degrees(-90))
                .animation(.spring(response: 0.55, dampingFraction: 0.82), value: clamped)
        }
        .frame(width: size, height: size)
    }
}

// MARK: - Staggered Card Entrance Modifier

struct StaggeredCardModifier: ViewModifier {
    let index: Int
    @State private var shown = false

    func body(content: Content) -> some View {
        content
            .opacity(shown ? 1 : 0)
            .offset(y: shown ? 0 : 10)
            .onAppear {
                withAnimation(.spring(response: 0.38, dampingFraction: 0.84).delay(Double(min(index, 8)) * 0.035)) {
                    shown = true
                }
            }
    }
}

extension View {
    func staggeredCard(_ index: Int) -> some View {
        modifier(StaggeredCardModifier(index: index))
    }
}
