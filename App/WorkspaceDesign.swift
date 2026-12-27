import AppKit
import KeySentryAgent
import KeySentryCore
import SwiftUI

/// Graphite-and-gold palette taken from the app icon. Each hue has one job: neutral greys for surfaces, ink blue for
/// anything interactive or selected, gold only for brand marks (`ksBrass` on `ksCabinet`), and the status colors only
/// for status. Keep gold out of controls: it is too close to the amber warning to carry meaning.
extension Color {
    static let ksCanvas = adaptive(0xF3F4F6, 0x15181C)
    static let ksSurface = adaptive(0xFFFFFF, 0x1D2126)
    static let ksInset = adaptive(0xEEF0F3, 0x282D34)
    static let ksLine = adaptive(0xDCE0E5, 0x363C45, increasedContrast: (0x7A838C, 0x8A939C))
    static let ksInk = adaptive(0x1A1F26, 0xE8EBEF, increasedContrast: (0x0B1117, 0xFFFFFF))
    static let ksMuted = adaptive(0x59636F, 0xA3ACB7, increasedContrast: (0x37414A, 0xD2D9DF))
    /// Ink blue for links, selected text and focus rings.
    static let ksAccent = adaptive(0x265C96, 0x8FBDEE, increasedContrast: (0x17416F, 0xBBD8F7))
    static let ksSelection = adaptive(0xE4EDF7, 0x26384D, increasedContrast: (0xCFE0F2, 0x31496A))
    /// Fill for primary actions and switches; always paired with `ksOnAction` (white).
    static let ksAction = adaptive(0x2B629E, 0x3570AC)
    static let ksActionHover = adaptive(0x234F80, 0x2C5F94)
    static let ksOnAction = adaptive(0xFFFFFF, 0xFFFFFF)
    /// Graphite backing for brand marks: icon tiles and the unlock screen's panel.
    static let ksCabinet = adaptive(0x20242A, 0x111317)
    static let ksBrass = adaptive(0xDDB255, 0xDDB255)
    static let ksWarning = adaptive(0x8F5200, 0xF0B35A)
    /// Opaque backing for warning notices: a translucent amber turns brown over the grey canvas.
    static let ksWarningFill = adaptive(0xFEF4DF, 0x33291A)
    static let ksDanger = adaptive(0xB3261E, 0xFF9189)
    /// Teal, so informational labels stay distinct from the blue of interactive elements.
    static let ksInfo = adaptive(0x1B6573, 0x7CC8D6)
    static let ksSuccess = adaptive(0x1C6A45, 0x7ED6A8)

    private static func adaptive(_ light: UInt32, _ dark: UInt32, increasedContrast: (UInt32, UInt32)? = nil) -> Color {
        Color(nsColor: NSColor(name: nil) { appearance in
            let match = appearance.bestMatch(from: [.accessibilityHighContrastDarkAqua, .accessibilityHighContrastAqua, .darkAqua, .aqua])
            let hex: UInt32 = switch match {
            case .accessibilityHighContrastDarkAqua: increasedContrast?.1 ?? dark
            case .accessibilityHighContrastAqua: increasedContrast?.0 ?? light
            case .darkAqua: dark
            default: light
            }
            return NSColor(
                srgbRed: Double((hex >> 16) & 0xFF) / 255,
                green: Double((hex >> 8) & 0xFF) / 255,
                blue: Double(hex & 0xFF) / 255,
                alpha: 1
            )
        })
    }
}

extension Font {
    static let ksTitle = Font.system(size: 22, weight: .semibold)
    static let ksHeading = Font.system(size: 17, weight: .semibold)
    static let ksSectionTitle = Font.system(size: 14, weight: .semibold)
    static let ksBody = Font.system(size: 13)
    static let ksDetail = Font.system(size: 12)
    static let ksLabel = Font.system(size: 13, weight: .semibold)
    static let ksMono = Font.system(size: 13, design: .monospaced)
}

/// The UI copy is Chinese-only, so dates are formatted in zh-Hans regardless of the system region to avoid
/// mixed strings like "2 minutes ago签名".
enum WorkspaceFormat {
    static let locale = Locale(identifier: "zh_Hans")

    private static let relativeStyle = Date.RelativeFormatStyle(presentation: .named).locale(locale)
    private static let dateStyle = Date.FormatStyle.dateTime.year().month().day().locale(locale)
    private static let monthDayStyle = Date.FormatStyle.dateTime.month().day().locale(locale)
    private static let dateTimeStyle = Date.FormatStyle.dateTime.year().month().day().hour().minute().locale(locale)
    private static let dateTimeSecondsStyle = Date.FormatStyle.dateTime.year().month().day().hour().minute().second().locale(locale)

    static func relative(_ date: Date) -> String {
        relativeStyle.format(date)
    }

    static func time(_ date: Date, includingSeconds: Bool = false) -> String {
        let components = Calendar.current.dateComponents([.hour, .minute, .second], from: date)
        let time = String(format: "%02d:%02d", components.hour ?? 0, components.minute ?? 0)
        guard includingSeconds else { return time }
        return time + String(format: ":%02d", components.second ?? 0)
    }

    static func monthDay(_ date: Date) -> String {
        monthDayStyle.format(date)
    }

    static func date(_ date: Date) -> String {
        dateStyle.format(date)
    }

    static func dateTime(_ date: Date) -> String {
        dateTimeStyle.format(date)
    }

    static func dateTimeWithSeconds(_ date: Date) -> String {
        dateTimeSecondsStyle.format(date)
    }
}

enum WorkspaceMetrics {
    static let pageInset: CGFloat = 24
    static let pageBottomInset: CGFloat = 18
}

extension View {
    /// Applies the standard elevated card surface. The shadow is attached strictly to the opaque background shape
    /// rather than the composite container so scrolling subviews (`ScrollView` / `NSTableView`) do not trigger
    /// per-frame CoreAnimation offscreen rasterization.
    func workspaceSurface(cornerRadius: CGFloat = 8) -> some View {
        let shape = RoundedRectangle(cornerRadius: cornerRadius)
        return background {
            shape
                .fill(Color.ksSurface)
                .shadow(color: .black.opacity(0.04), radius: 3, y: 1)
        }
        .overlay { shape.strokeBorder(Color.ksLine).allowsHitTesting(false) }
    }

    func workspaceTextInput() -> some View {
        textFieldStyle(.plain)
            .font(.ksBody)
            .foregroundStyle(Color.ksInk)
            .modifier(WorkspaceInputFrame())
    }

    func workspaceField() -> some View {
        padding(.horizontal, 10)
            .frame(minHeight: 32)
            .background(Color.ksSurface, in: RoundedRectangle(cornerRadius: 6))
            .overlay { RoundedRectangle(cornerRadius: 6).strokeBorder(Color.ksLine).allowsHitTesting(false) }
    }
}

extension View {
    /// Splits a pasted `user@host[:port]`, `ssh://…` or `ssh -p N user@host` typed into a host field into the
    /// separate fields, instead of saving it as a HostName ssh cannot resolve.
    func splitsPastedDestination(host: Binding<String>, user: Binding<String>?, port: Binding<String>) -> some View {
        onChange(of: host.wrappedValue) { _, value in
            guard let parsed = ProcessInspector.parseDestinationInput(value) else { return }
            host.wrappedValue = parsed.host
            if let name = parsed.user, let user { user.wrappedValue = name }
            if let number = parsed.port { port.wrappedValue = String(number) }
        }
    }
}

enum WorkspaceClipboard {
    @MainActor @discardableResult
    static func copy(_ text: String) -> Bool {
        NSPasteboard.general.clearContents()
        let copied = NSPasteboard.general.setString(text, forType: .string)
        if copied {
            AccessibilityNotification.Announcement("已复制到剪贴板").post()
        }
        return copied
    }
}

extension Binding where Value == Bool {
    /// Presents while `item` is non-nil; dismissing the presentation clears it.
    init(isPresent item: Binding<(some Sendable)?>) {
        self.init(get: { item.wrappedValue != nil }, set: { if !$0 { item.wrappedValue = nil } })
    }
}

struct WorkspaceErrorLabel: View {
    let message: String

    var body: some View {
        Label(message, systemImage: "exclamationmark.circle")
            .font(.ksDetail)
            .foregroundStyle(Color.ksDanger)
    }
}

/// Advisory strength line under a new-password field. Hidden until typing starts so an empty form is not red.
struct PasswordStrengthLabel: View {
    let password: String

    var body: some View {
        if !password.isEmpty {
            let strength = PasswordStrength.evaluate(password)
            let style: (icon: String, color: Color) = switch strength.level {
            case .tooShort, .weak: ("exclamationmark.triangle", .ksWarning)
            case .fair: ("checkmark.circle", .ksMuted)
            case .strong: ("checkmark.shield", .ksSuccess)
            }
            Label(strength.hint, systemImage: style.icon)
                .font(.ksDetail)
                .foregroundStyle(style.color)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

private struct WorkspaceInputFrame: ViewModifier {
    @FocusState private var focused: Bool

    func body(content: Content) -> some View {
        content
            .focused($focused)
            .workspaceField()
            .overlay {
                if focused {
                    RoundedRectangle(cornerRadius: 6)
                        .strokeBorder(Color.ksAccent, lineWidth: 2)
                        .allowsHitTesting(false)
                }
            }
    }
}

struct WorkspaceButtonStyle: ButtonStyle {
    enum Kind {
        case primary, secondary, quiet, destructive
        /// The chosen option of a segmented control: tinted, so it never competes with the page's primary button.
        case selected
    }

    var kind: Kind = .secondary
    @Environment(\.isEnabled) private var isEnabled
    @Environment(\.isFocused) private var isFocused
    @State private var isHovered = false

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.ksBody.weight(.medium))
            .foregroundStyle(foreground)
            .padding(.horizontal, 10)
            .padding(.vertical, 5)
            .frame(minHeight: 30)
            .background(configuration.isPressed ? pressedBackground : background, in: shape)
            .overlay {
                shape.strokeBorder(isFocused ? Color.ksAccent : border, lineWidth: isFocused ? 2 : 1)
                    .allowsHitTesting(false)
            }
            .contentShape(shape)
            .onHover { isHovered = $0 }
    }

    private var shape: RoundedRectangle { RoundedRectangle(cornerRadius: 5) }

    private var foreground: Color {
        guard isEnabled else { return .ksMuted }
        switch kind {
        case .primary: return .ksOnAction
        case .secondary, .quiet: return .ksInk
        case .destructive: return .ksDanger
        case .selected: return .ksAccent
        }
    }

    private var background: Color {
        guard isEnabled else { return kind == .quiet ? .clear : .ksInset }
        switch kind {
        case .primary: return isHovered ? .ksActionHover : .ksAction
        case .quiet: return isHovered && isEnabled ? .ksInset : .clear
        case .selected: return .ksSelection
        case .secondary, .destructive: return isHovered && isEnabled ? .ksInset : .ksSurface
        }
    }

    private var pressedBackground: Color {
        kind == .primary ? .ksActionHover : .ksSelection
    }

    private var border: Color {
        switch kind {
        case .primary, .quiet, .selected: .clear
        case .secondary, .destructive: .ksLine
        }
    }
}

struct WorkspaceMenu<Items: View>: View {
    let title: String
    let icon: String
    @ViewBuilder let items: () -> Items

    init(_ title: String, icon: String, @ViewBuilder items: @escaping () -> Items) {
        self.title = title
        self.icon = icon
        self.items = items
    }

    var body: some View {
        Menu(content: items) {
            HStack(spacing: 5) {
                Label(title, systemImage: icon)
                Image(systemName: "chevron.down").font(.caption2).accessibilityHidden(true)
            }
        }
        .menuStyle(.button)
        .menuIndicator(.hidden)
        .buttonStyle(WorkspaceButtonStyle())
        .fixedSize()
    }
}

struct WorkspaceSegmentedControl<Value: Hashable>: View {
    let title: String
    let options: [Value]
    @Binding var selection: Value
    let label: (Value) -> String
    @FocusState private var focused: Value?

    var body: some View {
        HStack(spacing: 2) {
            ForEach(options, id: \.self) { value in
                Button {
                    selection = value
                    focused = value
                } label: {
                    Text(label(value)).lineLimit(1).fixedSize()
                }
                .buttonStyle(WorkspaceButtonStyle(kind: selection == value ? .selected : .quiet))
                .focused($focused, equals: value)
                .accessibilityAddTraits(selection == value ? [.isSelected] : [])
            }
        }
        .padding(3)
        .background(Color.ksInset, in: RoundedRectangle(cornerRadius: 8))
        .overlay { RoundedRectangle(cornerRadius: 8).strokeBorder(Color.ksLine).allowsHitTesting(false) }
        .accessibilityElement(children: .contain)
        .accessibilityLabel(title)
        .onKeyPress(keys: [.leftArrow, .rightArrow]) { press in
            guard let focused, let index = options.firstIndex(of: focused) else { return .ignored }
            let next = index + (press.key == .leftArrow ? -1 : 1)
            guard options.indices.contains(next) else { return .handled }
            selection = options[next]
            self.focused = options[next]
            return .handled
        }
    }
}

struct WorkspacePageHeader<Actions: View>: View {
    var title: String
    var subtitle: String
    @ViewBuilder var actions: Actions

    var body: some View {
        ViewThatFits(in: .horizontal) {
            HStack(alignment: .center, spacing: 16) {
                titleBlock
                Spacer(minLength: 8)
                actions
                    .fixedSize(horizontal: true, vertical: false)
            }

            VStack(alignment: .leading, spacing: 12) {
                titleBlock
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 8) { actions }
                        .fixedSize(horizontal: true, vertical: false)
                }
            }
        }
        .padding(.top, 22)
        .padding(.bottom, 16)
        .padding(.horizontal, WorkspaceMetrics.pageInset)
    }

    private var titleBlock: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title)
                .font(.ksTitle)
                .foregroundStyle(Color.ksInk)
                .accessibilityAddTraits(.isHeader)
            Text(subtitle)
                .font(.ksBody)
                .lineSpacing(3)
                .foregroundStyle(Color.ksMuted)
                .fixedSize(horizontal: false, vertical: true)
        }
        .layoutPriority(1)
    }
}

struct WorkspaceCard<Content: View>: View {
    var title: String
    var icon: String
    @ViewBuilder var content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 11) {
            Label(title, systemImage: icon)
                .foregroundStyle(Color.ksInk)
                .font(.ksSectionTitle)
                .labelStyle(WorkspaceSectionLabelStyle())
                .accessibilityAddTraits(.isHeader)
            content
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .workspaceSurface()
    }
}

struct WorkspaceSection<Content: View>: View {
    var title: String
    @ViewBuilder var content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 11) {
            Text(title)
                .font(.ksSectionTitle)
                .foregroundStyle(Color.ksInk)
                .accessibilityAddTraits(.isHeader)
            content
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

private struct WorkspaceSectionLabelStyle: LabelStyle {
    func makeBody(configuration: Configuration) -> some View {
        HStack(spacing: 9) {
            configuration.icon
                .foregroundStyle(Color.ksAccent)
                .frame(width: 19)
            configuration.title
        }
    }
}

struct WorkspacePill: View {
    let title: String
    var icon: String?
    var color: Color = .ksAccent

    var body: some View {
        HStack(spacing: 5) {
            if let icon { Image(systemName: icon).accessibilityHidden(true) }
            Text(title)
        }
        .font(.ksDetail.weight(.medium))
        .foregroundStyle(color)
        .padding(.horizontal, 7)
        .padding(.vertical, 3)
        .background(color.opacity(0.10), in: Capsule())
    }
}

struct WorkspaceSigningSource: View {
    let name: String

    private static let minColumnWidth: CGFloat = 156
    private static let maxColumnWidth: CGFloat = 280

    var body: some View {
        HStack(spacing: 8) {
            SigningSourceIcon(name: name)
            Text(verbatim: name)
                .font(.ksLabel)
                .foregroundStyle(Color.ksInk)
                .lineLimit(1)
        }
        // Sized from the container, not the name, so every row's column has the same width.
        .containerRelativeFrame(.horizontal, alignment: .leading) { width, _ in
            min(Self.maxColumnWidth, max(Self.minColumnWidth, width * 0.17))
        }
        .help(name)
        .accessibilityLabel("来源 \(name)")
    }
}

/// The source application's own icon when it can be found on this Mac, otherwise a glyph for the kind of process
/// (shells and `login` read as a terminal), so every row in a list carries an icon.
struct SigningSourceIcon: View {
    let name: String
    var size: CGFloat = 18

    var body: some View {
        Group {
            if let icon = SigningSourceIcons.icon(for: name) {
                Image(nsImage: icon).resizable().aspectRatio(contentMode: .fit)
            } else {
                Image(systemName: SigningSourceIcons.symbol(for: name))
                    .font(.system(size: size * 0.67, weight: .semibold))
                    .foregroundStyle(Color.ksAccent)
            }
        }
        .frame(width: size, height: size)
        .accessibilityHidden(true)
    }
}

@MainActor
enum SigningSourceIcons {
    /// Display names that differ from the bundle's file name.
    private static let bundleIdentifiers: [String: String] = [
        "android studio": "com.google.android.studio",
        "chatgpt": "com.openai.chat",
        "codex": "com.openai.codex",
        "terminal": "com.apple.Terminal",
        "visual studio code": "com.microsoft.VSCode",
    ]
    private static let terminalProcesses: Set<String> = ["ssh", "login", "sshd", "zsh", "bash", "sh", "fish", "tmux", "screen"]
    /// Lookups hit the file system, and list rows re-render often; misses are cached too.
    private static var cache: [String: NSImage?] = [:]

    static func icon(for name: String) -> NSImage? {
        let key = name.lowercased()
        if let cached = cache[key] { return cached }
        let icon = applicationURL(named: name, key: key).map { NSWorkspace.shared.icon(forFile: $0.path) }
        cache[key] = icon
        return icon
    }

    static func symbol(for name: String) -> String {
        let key = name.lowercased()
        if terminalProcesses.contains(key) { return "terminal" }
        if key == "git" { return "point.3.connected.trianglepath.dotted" }
        return "app"
    }

    private static func applicationURL(named name: String, key: String) -> URL? {
        guard !terminalProcesses.contains(key), key != "git" else { return nil }
        if let identifier = bundleIdentifiers[key],
           let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: identifier)
        {
            return url
        }
        // Audit entries keep the app's name (the `.app` folder it ran from), not its path, so look in the usual
        // install locations. Names come from local process paths; reject anything that could leave the folder.
        guard !name.contains("/"), !name.hasPrefix(".") else { return nil }
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        let folders = ["/Applications", "/Applications/Utilities", "/System/Applications",
                       "/System/Applications/Utilities", "\(home)/Applications"]
        return folders.lazy
            .map { URL(fileURLWithPath: $0).appendingPathComponent("\(name).app") }
            .first { FileManager.default.fileExists(atPath: $0.path) }
    }
}

/// A gold glyph on a small graphite tile, echoing the app icon.
struct WorkspaceIcon: View {
    let icon: String
    var size: CGFloat = 34

    var body: some View {
        Image(systemName: icon)
            .font(.system(size: size * 0.43, weight: .semibold))
            .foregroundStyle(Color.ksBrass)
            .frame(width: size, height: size)
            .background(Color.ksCabinet, in: RoundedRectangle(cornerRadius: size * 0.22))
            .accessibilityHidden(true)
    }
}

/// Visual hash of a key: a key blade whose cuts are derived from the SHA-256 fingerprint, so two keys can be told
/// apart at a glance (same idea as OpenSSH's VisualHostKey). Purely decorative for VoiceOver; the fingerprint text
/// remains the authoritative identifier.
struct KeyBitting: View {
    let fingerprint: String
    var color: Color = .ksAccent

    var body: some View {
        let depths = Self.depths(for: fingerprint)
        Canvas { context, size in
            let (blade, bow) = Self.paths(depths: depths, in: CGRect(origin: .zero, size: size))
            context.fill(blade, with: .color(color))
            context.fill(bow, with: .color(color), style: FillStyle(eoFill: true))
        }
        .accessibilityHidden(true)
    }

    static let cutCount = 5
    static let depthLevels = 5

    /// Cut depths in 0..<depthLevels, taken from the fingerprint's decoded hash bytes.
    static func depths(for fingerprint: String) -> [Int] {
        var encoded = fingerprint.hasPrefix("SHA256:") ? String(fingerprint.dropFirst(7)) : fingerprint
        encoded += String(repeating: "=", count: (4 - encoded.count % 4) % 4)
        // Fall back to the raw characters for malformed input so every key still gets a stable shape.
        let bytes = Data(base64Encoded: encoded).map(Array.init) ?? Array(fingerprint.utf8)
        guard !bytes.isEmpty else { return Array(repeating: 2, count: cutCount) }
        return (0 ..< cutCount).map { Int(bytes[$0 % bytes.count]) % depthLevels }
    }

    static func paths(depths: [Int], in rect: CGRect) -> (blade: Path, bow: Path) {
        let h = rect.height
        let w = rect.width
        let bow = Path { p in
            p.addEllipse(in: CGRect(x: 0, y: h * 0.08, width: h * 0.84, height: h * 0.84))
            let hole = h * 0.15
            p.addEllipse(in: CGRect(x: h * 0.42 - hole, y: h * 0.5 - hole, width: hole * 2, height: hole * 2))
        }

        let start = h * 0.7
        let top = h * 0.32
        let spine = h * 0.58 // bottom edge of the uncut shank
        let shoulder = h * 1.05 // flat collar between bow and the first cut
        let cutsStart = start + shoulder
        let cutsEnd = w - h * 0.42
        let pitch = (cutsEnd - cutsStart) / CGFloat(max(depths.count, 1))
        let fullTooth = h * 0.98
        let blade = Path { p in
            p.move(to: CGPoint(x: start, y: top))
            p.addLine(to: CGPoint(x: w - h * 0.3, y: top))
            p.addLine(to: CGPoint(x: w, y: top + h * 0.16))
            p.addLine(to: CGPoint(x: cutsEnd, y: spine + h * 0.04))
            // Bottom profile, tip → bow: each cut is a flat land at its depth, joined to the next by a slanted
            // flank (like a real pin-tumbler key) rather than returning to the shank, so shapes stay distinct.
            for (index, depth) in depths.enumerated().reversed() {
                let center = cutsStart + (CGFloat(index) + 0.5) * pitch
                let y = fullTooth - (fullTooth - spine - h * 0.06) * CGFloat(depth) / CGFloat(depthLevels - 1)
                p.addLine(to: CGPoint(x: center + pitch * 0.24, y: y))
                p.addLine(to: CGPoint(x: center - pitch * 0.24, y: y))
            }
            p.addLine(to: CGPoint(x: cutsStart, y: fullTooth))
            p.addLine(to: CGPoint(x: start + shoulder * 0.55, y: fullTooth))
            p.addLine(to: CGPoint(x: start + shoulder * 0.4, y: spine + h * 0.04))
            p.addLine(to: CGPoint(x: start, y: spine + h * 0.04))
            p.closeSubpath()
        }
        return (blade, bow)
    }
}

struct WorkspaceEmptyState<Actions: View>: View {
    var title: String
    var detail: String
    var icon: String
    @ViewBuilder var actions: Actions

    var body: some View {
        VStack(spacing: 10) {
            WorkspaceIcon(icon: icon, size: 38)
            Text(title)
                .font(.ksSectionTitle)
                .foregroundStyle(Color.ksInk)
            Text(detail)
                .font(.ksBody)
                .lineSpacing(3)
                .foregroundStyle(Color.ksMuted)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 360)
                .fixedSize(horizontal: false, vertical: true)
            actions
        }
        .padding(24)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

struct WorkspaceSearchField: View {
    var prompt: String
    @Binding var query: String
    @FocusState private var focused: Bool

    var body: some View {
        HStack(spacing: 8) {
            Image(systemName: "magnifyingglass")
                .foregroundStyle(Color.ksMuted)
                .accessibilityHidden(true)
            TextField(prompt, text: $query, prompt: Text(prompt).foregroundStyle(Color.ksMuted))
                .textFieldStyle(.plain)
                .foregroundStyle(Color.ksInk)
                .focused($focused)
                .accessibilityLabel(prompt)
                // Standard macOS search behaviour: Esc clears a query, then leaves the field.
                .onExitCommand {
                    if query.isEmpty { focused = false } else { query = "" }
                }
            if !query.isEmpty {
                Button {
                    query = ""
                    focused = true
                } label: {
                    Image(systemName: "xmark.circle.fill")
                        .foregroundStyle(Color.ksMuted)
                }
                .buttonStyle(.borderless)
                .accessibilityLabel("清除搜索")
            }
        }
        .font(.ksBody)
        .workspaceField()
        .overlay {
            if focused {
                RoundedRectangle(cornerRadius: 6)
                    .strokeBorder(Color.ksAccent, lineWidth: 1.5)
                    .allowsHitTesting(false)
            }
        }
        // Cmd-F needs a Button to carry the shortcut; it is invisible and only one search field is on screen at a time.
        .background {
            Button("搜索") { focused = true }
                .keyboardShortcut("f", modifiers: .command)
                .opacity(0)
                .allowsHitTesting(false)
                .accessibilityHidden(true)
        }
    }
}

struct WorkspaceSheetHeader: View {
    var title: String
    var icon: String
    var detail: String?

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: icon)
                .font(.system(size: 16, weight: .medium))
                .foregroundStyle(Color.ksAccent)
                .frame(width: 24, height: 23)
                .background(Color.ksSelection, in: RoundedRectangle(cornerRadius: 6))
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 4) {
                Text(title)
                    .font(.ksHeading)
                    .foregroundStyle(Color.ksInk)
                    .accessibilityAddTraits(.isHeader)
                if let detail {
                    Text(detail)
                        .font(.ksBody)
                        .lineSpacing(3)
                        .foregroundStyle(Color.ksMuted)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

struct WorkspaceFieldGroup<Content: View>: View {
    var title: String
    @ViewBuilder var content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(title)
                .font(.ksLabel)
                .foregroundStyle(Color.ksInk)
            content
                .font(.ksBody)
        }
    }
}

/// Borderless text link (e.g. "撤销", "定位密钥"). Hover and press dim the label so it still reads as clickable
/// without the weight of a bordered button. A font set on the label itself takes precedence over `font`.
struct WorkspaceTextActionStyle: ButtonStyle {
    let color: Color
    var font: Font = .ksLabel
    @Environment(\.isEnabled) private var isEnabled
    @State private var isHovered = false

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(font)
            .foregroundStyle(isEnabled ? color : Color.ksMuted)
            .padding(.horizontal, 6)
            .padding(.vertical, 4)
            .opacity(configuration.isPressed ? 0.6 : (isHovered ? 0.78 : 1))
            .contentShape(Rectangle())
            .onHover { isHovered = $0 }
    }
}

struct WorkspaceSelectionStyle: ButtonStyle {
    var selected: Bool
    var listFocused: Bool?
    @Environment(\.isFocused) private var isFocused
    @State private var hovering = false

    func makeBody(configuration: Configuration) -> some View {
        let shape = RoundedRectangle(cornerRadius: 7)
        configuration.label
            .contentShape(Rectangle())
            .background(background(isPressed: configuration.isPressed), in: shape)
            .overlay(alignment: .leading) {
                if selected, listFocused == true {
                    Capsule().fill(Color.ksAccent)
                        .frame(width: 3, height: 20)
                        .allowsHitTesting(false)
                        .accessibilityHidden(true)
                }
            }
            .overlay {
                if listFocused == nil, isFocused {
                    shape.strokeBorder(Color.ksAccent, lineWidth: 2).allowsHitTesting(false)
                }
            }
            .onHover { hovering = $0 }
    }

    private func background(isPressed: Bool) -> Color {
        if selected { return listFocused == false ? .ksInset : .ksSelection }
        return hovering || isPressed ? .ksInset : .clear
    }
}

/// Full-row clickable DisclosureGroup style so users can toggle by clicking the title or anywhere on the row
/// instead of aiming for macOS's tiny default disclosure triangle.
struct WorkspaceDisclosureGroupStyle: DisclosureGroupStyle {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    func makeBody(configuration: Configuration) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            Button {
                if reduceMotion {
                    configuration.isExpanded.toggle()
                } else {
                    withAnimation(.snappy(duration: 0.2)) {
                        configuration.isExpanded.toggle()
                    }
                }
            } label: {
                HStack(spacing: 6) {
                    Image(systemName: "chevron.right")
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundStyle(Color.ksMuted)
                        .rotationEffect(.degrees(configuration.isExpanded ? 90 : 0))
                        .frame(width: 14, height: 14)
                        .accessibilityHidden(true)
                    configuration.label
                        .foregroundStyle(Color.ksInk)
                    Spacer(minLength: 0)
                }
                .padding(.horizontal, 8)
                .padding(.vertical, 6)
                .frame(maxWidth: .infinity, alignment: .leading)
                .contentShape(Rectangle())
            }
            .buttonStyle(WorkspaceSelectionStyle(selected: false))
            .padding(.horizontal, -8)
            .accessibilityValue(configuration.isExpanded ? "已展开" : "已收起")

            if configuration.isExpanded {
                configuration.content
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
    }
}

struct WorkspaceRecordList<Record: Identifiable, Row: View>: View {
    var records: [Record]
    @Binding var selection: Record.ID?
    @ViewBuilder var row: (Record, Bool, @escaping () -> Void) -> Row
    @FocusState private var listFocused: Bool

    var body: some View {
        ScrollViewReader { proxy in
            ScrollView {
                LazyVStack(spacing: 3) {
                    ForEach(records) { record in
                        row(record, selection == record.id) {
                            selection = record.id
                            listFocused = true
                        }
                        .buttonStyle(WorkspaceSelectionStyle(selected: selection == record.id, listFocused: listFocused))
                        .focusable(false)
                        .id(record.id)
                    }
                }
                .padding(8)
            }
            .defaultScrollAnchor(.top)
            .focusable(interactions: .edit)
            .focused($listFocused)
            .focusEffectDisabled()
            .onChange(of: listFocused) { _, focused in
                if focused, selection == nil { selection = records.first?.id }
            }
            .onKeyPress(keys: [.upArrow, .downArrow]) { press in
                guard !records.isEmpty else { return .ignored }
                let step = press.key == .upArrow ? -1 : 1
                let current = records.firstIndex(where: { $0.id == selection })
                let index = current.map { min(max($0 + step, 0), records.count - 1) } ?? 0
                selection = records[index].id
                return .handled
            }
            .onChange(of: selection, initial: true) { _, value in
                if let value { proxy.scrollTo(value) }
            }
        }
    }
}

struct WorkspaceRecordRow: View {
    var title: String
    var detail: String
    var icon: String
    var selected: Bool
    var warning: Bool = false
    var reorderable: Bool = false

    var body: some View {
        HStack(spacing: 9) {
            Image(systemName: icon)
                .font(.system(size: 13, weight: .medium))
                .foregroundStyle(selected ? Color.ksAccent : Color.ksMuted)
                .frame(width: 19)
                .accessibilityHidden(true)

            VStack(alignment: .leading, spacing: 3) {
                Text(verbatim: title)
                    .font(.ksBody.weight(.semibold))
                    .foregroundStyle(Color.ksInk)
                Text(verbatim: detail)
                    .font(.ksDetail)
                    .foregroundStyle(Color.ksMuted)
            }
            .lineLimit(1)
            .frame(maxWidth: .infinity, alignment: .leading)

            if reorderable {
                Image(systemName: "line.3.horizontal").font(.caption2).foregroundStyle(Color.ksMuted)
                    .help("上下拖动以调整顺序").accessibilityHidden(true)
            }
            if warning {
                Image(systemName: "exclamationmark.triangle")
                    .foregroundStyle(Color.ksWarning)
                    .accessibilityLabel("有安全风险")
            }
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 7)
        .frame(minHeight: 46)
        .help("\(title)\n\(detail)")
    }
}

struct WorkspaceSheetFooter<Actions: View>: View {
    @ViewBuilder var actions: Actions

    var body: some View {
        VStack(spacing: 0) {
            Rectangle().fill(Color.ksLine).frame(height: 1).accessibilityHidden(true)
            HStack(spacing: 8) { actions }
                .buttonStyle(WorkspaceButtonStyle())
                .padding(.top, 11)
        }
    }
}
