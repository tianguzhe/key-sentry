import AppKit
import SwiftUI

extension Color {
    static let ksCanvas = adaptive(0xF6F5F2, 0x18191E)
    static let ksSurface = adaptive(0xFFFEFC, 0x22242C)
    static let ksNavigation = adaptive(0xF1F0F7, 0x1E202A)
    static let ksInset = adaptive(0xF0EFEC, 0x2A2C35)
    static let ksLine = adaptive(0xDAD9D5, 0x42444E, increasedContrast: (0x777780, 0x8D90A0))
    static let ksInk = adaptive(0x202129, 0xF3F2F0, increasedContrast: (0x14151B, 0xFFFFFF))
    static let ksMuted = adaptive(0x535661, 0xC2C4D0, increasedContrast: (0x3A3C46, 0xDADBEB))
    static let ksAccent = adaptive(0x3A3593, 0xC3BEFF, increasedContrast: (0x2A206E, 0xDAD6FF))
    static let ksSelection = adaptive(0xE6E3FA, 0x353251, increasedContrast: (0xE2DCF9, 0x3A345B))
    static let ksAction = adaptive(0x3D358C, 0x5245A3)
    static let ksActionHover = adaptive(0x322B77, 0x5B4DAE)
    static let ksWarning = adaptive(0x82501C, 0xFFC888)
    static let ksDanger = adaptive(0xA22936, 0xFFA5AD)
    static let ksInfo = adaptive(0x315485, 0xACC9FF)
    static let ksSuccess = adaptive(0x25614C, 0xA0DEC2)

    private static func adaptive(_ light: UInt32, _ dark: UInt32, increasedContrast: (UInt32, UInt32)? = nil) -> Color {
        Color(nsColor: NSColor(name: nil) { appearance in
            let match = appearance.bestMatch(from: [.accessibilityHighContrastDarkAqua, .accessibilityHighContrastAqua, .darkAqua, .aqua])
            let hex: UInt32
            switch match {
            case .accessibilityHighContrastDarkAqua: hex = increasedContrast?.1 ?? dark
            case .accessibilityHighContrastAqua: hex = increasedContrast?.0 ?? light
            case .darkAqua: hex = dark
            default: hex = light
            }
            return NSColor(
                srgbRed: Double((hex >> 16) & 0xff) / 255,
                green: Double((hex >> 8) & 0xff) / 255,
                blue: Double(hex & 0xff) / 255,
                alpha: 1
            )
        })
    }
}

extension Font {
    static let ksTitle = Font.system(size: 23, weight: .semibold)
    static let ksHeading = Font.system(size: 18, weight: .semibold)
    static let ksSectionTitle = Font.system(size: 14, weight: .semibold)
    static let ksBody = Font.system(size: 13)
    static let ksDetail = Font.system(size: 12)
    static let ksLabel = Font.system(size: 13, weight: .semibold)
    static let ksMono = Font.system(size: 13, design: .monospaced)
}

enum WorkspaceMetrics {
    static let pageInset: CGFloat = 24
    static let pageBottomInset: CGFloat = 18
}

extension View {
    func workspaceSurface(cornerRadius: CGFloat = 14) -> some View {
        let shape = RoundedRectangle(cornerRadius: cornerRadius)
        return background(Color.ksSurface, in: shape)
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

    private var shape: RoundedRectangle { RoundedRectangle(cornerRadius: 6) }

    private var foreground: Color {
        guard isEnabled else { return .ksMuted }
        switch kind {
        case .primary: return .white
        case .secondary, .quiet: return .ksInk
        case .destructive: return .ksDanger
        }
    }

    private var background: Color {
        guard isEnabled else { return kind == .quiet ? .clear : .ksInset }
        switch kind {
        case .primary: return isHovered ? .ksActionHover : .ksAction
        case .quiet: return isHovered && isEnabled ? .ksInset : .clear
        case .secondary, .destructive: return isHovered && isEnabled ? .ksInset : .ksSurface
        }
    }

    private var pressedBackground: Color {
        kind == .primary ? .ksActionHover : .ksSelection
    }

    private var border: Color {
        kind == .primary || kind == .quiet ? .clear : .ksLine
    }
}

struct WorkspacePageHeader<Actions: View>: View {
    var title: String
    var subtitle: String
    var icon: String
    @ViewBuilder var actions: Actions

    var body: some View {
        HStack(alignment: .center, spacing: 16) {
            WorkspaceIcon(icon: icon, size: 39)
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
            Spacer(minLength: 8)
            actions
                .fixedSize(horizontal: true, vertical: false)
        }
        .padding(.vertical, 17)
        .padding(.horizontal, WorkspaceMetrics.pageInset)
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
    var icon: String? = nil
    var color: Color = .ksAccent

    var body: some View {
        HStack(spacing: 5) {
            if let icon { Image(systemName: icon).accessibilityHidden(true) }
            Text(title)
        }
        .font(.ksDetail.weight(.medium))
        .monospacedDigit()
        .foregroundStyle(color)
        .padding(.horizontal, 7)
        .padding(.vertical, 3)
        .background(color.opacity(0.10), in: Capsule())
    }
}

struct WorkspaceIcon: View {
    let icon: String
    var color: Color = .ksAccent
    var size: CGFloat = 34

    var body: some View {
        Image(systemName: icon)
            .font(.system(size: size * 0.43, weight: .semibold))
            .foregroundStyle(color)
            .frame(width: size, height: size)
            .background(color.opacity(0.11), in: RoundedRectangle(cornerRadius: size * 0.26))
            .accessibilityHidden(true)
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
    }
}

struct WorkspaceSheetHeader: View {
    var title: String
    var icon: String
    var detail: String? = nil

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: icon)
                .font(.system(size: 16, weight: .medium))
                .foregroundStyle(Color.ksAccent)
                .frame(width: 24, height: 23)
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

struct WorkspaceSelectionStyle: ButtonStyle {
    var selected: Bool
    var listFocused: Bool? = nil
    @Environment(\.isFocused) private var isFocused
    @State private var hovering = false

    func makeBody(configuration: Configuration) -> some View {
        let shape = RoundedRectangle(cornerRadius: 7)
        configuration.label
            .contentShape(Rectangle())
            .background(background(isPressed: configuration.isPressed), in: shape)
            .overlay(alignment: .leading) {
                if selected && listFocused == true {
                    Capsule().fill(Color.ksAccent)
                        .frame(width: 3, height: 20)
                        .allowsHitTesting(false)
                        .accessibilityHidden(true)
                }
            }
            .overlay {
                if listFocused == nil && isFocused {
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
                if focused && selection == nil { selection = records.first?.id }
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

            if warning {
                Image(systemName: "exclamationmark.triangle")
                    .foregroundStyle(Color.ksWarning)
                    .accessibilityLabel("有安全风险")
            }
            if selected {
                Image(systemName: "checkmark")
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(Color.ksAccent)
                    .accessibilityHidden(true)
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
                .padding(.top, 11)
        }
    }
}
