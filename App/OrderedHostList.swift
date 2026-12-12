import AppKit
import KeySentryCore
import SwiftUI

/// AppKit handles the insertion marker, scrolling near the edges, and keyboard row selection.
struct OrderedHostList: NSViewRepresentable {
    var hosts: [ManagedHost]
    @Binding var selection: UUID?
    var move: (UUID, UUID, Bool, Set<UUID>) -> Void

    func makeCoordinator() -> Coordinator { Coordinator(self) }

    func makeNSView(context: Context) -> NSScrollView {
        let table = NSTableView()
        table.headerView = nil
        table.style = .plain
        table.selectionHighlightStyle = .none
        table.backgroundColor = .clear
        table.rowHeight = 46
        table.intercellSpacing = NSSize(width: 0, height: 3)
        table.columnAutoresizingStyle = .uniformColumnAutoresizingStyle
        let column = NSTableColumn(identifier: NSUserInterfaceItemIdentifier("host"))
        column.resizingMask = .autoresizingMask
        table.addTableColumn(column)
        table.registerForDraggedTypes([Coordinator.pasteboardType])
        table.setDraggingSourceOperationMask(.move, forLocal: true)
        table.setDraggingSourceOperationMask([], forLocal: false)
        table.delegate = context.coordinator
        table.dataSource = context.coordinator
        table.setAccessibilityLabel("受管主机")
        let scroll = NSScrollView()
        scroll.drawsBackground = false
        scroll.hasVerticalScroller = true
        scroll.autohidesScrollers = true
        scroll.documentView = table
        return scroll
    }

    func updateNSView(_ scroll: NSScrollView, context: Context) {
        guard let table = scroll.documentView as? NSTableView else { return }
        context.coordinator.update(self, table: table)
    }

    @MainActor final class Coordinator: NSObject, NSTableViewDataSource, NSTableViewDelegate {
        static let pasteboardType = NSPasteboard.PasteboardType("app.keysentry.host-order")
        private var parent: OrderedHostList
        private var renderedSelection: UUID?
        private var updating = false

        init(_ parent: OrderedHostList) { self.parent = parent }

        func update(_ view: OrderedHostList, table: NSTableView) {
            let changed = parent.hosts != view.hosts || table.numberOfRows != view.hosts.count
            let previous = renderedSelection
            parent = view
            updating = true
            defer { updating = false }
            if changed { table.reloadData() }
            if let index = view.hosts.firstIndex(where: { $0.id == view.selection }) {
                if table.selectedRow != index { table.selectRowIndexes(IndexSet(integer: index), byExtendingSelection: false) }
                if previous != view.selection { table.scrollRowToVisible(index) }
            } else { table.deselectAll(nil) }
            if !changed, previous != view.selection {
                let affected = IndexSet(view.hosts.indices.filter { view.hosts[$0].id == previous || view.hosts[$0].id == view.selection })
                table.reloadData(forRowIndexes: affected, columnIndexes: IndexSet(integer: 0))
            }
            renderedSelection = view.selection
        }

        func numberOfRows(in tableView: NSTableView) -> Int { parent.hosts.count }

        func tableView(_ tableView: NSTableView, viewFor tableColumn: NSTableColumn?, row: Int) -> NSView? {
            let host = parent.hosts[row]
            let root = HostRow(host: host, selected: parent.selection == host.id)
            let identifier = NSUserInterfaceItemIdentifier("host-row")
            if let view = tableView.makeView(withIdentifier: identifier, owner: self) as? RowView {
                view.rootView = root
                return view
            }
            let view = RowView(rootView: root)
            view.identifier = identifier
            return view
        }

        func tableView(_ tableView: NSTableView, didAdd rowView: NSTableRowView, forRow row: Int) {
            let host = parent.hosts[row]
            rowView.setAccessibilityLabel("\(host.alias)，\(host.user)@\(host.hostName):\(host.port)")
        }

        func tableViewSelectionDidChange(_ notification: Notification) {
            guard !updating, let table = notification.object as? NSTableView,
                  parent.hosts.indices.contains(table.selectedRow) else { return }
            parent.selection = parent.hosts[table.selectedRow].id
        }

        func tableView(_ tableView: NSTableView, pasteboardWriterForRow row: Int) -> NSPasteboardWriting? {
            let item = NSPasteboardItem()
            item.setString(parent.hosts[row].id.uuidString, forType: Self.pasteboardType)
            return item
        }

        func tableView(_ tableView: NSTableView, validateDrop info: NSDraggingInfo, proposedRow row: Int,
                       proposedDropOperation operation: NSTableView.DropOperation) -> NSDragOperation {
            guard info.draggingSource as? NSTableView === tableView else { return [] }
            if operation == .on, parent.hosts.indices.contains(row) {
                let point = tableView.convert(info.draggingLocation, from: nil)
                tableView.setDropRow(point.y < tableView.rect(ofRow: row).midY ? row : row + 1, dropOperation: .above)
            }
            return .move
        }

        func tableView(_ tableView: NSTableView, acceptDrop info: NSDraggingInfo, row: Int,
                       dropOperation: NSTableView.DropOperation) -> Bool {
            let hosts = parent.hosts
            guard info.draggingSource as? NSTableView === tableView, dropOperation == .above,
                  let raw = info.draggingPasteboard.string(forType: Self.pasteboardType), let id = UUID(uuidString: raw),
                  let source = hosts.firstIndex(where: { $0.id == id }), (0...hosts.count).contains(row) else { return false }
            guard row != source, row != source + 1 else { return true }
            let atEnd = row == hosts.count
            let target = hosts[atEnd ? row - 1 : row]
            parent.move(id, target.id, atEnd, Set(hosts.map(\.id)))
            return true
        }
    }
}

private struct HostRow: View {
    let host: ManagedHost
    let selected: Bool

    var body: some View {
        let git = GitHostCatalog.isGitService(host: host.hostName, user: host.user)
        WorkspaceRecordRow(title: host.alias, detail: "\(git ? "Git 服务" : "SSH 主机") · \(host.user)@\(host.hostName):\(host.port)",
                           icon: git ? "chevron.left.forwardslash.chevron.right" : "server.rack",
                           selected: selected, reorderable: true)
            .background(selected ? Color.ksSelection : Color.clear, in: RoundedRectangle(cornerRadius: 7))
    }
}

private final class RowView: NSHostingView<HostRow> {
    // Route mouse tracking to the table, including drags starting over a label.
    override func hitTest(_ point: NSPoint) -> NSView? { nil }
}
