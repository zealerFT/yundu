import SwiftUI

struct CopyLaunchLogButton: View {
    @ObservedObject var journal: LaunchJournal
    let attemptID: UUID
    @State private var copied: Bool?

    var body: some View {
        if let attempt = journal.attempts.first(where: { $0.id == attemptID }) {
            Button { copied = attempt.copy() } label: {
                Label(copied == true ? "已复制" : copied == false ? "复制失败，重试" : "复制本次日志",
                      systemImage: copied == true ? "checkmark" : "doc.on.doc")
            }
            .onChange(of: attemptID) { _ in copied = nil }
            .onChange(of: attempt.entries.count + attempt.omitted) { _ in copied = nil }
        }
    }
}

struct LaunchLogView: View {
    @ObservedObject var journal: LaunchJournal
    @State private var pinned: UUID?
    @State private var followTail = true

    private var selected: LaunchAttempt? {
        journal.attempts.first { $0.id == pinned } ?? journal.attempts.first
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Picker("启动记录", selection: $pinned) {
                    Text("跟随最新一次").tag(nil as UUID?)
                    Divider()
                    ForEach(journal.attempts) { attempt in
                        Text("\(attempt.started.formatted(date: .abbreviated, time: .standard)) · \(attempt.subject) · \(attempt.state.rawValue)")
                            .tag(Optional(attempt.id))
                    }
                }.disabled(journal.attempts.isEmpty)
                Spacer()
                if let selected { CopyLaunchLogButton(journal: journal, attemptID: selected.id) }
            }
            if let selected {
                ScrollViewReader { reader in
                    ScrollView {
                        VStack(alignment: .leading, spacing: 0) {
                            Text(verbatim: selected.plainText).font(.system(.callout, design: .monospaced))
                                .textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading)
                            Color.clear.frame(height: 1).id("end")
                        }.padding(12)
                    }
                    .onAppear { if followTail && selected.state == .running { reader.scrollTo("end", anchor: .bottom) } }
                    .onChange(of: selected.entries.count + selected.omitted) { _ in
                        if followTail { reader.scrollTo("end", anchor: .bottom) }
                    }
                }
                .id(selected.id)
                .background(Color(nsColor: .textBackgroundColor), in: RoundedRectangle(cornerRadius: 8))
            } else {
                Text("启动应用或验证连接后，进度会显示在这里。")
                    .foregroundStyle(.secondary).frame(maxWidth: .infinity, maxHeight: .infinity)
            }
            HStack {
                Text("最近 \(LaunchJournal.attemptLimit) 次记录保存在本机").foregroundStyle(.secondary)
                Spacer()
                Toggle("自动滚动", isOn: $followTail).disabled(selected == nil)
            }.font(.caption)
        }
        .padding(16).frame(minWidth: 560, minHeight: 320)
        .onChange(of: journal.attempts.map(\.id)) { ids in
            if let pinned, !ids.contains(pinned) { self.pinned = nil }
        }
    }
}
