import SwiftUI

struct PACEntry: View {
    @ObservedObject var advisor: PACAdvisor
    let open: () -> Void

    var body: some View {
        let needsAttention = advisor.lastLaunchApp.map { !(advisor.reports[$0]?.missingLogin($0).isEmpty ?? true) } ?? false
        Button(action: open) {
            Label("PAC 配置", systemImage: needsAttention ? "exclamationmark.triangle.fill" : "list.bullet.rectangle")
                .foregroundStyle(needsAttention ? Color.orange : .primary)
        }.help("查看四个应用的域名、检查智能分流并复制规则")
    }
}

struct PACReminder: View {
    @ObservedObject var advisor: PACAdvisor
    let open: (String) -> Void

    var body: some View {
        if let id = advisor.lastLaunchApp, let report = advisor.reports[id], let name = AppTarget.presets.first(where: { $0.id == id })?.name,
           !report.missingLogin(id).isEmpty {
            HStack(alignment: .firstTextBaseline) {
                Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                Text("\(name) 登录分流 · \(report.summary(id))").font(.callout).textSelection(.enabled)
                Spacer()
                Button("查看规则") { open(id) }
            }
        }
    }
}

struct PACGuideView: View {
    @ObservedObject var model: Launcher
    @ObservedObject var advisor: PACAdvisor
    @Environment(\.dismiss) private var dismiss
    @State private var refresh = UUID()
    @State private var feedback: String?

    private var provider: Provider { model.session?.provider ?? model.provider }
    private var sites: [PACSite] { PACSite.sites(for: advisor.selectedApp) }
    private var report: PACReport? { advisor.reports[advisor.selectedApp] }
    private var checking: Bool { advisor.checking.contains(advisor.selectedApp) }
    private var missing: [PACSite] { report?.missingLogin(advisor.selectedApp) ?? [] }
    private var instructions: String {
        if provider.id == Provider.verified.id { return "在真实代理菜单栏选择「编辑 PAC 用户规则…」，把规则另起一行粘贴并保存，再回这里点「重新检查」。已有 @@ 直连例外时，先检查是否覆盖同一域名。" }
        if provider.id == Provider.west.id { return "将规则逐行加入西部世界 VPN 的 PAC 用户规则并保存。按客户端提示重新连接，再点「重新检查」。" }
        return "复制域名后，在所选 VPN 的分流设置中指定代理出口，保存后重新检查。域名格式可按客户端要求转换。"
    }

    private func copy(_ entries: [PACSite]) {
        let text = PACReport.rules(entries, for: provider)
        guard !text.isEmpty else { return }
        let board = NSPasteboard.general
        board.clearContents()
        let count = text.split(separator: "\n").count
        feedback = board.setString(text, forType: .string) ? "已复制 \(count) 条" : "复制失败，请重试"
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("PAC 配置").font(.title2.bold())
                Spacer()
                Button("完成") { dismiss() }.keyboardShortcut(.cancelAction)
            }
            Picker("应用", selection: $advisor.selectedApp) {
                ForEach(AppTarget.presets) { app in Text(app.name).tag(app.id) }
            }.pickerStyle(.segmented).labelsHidden().accessibilityLabel("选择要检查分流的应用")
            HStack(alignment: .top, spacing: 10) {
                if checking { ProgressView().controlSize(.small) }
                else { Image(systemName: missing.isEmpty ? "network" : "exclamationmark.triangle.fill").foregroundStyle(missing.isEmpty ? Color.secondary : .orange) }
                VStack(alignment: .leading, spacing: 4) {
                    Text(provider.name).font(.headline)
                    Text(checking ? "正在读取当前生效的系统分流规则…" : report?.summary(advisor.selectedApp) ?? "准备检查系统 PAC…")
                        .font(.callout).fixedSize(horizontal: false, vertical: true)
                }
                Spacer()
                Button("重新检查") { refresh = UUID() }.disabled(checking)
            }.padding(10).background((missing.isEmpty ? Color.secondary : .orange).opacity(0.09), in: RoundedRectangle(cornerRadius: 8))
            ScrollView {
                VStack(alignment: .leading, spacing: 10) {
                    ForEach(PACUse.allCases, id: \.self) { use in
                        let group = sites.filter { $0.use == use }
                        if !group.isEmpty {
                            Text(use.rawValue).font(.caption.bold()).foregroundStyle(.secondary)
                            ForEach(group) { site in siteRow(site) }
                            Divider()
                        }
                    }
                }.frame(maxWidth: .infinity, alignment: .leading).padding(.trailing, 4)
            }.frame(minHeight: 185)
            HStack(spacing: 9) {
                Button(missing.isEmpty ? "复制登录规则" : "复制需调整的登录规则（\(missing.count)）") {
                    copy(missing.isEmpty ? sites.filter { $0.use == .login } : missing)
                }.buttonStyle(.borderedProminent)
                Menu("更多复制") {
                    let mismatches = sites.filter { report?.routes[$0.host]?.mismatch == true }
                    if !mismatches.isEmpty { Button("复制所有首选线路不同的域名（\(mismatches.count)）") { copy(mismatches) } }
                    Button("复制浏览器登录及可选验证规则") { copy(sites.filter { $0.use == .login || $0.use == .conditional }) }
                    Button("复制此应用全部参考规则") { copy(sites) }
                }.fixedSize()
                if let feedback { Text(feedback).font(.caption).foregroundStyle(.secondary) }
                Spacer()
                Button("打开所选 VPN") { model.showProvider() }
            }
            Text(instructions).font(.callout).fixedSize(horizontal: false, vertical: true)
            Text("结果按系统 PAC 的首选线路显示。浏览器有独立代理时以浏览器为准。原生服务也可使用启动台传入的代理，localhost、127.0.0.1 和 ::1 的登录回跳应保持直连。")
                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Divider()
            Toggle("浏览器登录域名确认直连或走其他代理时，暂停本次启动", isOn: $advisor.strict)
                .help("默认提醒后继续启动。可选登录方式、原生服务和待核对的结果均只作提示。")
        }
        .padding(18).frame(minWidth: 610, idealWidth: 650, minHeight: 545, idealHeight: 590)
        .task(id: [advisor.selectedApp, provider.id, refresh.uuidString]) {
            feedback = nil
            await advisor.check(advisor.selectedApp, provider: provider, full: true)
        }
    }

    private func siteRow(_ site: PACSite) -> some View {
        let route = report?.routes[site.host]
        let label = site.use == .dedicated ? "会话内代理" : route?.rawValue ?? (report?.mode == .inactive ? "参考" : "待核对")
        return HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 3) {
                Text(site.host).font(.system(.body, design: .monospaced)).textSelection(.enabled)
                Text(site.purpose).font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
            Text(label).font(.callout).foregroundStyle(route?.mismatch == true && site.use == .login ? Color.orange : .secondary)
            if site.use != .dedicated {
                Button { copy([site]) } label: { Image(systemName: "doc.on.doc") }
                    .buttonStyle(.borderless).accessibilityLabel("复制 \(site.host) 的规则").help("复制此域名的规则")
            }
        }
    }
}
