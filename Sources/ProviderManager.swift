import AppKit
import SwiftUI
import UniformTypeIdentifiers

struct ProviderManager: View {
    @ObservedObject var model: Launcher
    @Environment(\.dismiss) private var dismiss
    @State private var draft: Provider?
    @State private var editing = false
    @State private var http = ""
    @State private var socks = ""
    @State private var note = ""
    @State private var detecting = false

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text(draft == nil ? "管理 VPN" : editing ? "编辑 VPN" : "添加 VPN").font(.title2.bold())
            if let draft { editor(draft) } else { list }
            if !note.isEmpty { Text(note).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true).accessibilityLabel(note) }
            Divider()
            HStack {
                if draft == nil {
                    Button { choose() } label: { Label("添加 VPN…", systemImage: "plus") }.disabled(!model.mayEditProviders)
                    Spacer(); Button("完成") { dismiss() }.keyboardShortcut(.defaultAction)
                } else {
                    Spacer()
                    Button("取消") { self.draft = nil; note = "" }.keyboardShortcut(.cancelAction).disabled(detecting)
                    Button("保存") { save() }.keyboardShortcut(.defaultAction).disabled(detecting || !model.mayEditProviders)
                }
            }
        }.padding(22).frame(width: 475)
    }

    private var list: some View {
        VStack(alignment: .leading, spacing: 12) {
            if model.catalog.all.isEmpty {
                Text("尚未配置代理客户端。").foregroundStyle(.secondary)
            } else {
                Picker("下次启动时默认选中", selection: Binding(get: { model.catalog.startup.id }, set: { id in
                    do { try model.setDefaultProvider(id) } catch { note = error.localizedDescription }
                })) {
                    ForEach(model.catalog.all) { choice in Text(choice.name).tag(choice.id) }
                }.pickerStyle(.menu)
            }
            ScrollView {
                VStack(alignment: .leading, spacing: 0) {
                    ForEach(model.catalog.all) { choice in
                        HStack(spacing: 9) {
                            ProductIcon(url: choice.url, size: 30)
                            VStack(alignment: .leading, spacing: 3) {
                                Text(choice.name)
                                Text(choice.endpointSummary).font(.caption).foregroundStyle(.secondary)
                            }
                            Spacer()
                            if choice.profile != nil { Text("本机预设").font(.caption).foregroundStyle(.secondary) }
                            else {
                                Button("编辑") { prepare(choice, editing: true) }
                                Button { do { try model.removeProvider(choice); note = "" } catch { note = error.localizedDescription } } label: { Image(systemName: "minus.circle") }.help("移除 \(choice.name)")
                            }
                        }.padding(.vertical, 7).disabled(!model.mayEditProviders)
                    }
                }
            }.frame(height: min(CGFloat(model.catalog.all.count) * 49, 245))
            if !model.mayEditProviders { Text("结束当前会话后可编辑 VPN 清单。").font(.caption).foregroundStyle(.secondary) }
        }
    }

    private func editor(_ choice: Provider) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                ProductIcon(url: choice.url, size: 36)
                VStack(alignment: .leading, spacing: 2) {
                    Text(choice.name).font(.headline)
                    Text(choice.client.path).font(.caption).foregroundStyle(.secondary).lineLimit(2)
                }
            }
            Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 9) {
                GridRow { Text("HTTP / 混合端口"); TextField("可留空", text: $http).accessibilityLabel("HTTP 或混合端口") }
                GridRow { Text("SOCKS5 端口"); TextField("可留空", text: $socks).accessibilityLabel("SOCKS5 端口") }
            }
            Button(detecting ? "正在识别…" : "读取当前系统代理端口") { detect(choice) }.disabled(detecting)
            Text("端口均留空时，启动台会读取该客户端设置的系统代理。也可填写客户端提供的本机端口，地址为 127.0.0.1。").font(.caption).foregroundStyle(.secondary)
        }
    }

    private func choose() {
        let panel = NSOpenPanel()
        panel.directoryURL = URL(fileURLWithPath: "/Applications")
        panel.allowedContentTypes = [.applicationBundle]
        panel.prompt = "选择 VPN 客户端"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            if let id = Bundle(url: url)?.bundleIdentifier, model.catalog.find(id) != nil { throw LaunchIssue("这个 VPN 已在清单中。") }
            let candidate = try Provider.custom(at: url)
            prepare(candidate, editing: false)
        } catch { note = error.localizedDescription }
    }

    private func prepare(_ choice: Provider, editing: Bool) {
        self.editing = editing; http = choice.http.map(String.init) ?? ""; socks = choice.socks.map(String.init) ?? ""
        draft = choice; note = ""; detecting = false
    }

    private func detect(_ choice: Provider) {
        detecting = true; note = ""
        Task { @MainActor in
            let detected = try? await Commands.background { ProviderDiscovery.discover(choice) }
            guard draft?.id == choice.id else { return }
            detecting = false
            guard let detected, detected.primary != nil else { note = "请连接该客户端，或从客户端设置中填入本机代理端口。"; return }
            http = detected.http.map(String.init) ?? ""; socks = detected.socks.map(String.init) ?? ""
            note = "已识别 \(detected.endpointSummary)。"
        }
    }

    private func save() {
        guard var candidate = draft else { return }
        do {
            candidate.http = try Provider.port(http); candidate.socks = try Provider.port(socks)
            try model.saveProvider(candidate, editing: editing)
            draft = nil; note = ""
        } catch { note = error.localizedDescription }
    }
}
