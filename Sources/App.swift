import AppKit
import SwiftUI

private let accent = Color(red: 0.10, green: 0.48, blue: 0.44)

struct ProductIcon: View {
    let url: URL?
    let size: CGFloat
    var body: some View {
        if let url {
            Image(nsImage: NSWorkspace.shared.icon(forFile: url.path)).resizable().interpolation(.high).frame(width: size, height: size)
        } else {
            Image(systemName: "app.dashed").font(.system(size: size * 0.7)).foregroundStyle(.secondary).frame(width: size, height: size)
        }
    }
}

struct LaunchWindow: View {
    @ObservedObject var model: Launcher
    @Environment(\.openWindow) private var openWindow
    @State private var showDetails = false
    @State private var showProviders = false
    @State private var showPAC = false
    private var stateColor: Color { model.hasError ? .orange : model.protected ? accent : .secondary }

    var body: some View {
        VStack(alignment: .leading, spacing: 17) {
            HStack(spacing: 12) {
                Image(systemName: "point.3.connected.trianglepath.dotted").font(.system(size: 26, weight: .medium)).foregroundStyle(accent)
                Text(launchpadName).font(.system(size: 27, weight: .semibold))
                Text(LaunchJournal.version).font(.caption).foregroundStyle(.secondary)
                Spacer()
                Button { openWindow(id: "launch-log") } label: { Label("启动日志", systemImage: "list.bullet.rectangle") }
                Button { showDetails.toggle() } label: { Label("连接详情", systemImage: "info.circle") }.popover(isPresented: $showDetails) { details }
            }
            HStack(spacing: 12) {
                Text("VPN").font(.headline)
                if model.catalog.all.isEmpty {
                    Button { showProviders = true } label: { Label("添加 VPN…", systemImage: "plus") }
                } else {
                    Menu {
                        Picker("当前 VPN", selection: Binding(get: { model.provider.id }, set: { id in
                            if let choice = model.catalog.find(id) { model.select(choice) }
                        })) {
                            ForEach(model.catalog.all) { choice in
                                Text(choice.id == model.catalog.startup.id ? "\(choice.name)（默认）" : choice.name).tag(choice.id)
                            }
                        }.pickerStyle(.inline).disabled(model.controlsLocked)
                        Divider()
                        Button("管理 VPN…") { showProviders = true }
                    } label: { Text(model.provider.name) }
                    .accessibilityLabel("VPN 线路，\(model.provider.name)").frame(maxWidth: 265)
                }
                Spacer()
                PACEntry(advisor: model.pac) { openPAC(model.pac.lastLaunchApp ?? model.pac.selectedApp) }.disabled(model.catalog.all.isEmpty)
            }
            VStack(alignment: .leading, spacing: 7) {
                HStack(spacing: 7) {
                    if model.busy { ProgressView().controlSize(.small) }
                    else { Image(systemName: model.hasError ? "exclamationmark.triangle.fill" : model.protected ? "checkmark.circle.fill" : "circle.dotted").foregroundStyle(stateColor) }
                    Text(model.stage).font(.headline)
                    Spacer()
                    if model.busy {
                        Button("取消") { model.cancelCurrent() }
                    } else if model.session != nil {
                        Button("重新检查") { model.request(nil) }
                        Button("结束会话") { model.end() }
                    } else if model.hasError && model.retryGeminiTarget != nil {
                        Button("重试 Gemini 连接") { model.retryGemini() }
                    } else { Button("验证连接") { model.request(nil) } }
                }.disabled(model.exitingAppID != nil || model.catalog.all.isEmpty)
                Text(model.detail).font(.callout).foregroundStyle(model.hasError ? Color.primary : .secondary).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                if let id = model.pacPausedApp, model.hasError {
                    Button("查看 PAC 配置") { openPAC(id) }
                } else { PACReminder(advisor: model.pac, open: openPAC) }
                if model.hasError, let attemptID = model.errorAttemptID {
                    CopyLaunchLogButton(journal: model.journal, attemptID: attemptID)
                }
                if model.stage == "启用扩展" || model.stage == "等待扩展授权" || (model.hasError && model.retryGeminiTarget == nil && model.pacPausedApp == nil) {
                    HStack {
                        if model.mode.usesExtension || model.showExtensionSettings { Button("打开网络扩展设置") { model.openSettings() } }
                        if model.stage != "等待扩展授权" && !(model.hasError && model.showExtensionSettings) { Button("打开所选 VPN") { model.showProvider() } }
                    }.buttonStyle(.link)
                }
            }
            .padding(14).background(stateColor.opacity(0.075), in: RoundedRectangle(cornerRadius: 12))
            HStack {
                Text("应用").font(.headline)
                Text("\(model.apps.count)").font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                Spacer()
                Button { model.add() } label: { Label("添加应用", systemImage: "plus") }
                    .disabled(!model.mayEditProviders).help("在会话结束后编辑应用清单")
            }
            ScrollView {
                LazyVStack(spacing: 0) {
                    ForEach(Array(model.apps.enumerated()), id: \.element.id) { entry in
                        appRow(entry.element)
                        if entry.offset + 1 < model.apps.count { Divider().padding(.leading, 57) }
                    }
                    if model.apps.isEmpty { Text("点「添加应用」选择要通过代理启动的 App。").foregroundStyle(.secondary).padding(24) }
                }.padding(.horizontal, 12)
            }.frame(minHeight: 190).background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 12))
            HStack(spacing: 7) {
                Image(systemName: "arrow.uturn.backward.circle").foregroundStyle(accent)
                Text(model.mode.dedicatedApp.map { "仅代理 \($0.name)" } ?? (model.mode == .application ? "按应用启动" : "清单共享接管")).fontWeight(.medium)
                Spacer()
                Text(model.mode == .application ? "忽略代理设置的连接仍可能直连" : "本次会话使用 ProxyBridge").foregroundStyle(.secondary)
            }.font(.caption)
        }.padding(22).frame(minWidth: 555, minHeight: 525).tint(accent)
            .sheet(isPresented: $showProviders) { ProviderManager(model: model) }
            .sheet(isPresented: $showPAC) { PACGuideView(model: model, advisor: model.pac) }
    }

    private func openPAC(_ id: String) { model.pac.selectedApp = id; showPAC = true }

    private func appRow(_ app: AppTarget) -> some View {
        let action = model.launchAction(app)
        return HStack(spacing: 9) {
            ProductIcon(url: app.url, size: 37)
            VStack(alignment: .leading, spacing: 2) {
                Text(app.name).font(.system(size: 15, weight: .medium))
                Text(model.activityLabel(app)).font(.caption).foregroundStyle(.secondary)
                if let route = model.routeLabel(app) { Text(route).font(.caption).foregroundStyle(accent) }
            }
            Spacer()
            Button { model.request(app) } label: { Label(action.rawValue, systemImage: action == .running ? "checkmark" : "arrow.up.forward").frame(minWidth: 49) }
                .disabled(model.controlsLocked || model.catalog.all.isEmpty || !action.available).accessibilityLabel("\(app.name)，\(action.rawValue)")
            if model.offersForceQuit(app) {
                Button("强制退出…") { model.quitApp(app, force: true) }.disabled(!model.canQuit(app))
                    .accessibilityLabel("强制退出 \(app.name)")
            } else {
                Button(model.exitingAppID == app.id ? "退出中…" : "退出") { model.quitApp(app) }.disabled(!model.canQuit(app))
                    .accessibilityLabel("退出 \(app.name)").help("正常退出应用，并确认后台辅助进程已结束")
            }
            Menu {
                if model.offersForceQuit(app) { Button("再次请求正常退出") { model.quitApp(app) }.disabled(!model.canQuit(app)) }
                if !model.catalog.all.isEmpty && !PACSite.sites(for: app.id).isEmpty { Button("检查 PAC 配置…") { openPAC(app.id) } }
                if app.id == AppTarget.claudeID { Button("检查登录环境（不启动 Claude）") { model.checkClaudeLogin(app) }.disabled(model.controlsLocked || model.catalog.all.isEmpty) }
                if AppTarget.callbacks[app.id] != nil { Button("修复登录回跳") { model.fixCallback(app) } }
                if let url = app.url { Button("在 Finder 中显示") { NSWorkspace.shared.activateFileViewerSelecting([url]) } }
                Button("从清单移除") { model.remove(app) }.disabled(!model.mayEditProviders)
            } label: { Image(systemName: "ellipsis.circle") }.menuStyle(.borderlessButton).fixedSize().accessibilityLabel("\(app.name) 的选项")
        }.padding(.vertical, 7)
    }

    private var details: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("连接详情").font(.headline)
            if let dedicated = model.mode.dedicatedApp {
                Text("本次规则仅包含 \(dedicated.name)、包内辅助进程和连接探针。结束会话后恢复按应用启动模式。")
            } else {
                Toggle("本次使用 ProxyBridge 强制接管清单应用", isOn: Binding(get: { model.mode == .transparent }, set: { model.setMode($0 ? .transparent : .application) })).disabled(!model.mayEditProviders)
            }
            if model.mode == .application {
                Text("点 Claude 或 Gemini 会先确认清单共享接管。其他 App 也可以先用启动参数接入。")
            } else {
                Text("启动时会请求使用 macOS 网络扩展，可能与现有 VPN 冲突。")
                if let active = model.session, model.protected {
                    Text(active.udp ? "当前线路支持 TCP 和 UDP" : "当前线路支持 TCP，常规 UDP 已阻断").fontWeight(.medium)
                    if active.hasGeminiDNS { Text("Gemini 使用专用 Google 域名解析，其余 Gemini UDP 已阻断。") }
                }
                Button("安装网络组件（ProxyBridge）") { model.showInstaller() }
            }
            if let date = model.checked { Text("上次验证 \(date.formatted(date: .omitted, time: .standard))").foregroundStyle(.secondary) }
            if !model.catalog.all.isEmpty { Button("打开\(model.provider.name)") { model.showProvider() } }
            Button("网络扩展设置") { model.openSettings() }
        }.padding(18).frame(width: 330)
    }
}

struct TrayMenu: View {
    @ObservedObject var model: Launcher
    @Environment(\.openWindow) private var openWindow
    var body: some View {
        Text("\(model.provider.name) · \(model.stage)")
        Button("打开\(launchpadName)") { openWindow(id: "launchpad"); NSApp.activate(ignoringOtherApps: true) }
        Button("启动日志") { openWindow(id: "launch-log"); NSApp.activate(ignoringOtherApps: true) }
        Divider()
        ForEach(model.apps) { target in
            let action = model.launchAction(target)
            Button("\(target.name) · \(action.rawValue)") { openWindow(id: "launchpad"); model.request(target) }.disabled(model.controlsLocked || model.catalog.all.isEmpty || !action.available)
        }
        Menu("退出应用") {
            ForEach(model.apps) { target in
                Button("\(target.name) · \(model.activityLabel(target))") { model.quitApp(target) }.disabled(!model.canQuit(target))
                if model.offersForceQuit(target) {
                    Button("强制退出 \(target.name)…") { model.quitApp(target, force: true) }.disabled(!model.canQuit(target))
                }
            }
        }
        Divider()
        Button("退出\(launchpadName)") { NSApp.terminate(nil) }.disabled(model.exitingAppID != nil)
    }
}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    var mayExit = false
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        let model = Launcher.shared
        if model.exitingAppID != nil { return .terminateCancel }
        if mayExit || (model.session == nil && !model.busy) { return .terminateNow }
        model.end(reason: "退出\(launchpadName)", after: { self.mayExit = true; NSApp.terminate(nil) })
        return .terminateCancel
    }
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }
}

struct LaunchpadApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) var delegate
    var body: some Scene {
        Window(launchpadName, id: "launchpad") { LaunchWindow(model: .shared) }
            .defaultSize(width: 600, height: 604)
            .windowResizability(.contentMinSize)
        Window("启动日志", id: "launch-log") { LaunchLogView(journal: Launcher.shared.journal) }
            .defaultSize(width: 740, height: 480)
            .windowResizability(.contentMinSize)
        MenuBarExtra(launchpadName, systemImage: "point.3.connected.trianglepath.dotted") { TrayMenu(model: .shared) }
    }
}

@main
enum Entry {
    @MainActor static func main() async {
        signal(SIGPIPE, SIG_IGN)
        if CommandLine.arguments.dropFirst().first == "--pac-report" { exit(PACInspector.runHelper()) }
        if CommandLine.arguments.dropFirst().first == "--bridge-supervisor" { exit(await BridgeSupervisor.run()) }
        if CommandLine.arguments.contains("--check") { exit(await Diagnostics.check()) }
        if CommandLine.arguments.contains("--test-extension") { exit(await Diagnostics.extensionTest()) }
        LaunchpadApp.main()
    }
}
