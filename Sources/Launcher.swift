import AppKit
import SwiftUI
import UniformTypeIdentifiers

enum AppLaunchAction: String {
    case start = "启动", attach = "接入代理", running = "已启动", pending = "启动中", missing = "未安装"

    static func resolve(installed: Bool, pending: Bool, managed: Bool, mainRunning: Bool) -> Self {
        if pending { return .pending }
        if managed { return .running }
        if !installed { return .missing }
        return mainRunning ? .attach : .start
    }

    var available: Bool { self == .start || self == .attach }
}

@MainActor
final class Launcher: ObservableObject {
    static let shared = Launcher()
    let journal: LaunchJournal
    let pac: PACAdvisor
    @Published private(set) var catalog: ProviderCatalog
    @Published private(set) var provider: Provider
    @Published private(set) var mode: RoutingMode = .application
    @Published private(set) var apps: [AppTarget]
    @Published private(set) var protected = false
    @Published private(set) var busy = false
    @Published private(set) var session: RoutingSession?
    @Published var detail = "点 Claude 或 Gemini 会先确认清单共享接管。接管期间可以逐个启动清单内的应用。"
    @Published private(set) var hasError = false
    @Published private(set) var errorAttemptID: UUID?
    @Published private(set) var pacPausedApp: String?
    @Published private(set) var showExtensionSettings = false
    @Published private(set) var retryGeminiTarget: AppTarget?
    @Published private(set) var checked: Date?
    @Published private(set) var stage = "待启动"
    @Published private(set) var pending: String?
    @Published private(set) var appStatus: [String: String] = [:]
    @Published private(set) var exitingAppID: String?
    @Published private var processStates = [String: AppProcessState]()
    @Published private var exitResults = [String: AppExitResult]()
    private let processReader = AppProcessReader()
    private var processWatch: Task<Void, Never>?
    private var geminiWatch: (count: Int, trace: LaunchTrace)?
    private var operationTrace: LaunchTrace?
    private var operation: Task<Void, Never>?
    private var watchdog: Task<Void, Never>?
    private var dismissing = false
    private var operationID = UUID()
    private var checkingClaudeOnly = false
    private var continuingSession: RoutingSession?
    private var automaticSharing = false

    private let defaults: UserDefaults
    private let confirm: (String, String, String) -> Bool
    private let confirmRegion: (String, String, String) -> Bool

    init(defaults: UserDefaults = .standard, presets: [Provider] = LocalProviderSettings.current.providers, confirm: ((String, String, String) -> Bool)? = nil) {
        self.defaults = defaults
        self.confirm = confirm ?? Self.showConfirmation
        self.confirmRegion = confirm ?? Self.showRegionConfirmation
        journal = LaunchJournal(defaults)
        pac = PACAdvisor(defaults)
        let initial = ProviderCatalog(defaults, presets: presets)
        catalog = initial
        provider = initial.startup
        if initial.all.isEmpty { detail = "尚未配置代理客户端。" }
        if let data = defaults.data(forKey: "apps"), let saved = try? JSONDecoder().decode([AppTarget].self, from: data) { apps = saved }
        else { apps = AppTarget.presets }
        processWatch = Task { [weak self] in
            while !Task.isCancelled, self != nil {
                await self?.refreshProcesses()
                do { try await Task.sleep(nanoseconds: 3_000_000_000) } catch { return }
            }
        }
    }

    deinit { processWatch?.cancel() }

    var controlsLocked: Bool { busy || exitingAppID != nil }

    private func refreshProcesses() async {
        let targets = apps.filter { $0.id != exitingAppID }
        let scopes = targets.compactMap { AppProcessScope($0, excluding: catalog.all) }
        let states = try? await processReader.read(scopes)
        for target in targets where apps.contains(target) && exitingAppID != target.id {
            updateProcessState(states?[target.id], for: target.id)
        }
    }

    private func updateProcessState(_ state: AppProcessState?, for id: String) {
        guard processStates[id] != state else { return }
        processStates[id] = state
        switch exitResults[id] {
        case .stillRunning(let offer) where state.map({ !$0.stopped && offer.covers($0) }) != true:
            exitResults[id] = nil
        case .stopped where state?.stopped != true, .reopened where state?.stopped == true, .unverified where state?.stopped == true:
            exitResults[id] = nil
        default: break
        }
    }

    private func currentProcesses(_ scope: AppProcessScope) async throws -> AppProcessState {
        let scopes = apps.compactMap { AppProcessScope($0, excluding: catalog.all) }
        guard scopes.contains(scope), let state = try await processReader.read(scopes)[scope.id] else { throw AppExitIssue.unavailable }
        return state
    }

    func routeLabel(_ target: AppTarget) -> String? {
        guard ownsRunningInstance(target) else { return nil }
        return appStatus[target.id]
    }

    private func ownsRunningInstance(_ target: AppTarget) -> Bool {
        session?.launched.contains { $0.bundleIdentifier == target.id && !$0.isTerminated } == true
    }

    func launchAction(_ target: AppTarget) -> AppLaunchAction {
        .resolve(installed: target.url != nil, pending: pending == target.id,
                 managed: protected && ownsRunningInstance(target), mainRunning: processStates[target.id]?.main.isEmpty == false)
    }

    func activityLabel(_ target: AppTarget) -> String {
        let id = target.id
        if exitingAppID == id { return "正在退出，可在应用内处理保存提示…" }
        let state = processStates[id]
        let liveInstance = ownsRunningInstance(target)
        switch exitResults[id] {
        case .stopped where state?.stopped == true && !liveInstance: return "已退出"
        case .stillRunning where state?.main.isEmpty == false: return "仍在运行，请检查保存提示"
        case .reopened: return "检测到新实例，可重新点退出"
        case .unverified: return "退出状态待确认，可重试"
        default:
            if liveInstance, state?.main.isEmpty != false { return "运行中（进程列表待刷新）" }
            return state?.label ?? (target.url == nil ? "未在本机找到" : "进程状态待确认")
        }
    }

    func canQuit(_ target: AppTarget) -> Bool {
        !controlsLocked && target.url != nil && processStates[target.id]?.stopped != true
    }

    func offersForceQuit(_ target: AppTarget) -> Bool {
        guard case .stillRunning(let offer) = exitResults[target.id], let current = processStates[target.id] else { return false }
        return !current.stopped && offer.covers(current)
    }

    func quitApp(_ target: AppTarget, force: Bool = false) {
        guard canQuit(target), apps.contains(target), let scope = AppProcessScope(target, excluding: catalog.all),
              !force || offersForceQuit(target) else { return }
        let displayed = processStates[target.id]
        let action = force ? "强制退出" : "退出应用"
        let trace = journal.begin(target, provider: provider, mode: mode, action: action)
        exitingAppID = target.id
        Task {
            defer { exitingAppID = nil }
            do {
                let initial = try await currentProcesses(scope)
                updateProcessState(initial, for: target.id)
                if let displayed, displayed.scope != scope || !initial.main.isSubset(of: displayed.main) || (force && !displayed.covers(initial)) {
                    exitResults[target.id] = .reopened
                    trace.finish(.cancelled, "进程已更新，请复核当前实例后重新操作")
                    return
                }
                let result = try await AppExit.perform(initial, force: force, confirmForce: {
                    let approved = self.confirmForceQuit(target, count: initial.processes.count)
                    if approved { trace.note("用户已确认强制退出当前所列进程") }
                    return approved
                }, read: {
                    let state = try await self.currentProcesses(scope)
                    self.updateProcessState(state, for: target.id)
                    return state
                }, send: { AppProcessReader.requestExit($0, scope: scope, force: $1) })
                if result != .cancelled { exitResults[target.id] = result }
                switch result {
                case .stopped:
                    appStatus[target.id] = nil
                    if target.id == AppTarget.geminiID { geminiWatch = nil }
                    trace.finish(.completed, "已连续两次确认主程序及可识别的包内辅助进程全部退出")
                case .stillRunning(let state): trace.finish(.failed, "仍有 \(state.processes.count) 个进程，请检查保存提示或手动选择强制退出")
                case .reopened: trace.finish(.cancelled, "检测到重新启动的实例，已保留新实例")
                case .cancelled: trace.finish(.cancelled, "用户取消强制退出")
                case .unverified: trace.finish(.failed, "退出状态待确认")
                }
            } catch {
                exitResults[target.id] = .unverified
                trace.finish(.failed, LaunchTrace.failure(error))
            }
        }
    }

    private func confirmForceQuit(_ target: AppTarget, count: Int) -> Bool {
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = "强制退出 \(target.name)？"
        alert.informativeText = "将立即终止 \(target.name) 当前仍在运行的 \(count) 个进程。未保存的工作可能丢失。"
        alert.addButton(withTitle: "取消")
        alert.addButton(withTitle: "强制退出").hasDestructiveAction = true
        return alert.runModal() == .alertSecondButtonReturn
    }

    func add() {
        guard mayEditProviders else { return }
        let panel = NSOpenPanel()
        panel.directoryURL = URL(fileURLWithPath: "/Applications")
        panel.allowedContentTypes = [.applicationBundle]
        panel.allowsMultipleSelection = true
        panel.prompt = "添加应用"
        guard panel.runModal() == .OK else { return }
        do {
            let picked = try panel.urls.map(AppTarget.pick)
            guard !picked.contains(where: { catalog.find($0.id) != nil }) else { throw LaunchIssue("已登记的 VPN 客户端不能同时作为受管应用。") }
            for target in picked where !apps.contains(where: { $0.id == target.id }) { apps.append(target) }
            saveApps()
        } catch { report(error) }
    }

    func remove(_ app: AppTarget) {
        guard mayEditProviders else { return }
        if retryGeminiTarget?.id == app.id { retryGeminiTarget = nil }
        processStates[app.id] = nil; exitResults[app.id] = nil
        apps.removeAll { $0.id == app.id }; saveApps()
    }
    private func saveApps() { defaults.set(try? JSONEncoder().encode(apps), forKey: "apps") }

    var mayEditProviders: Bool { !controlsLocked && session == nil }

    func saveProvider(_ choice: Provider, editing: Bool) throws {
        guard mayEditProviders else { throw LaunchIssue("请在会话结束后编辑线路。") }
        guard !apps.contains(where: { $0.id == choice.id }), AppTarget.browser?.id != choice.id else { throw LaunchIssue("受管应用或默认浏览器不能同时作为 VPN 客户端。请选择提供代理线路的 App。") }
        var updated = catalog
        try updated.put(choice, editing: editing)
        try updated.persist(defaults)
        catalog = updated
        if provider == .unconfigured || provider.id == choice.id { setProvider(choice) }
    }

    func removeProvider(_ choice: Provider) throws {
        guard mayEditProviders, choice.profile == nil else { throw LaunchIssue("请在会话结束后移除自定义 VPN。") }
        var updated = catalog
        updated.remove(choice.id)
        try updated.persist(defaults)
        catalog = updated
        if provider.id == choice.id { setProvider(updated.startup) }
    }

    func setDefaultProvider(_ id: String) throws {
        var updated = catalog
        try updated.setDefault(id)
        try updated.persist(defaults)
        catalog = updated
    }

    func select(_ choice: Provider) {
        guard choice.id != provider.id, catalog.find(choice.id) != nil, !controlsLocked else { return }
        if session != nil {
            end(reason: "切换到\(choice.name)", after: { [weak self] in
                self?.setProvider(choice); self?.request(nil)
            })
        } else { setProvider(choice) }
    }
    private func setProvider(_ choice: Provider) {
        pac.reset(); pacPausedApp = nil
        retryGeminiTarget = nil
        provider = choice
        stage = "待启动"; detail = choice == .unconfigured ? "尚未配置代理客户端。" : "已选择\(choice.name)，点应用即可连接。"; hasError = false
    }

    func showProvider() {
        guard let url = provider.url else { report(LaunchIssue("在本机找不到「\(provider.name)」。")); return }
        NSWorkspace.shared.openApplication(at: url, configuration: .init()) { _, _ in }
    }

    func showInstaller() {
        if let url = Bundle.main.url(forResource: "ProxyBridge-4.1.3", withExtension: "pkg") { NSWorkspace.shared.open(url) }
    }

    func openSettings() {
        if let url = URL(string: "x-apple.systempreferences:com.apple.LoginItems-Settings.extension") { NSWorkspace.shared.open(url) }
    }

    func checkClaudeLogin(_ target: AppTarget) {
        guard target.id == AppTarget.claudeID, !controlsLocked else { return }
        guard provider != .unconfigured else { report(LaunchIssue("尚未配置代理客户端。")); return }
        busy = true; hasError = false; retryGeminiTarget = nil; showExtensionSettings = false
        let configured = session?.provider ?? provider
        let trace = journal.begin(target, provider: configured, mode: mode, action: "检查登录环境")
        let ticket = trace.id; operationID = ticket; operationTrace = trace
        checkingClaudeOnly = true
        stage = "检查 Claude 登录环境"; detail = "正在核对所选出口、系统浏览器分流与登录回跳。"
        operation = Task {
            defer { if operationID == ticket { busy = false; checkingClaudeOnly = false; operation = nil; operationTrace = nil } }
            do {
                let choice = try await trace.measure("识别并检查所选 VPN 的本机代理端口") {
                    try await Commands.background {
                        let choice = configured.primary == nil ? ProviderDiscovery.discover(configured) : configured
                        try RouteChecks.inspect(choice, systemRouting: false)
                        return choice
                    }
                }
                guard let port = choice.primary else { throw LaunchIssue("请先连接所选代理客户端。") }
                let report = try await ClaudeLoginCheck.inspect(provider: choice, port: port, scheme: choice.http == nil ? "socks5h" : "http", trace: trace)
                guard operationID == ticket, !Task.isCancelled else { return }
                let callbackOK = target.callbackOK
                trace.note(callbackOK ? "登录回跳已指向 Claude" : "登录回跳处理程序需要修复", callbackOK ? .pass : .notice)
                stage = "Claude 登录环境检查结果"; checked = Date()
                detail = report.summary + (callbackOK ? "\n回跳已指向 Claude.app。" : "\n请在 Claude 行菜单点「修复登录回跳」。")
                trace.finish(.completed, "登录环境检查结束")
            } catch {
                guard operationID == ticket, !Task.isCancelled else { return }
                trace.finish(.failed, LaunchTrace.failure(error))
                stage = "Claude 登录环境需要处理"; report(error, trace: trace)
            }
        }
    }

    func cancelCurrent() {
        if let continuingSession, session === continuingSession, pending != nil {
            operation?.cancel()
            return
        }
        guard checkingClaudeOnly else { end(); return }
        operationTrace?.finish(.cancelled, "用户取消登录环境检查"); operationTrace = nil
        operationID = UUID(); operation?.cancel(); operation = nil; busy = false; checkingClaudeOnly = false
        stage = session == nil ? "待启动" : "会话进行中"; detail = "Claude 登录环境检查已取消。"
    }

    private func report(_ error: Error, trace: LaunchTrace? = nil) {
        pacPausedApp = (error as? PACLoginPause)?.app
        errorAttemptID = trace?.id; hasError = true; detail = error.localizedDescription
    }

    func setMode(_ selection: RoutingMode) {
        guard mayEditProviders else { return }
        automaticSharing = false
        retryGeminiTarget = nil
        mode = selection
        stage = "待启动"; hasError = false
        detail = selection == .application ? "点 Claude 或 Gemini 会先确认清单共享接管。" : "本次使用 ProxyBridge 接管清单内的应用，可逐个启动。"
    }

    private func startShared(_ target: AppTarget) {
        guard apps.contains(target) else { return }
        let name = target.name
        let trace = journal.begin(target, provider: provider, mode: .transparent)
        guard target.url != nil else {
            trace.finish(.failed, "未找到所选原生 App")
            report(LaunchIssue("请将已安装的 \(name) 添加到应用清单。"), trace: trace)
            return
        }
        trace.note("等待确认清单共享接管")
        let names = apps.filter { $0.url != nil }.map(\.name).joined(separator: "、")
        let message = "本次为 \(names) 及其包内辅助进程启用 ProxyBridge。现在打开 \(name)，之后可逐个启动其他应用，退出某个应用后其余应用继续使用当前线路。"
        guard confirm("为清单应用启用共享接管？", message, "启动 \(name)") else {
            trace.finish(.cancelled, "用户取消共享接管"); return
        }
        trace.note("用户已确认清单共享接管", .pass)
        automaticSharing = true
        mode = .transparent
        performRequest(target, trace: trace)
    }

    func retryGemini() {
        guard let target = retryGeminiTarget, session == nil, !controlsLocked else { return }
        request(target)
    }

    func request(_ target: AppTarget?) {
        guard !controlsLocked else { return }
        guard provider != .unconfigured else { report(LaunchIssue("尚未配置代理客户端。")); return }
        if let target, protected && ownsRunningInstance(target) { return }
        if let target, mode.requestsSharing(for: target) { startShared(target); return }
        performRequest(target, trace: journal.begin(target, provider: provider, mode: mode, action: target == nil ? "验证连接" : "启动"))
    }

    private func resetAutomaticMode() {
        if session == nil && (automaticSharing || mode.dedicatedApp != nil) {
            mode = .application; automaticSharing = false
        }
    }

    private func performRequest(_ target: AppTarget?, trace: LaunchTrace) {
        if let target, let dedicated = mode.dedicatedApp, !mode.allows(target) {
            trace.finish(.failed, "当前会话仅允许 \(dedicated.name)，本次未打开原生 App")
            report(LaunchIssue("请先结束 \(dedicated.name) 专用会话，再启动 \(target.name)。"), trace: trace); return
        }
        if let target, target.url == nil {
            resetAutomaticMode()
            trace.finish(.failed, "未找到所选原生 App")
            report(LaunchIssue("本机找不到 \(target.name)。可从清单移除，再添加实际的 .app。"), trace: trace); return
        }
        busy = true; hasError = false; pacPausedApp = nil; showExtensionSettings = false; retryGeminiTarget = nil; pending = target?.id
        let ticket = trace.id; operationID = ticket; operationTrace = trace
        let retained = target != nil && session?.verified == true && protected ? session : nil
        let startingSession = session == nil
        continuingSession = retained
        operation = Task { [weak self] in
            guard let self else { return }
            defer { if operationID == ticket { busy = false; pending = nil; operation = nil; operationTrace = nil; continuingSession = nil } }
            do {
                let regionCheck = target.map { LaunchRegionCheck($0, provider: self.session?.provider ?? self.provider, trace: trace, confirm: self.confirmRegion) }
                let (active, pacReport) = try await ensureSession(trace: trace, target: target, regionCheck: regionCheck)
                try Task.checkCancellation()
                stage = "验证中"; detail = mode == .application ? "正在验证所选代理的 HTTPS 出口。" : "正在验证原始 TCP 接管和 HTTPS 出口。"
                let checkGemini = target.map { $0.id == AppTarget.geminiID } ?? ownsRunningInstance(.gemini)
                let checkClaude = target.map { $0.id == AppTarget.claudeID } ?? ownsRunningInstance(.claude)
                if checkGemini && checkClaude { try await active.validate(internet: true, claude: true, trace: trace) }
                try await active.validate(internet: true, gemini: checkGemini, claude: checkClaude, reuseEndpointCheck: target != nil, trace: trace) { [weak self] text in
                    if self?.operationID == ticket { self?.detail = text }
                }
                protected = true; checked = Date(); stage = mode == .application ? "代理端口可用" : "应用规则已就绪"; detail = mode == .geminiOnly ? "Google 兑换服务可达。请在 Gemini 中发起一次新的登录。" : "\(provider.name)已通过通路验证。"
                monitor(active)
                if let target, let regionCheck {
                    try await launch(target, active, trace: trace, pacReport: pacReport, regionCheck: regionCheck)
                } else {
                    let code = try await ExitRegion.detect(port: active.port, scheme: "http")
                    try Task.checkCancellation()
                    if let code {
                        let reminder = ExitRegion.needsConfirmation(code, provider: active.provider) ? " 启动应用前需要确认。" : ""
                        detail = "\(provider.name) · 代理出口：\(ExitRegion.label(code))。" + reminder
                        trace.note("代理出口地区 · \(code)", .info)
                    } else {
                        detail = "连接已通过，但无法确认代理出口地区。启动应用前必须重新检测。"
                        trace.note("无法确认代理出口地区", .notice)
                    }
                }
                trace.finish(.completed, target == nil ? "本次连接验证通过" : "原生 App 启动流程完成")
            } catch is CancellationError {
                if operationID == ticket {
                    if let retained, session === retained {
                        restoreMode(of: retained)
                        if retained.alive && retained.verified {
                            stage = "已取消本次启动"; detail = "原有应用继续使用当前线路。"
                        } else {
                            retained.pause(); protected = false; stage = "代理已暂停"; detail = "请重新检查共享线路。"
                        }
                    } else if target != nil && !trace.reachedNativeApp {
                        stage = "已取消本次启动"; detail = "未打开目标应用。请核对代理线路后重试。"
                        if startingSession, let active = session {
                            watchdog?.cancel()
                            await active.stop(trace: trace)
                            guard operationID == ticket else { return }
                            protected = false; checked = nil
                            if !active.hasChildren { session = nil }
                            if let warning = active.bridgeError { report(LaunchIssue(warning), trace: trace) }
                        }
                        resetAutomaticMode()
                    }
                    trace.finish(.cancelled, "本次操作已取消")
                }
            } catch let pause as PACLoginPause {
                guard operationID == ticket else { return }
                if let retained { restoreMode(of: retained) }
                resetAutomaticMode()
                stage = "启动已暂停 · 检查登录分流"
                trace.finish(.failed, "根据启动设置暂停本次启动 · " + pause.report.summary(pause.app))
                report(pause, trace: trace)
            } catch {
                guard operationID == ticket else { return }
                trace.note("中断原因 · \(LaunchTrace.failure(error))", .fail)
                if target != nil { trace.note(trace.reachedNativeApp ? "本次已到达原生 App" : "启动台尚未取得本次原生 App 实例", .notice) }
                showExtensionSettings = mode.usesExtension && (stage == "启用扩展" || stage == "等待扩展授权")
                let tokenError = error as? GeminiRouteIssue
                if tokenError != nil { showExtensionSettings = false }
                var message = error.localizedDescription
                if let retained, session === retained, retained.alive && retained.verified {
                    restoreMode(of: retained)
                    trace.note("本次应用启动失败，已保留现有会话", .notice)
                } else if let active = session, !active.verified || active.mode.dedicatedApp != nil || (automaticSharing && retained == nil && target != nil) || (active.mode.usesExtension && !active.alive) {
                    if active.mode.usesExtension { for app in active.launched where !app.isTerminated { _ = app.terminate() } }
                    await active.stop(trace: trace)
                    guard operationID == ticket else { return }
                    if let bridgeError = active.bridgeError { message = bridgeError }
                    if !active.hasChildren { session = nil; appStatus.removeAll(); geminiWatch = nil }
                    if session == nil, active.bridgeError == nil, tokenError?.explicitProxy == false, target?.id == AppTarget.geminiID {
                        retryGeminiTarget = target
                    }
                    protected = false
                } else if stage == "验证中" { session?.pause(); protected = false; trace.note("已暂停本机中继", .notice) }
                resetAutomaticMode()
                trace.finish(.failed, target == nil ? "本次连接验证失败" : "本次启动失败")
                stage = retryGeminiTarget == nil ? "需要处理" : "Gemini 专用连接失败"; report(LaunchIssue(message), trace: trace)
            }
        }
    }

    private func restoreMode(of active: RoutingSession) {
        mode = active.mode
        if mode == .application { automaticSharing = false }
    }

    private func checkLaunchPAC(_ target: AppTarget?, provider: Provider, trace: LaunchTrace) async throws -> PACReport? {
        guard let target, !PACSite.sites(for: target.id).isEmpty else { return nil }
        stage = "检查登录分流"; detail = "正在读取系统 PAC 对浏览器登录域名的首选线路。"
        let report = await pac.check(target.id, provider: provider, full: false)
        try Task.checkCancellation()
        trace.note("PAC · " + report.summary(target.id), report.missingLogin(target.id).isEmpty ? .info : .notice)
        if report.shouldPause(target.id, strict: pac.strict) { throw PACLoginPause(app: target.id, report: report) }
        return report
    }

    private func ensureSession(trace: LaunchTrace, target: AppTarget?, regionCheck: LaunchRegionCheck?) async throws -> (RoutingSession, PACReport?) {
        if let session {
            let report = try await checkLaunchPAC(target, provider: session.provider, trace: trace)
            if mode.usesExtension, let regionCheck {
                let selected = session.provider
                try await Commands.background { try RouteChecks.inspect(selected, systemRouting: false) }
                try await checkBeforeSharing(selected, regionCheck)
            }
            if session.mode == .application && mode == .transparent {
                stage = "启用扩展"
                try await BridgeRegistration.waitIfDisabled {
                    self.stage = "等待扩展授权"; self.detail = BridgeRegistration.disabledMessage
                }
                trace.note("沿用原有中继端口，为清单启用共享接管")
                try await session.enableSharing(trace: trace) { self.detail = $0 }
            }
            if let target, !session.covers(target) { throw LaunchIssue("当前会话的规则尚未包含 \(target.name)。请结束会话后重新启动。") }
            session.activityTrace = trace
            trace.note("复用当前代理会话，重新验证通路")
            return (session, report)
        }
        let configured = provider, providers = catalog.all
        trace.note("查找所选 VPN 客户端")
        guard configured.url != nil else { throw LaunchIssue("找不到「\(configured.name)」。请检查 VPN 是否仍安装在本机。") }
        stage = "连接中"; detail = "正在检查\(configured.name)的本机端口。"
        let selected = try await trace.measure("等待所选 VPN 的本机端口") { try await resolve(configured, trace: trace) }
        trace.note("所选线路端口 · \(selected.endpointSummary)")
        let report = try await checkLaunchPAC(target, provider: selected, trace: trace)
        if mode.usesExtension {
            try await trace.measure("检查 ProxyBridge 扩展注册状态") {
                try await BridgeRegistration.waitIfDisabled {
                    trace.note("扩展已关闭，正在等待用户在系统设置启用", .notice)
                    self.stage = "等待扩展授权"
                    self.detail = BridgeRegistration.disabledMessage + "启用后，启动台会自动继续。"
                }
            }
        }
        stage = "连接中"; detail = "正在核验所选 VPN 的端口及出口。"
        let strict = mode.usesExtension
        try await trace.measure(strict ? "核对端口监听者及系统代理配置" : "核对端口监听者") {
            try await Commands.background { try RouteChecks.inspect(selected, systemRouting: strict) }
        }
        if strict, let regionCheck { try await checkBeforeSharing(selected, regionCheck) }
        try await trace.measure("所选 VPN 出口 HTTPS 预检") {
            guard let port = selected.primary else { throw LaunchIssue("缺少本机代理端口。") }
            try await Commands.background { try RouteChecks.https(port: port, scheme: selected.http == nil ? "socks5h" : "http") }
        }
        try Task.checkCancellation()
        let active = RoutingSession(selected, apps, mode: mode, providers: providers)
        active.activityTrace = trace
        session = active; stage = strict ? "启用扩展" : "连接本机代理"
        try await active.start(trace: trace) { [weak self, weak active] text in
            if let self, self.session === active, self.operationID == trace.id { self.detail = text }
        }
        return (active, report)
    }

    private func checkBeforeSharing(_ selected: Provider, _ regionCheck: LaunchRegionCheck) async throws {
        guard let port = selected.primary else { throw LaunchIssue("缺少本机代理端口。") }
        detail = "正在核对共享接管使用的代理出口地区。"
        try await regionCheck.check(port: port, scheme: selected.http == nil ? "socks5h" : "http")
    }

    private func resolve(_ configured: Provider, trace: LaunchTrace) async throws -> Provider {
        let automatic = configured.primary == nil
        let deadline = ProcessInfo.processInfo.systemUptime + (automatic ? 30 : 120)
        var opened = false
        repeat {
            try Task.checkCancellation()
            let ready: Provider? = try await Commands.background {
                let candidate = automatic ? ProviderDiscovery.discover(configured) : configured
                guard let port = candidate.primary, !RouteChecks.listenerPIDs(port).isEmpty else { return nil }
                return candidate
            }
            try Task.checkCancellation()
            if let ready { return ready }
            if !opened {
                trace.note("端口尚未就绪，正在打开所选 VPN 并等待连接", .notice)
                showProvider(); opened = true
                detail = automatic ? "请在\(configured.name)连接节点。使用本地端口时，可取消后在「管理 VPN」填入端口。" : "请在\(configured.name)连接节点，端口就绪后会自动继续。"
            }
            try await Task.sleep(nanoseconds: 1_000_000_000)
        } while ProcessInfo.processInfo.systemUptime < deadline
        throw LaunchIssue(automatic ? "没有识别到\(configured.name)的本机代理。请在「管理 VPN」填写 HTTP、混合或 SOCKS5 端口。" : "等待\(configured.name)的端口超时。请检查客户端连接和端口设置。")
    }

    private func monitor(_ active: RoutingSession) {
        watchdog?.cancel()
        let origin = active.activityTrace
        watchdog = Task { [weak self, weak active] in
            var cycle = 0
            while let self, let active, !Task.isCancelled {
                do {
                    try await Task.sleep(nanoseconds: 5_000_000_000)
                    guard session === active else { return }
                    if busy || !protected { continue }
                    if (automaticSharing || active.mode.dedicatedApp != nil), exitingAppID == nil, !active.launched.isEmpty, active.launched.allSatisfy(\.isTerminated),
                       (try? await allCoveredAppsStopped(active)) == true {
                        guard !Task.isCancelled, session === active else { return }
                        if !controlsLocked, active.targets.allSatisfy({ $0.running.isEmpty }) { end(); if dismissing { return } }
                    }
                    guard active.alive else { throw LaunchIssue(active.bridgeError ?? "连接组件已停止，请重新连接。") }
                    if let evidence = active.claudeReceipt, appStatus[AppTarget.claudeID] != nil {
                        if evidence.app.isTerminated {
                            appStatus[AppTarget.claudeID] = nil
                            if active.mode == .claudeOnly {
                                stage = "Claude 主程序已退出"; detail = "确认后台进程退出后，云渡会结束 Claude 专用会话。"
                            } else { stage = "代理端口可用"; detail = "原 Claude 实例已退出，再点启动可检查新实例。" }
                        } else if active.mode.usesExtension {
                            if appStatus[AppTarget.claudeID] == "等待原生连接" { try await observeDedicatedClaude(evidence, active) }
                        } else if evidence.cursor.current() == .direct {
                            _ = evidence.app.terminate()
                            appStatus[AppTarget.claudeID] = nil
                            let trace = traceForMonitor(evidence.trace, active: active)
                            trace.finish(.failed, "Claude 客户端报告直连，已请求退出本次实例", followingCompletion: true)
                            stage = "Claude 检出直连"; report(LaunchIssue("已请求退出当前 Claude。请从启动台重新启动。"), trace: trace)
                        }
                    }
                    if let watch = geminiWatch, active.geminiConnections > watch.count,
                       active.launched.contains(where: { $0.bundleIdentifier == AppTarget.geminiID && !$0.isTerminated }) {
                        appStatus[AppTarget.geminiID] = "原生 TCP 已匹配所选代理"
                        watch.trace.followUp("已观察到 Gemini 原生 TCP 连接命中所选代理规则", .pass)
                        geminiWatch = nil
                        stage = "Gemini 已使用代理规则"; detail = "已观察到 Gemini 发出的 TCP 连接。请在应用里继续登录。"
                    }
                    cycle += 1
                    if cycle % 6 == 0 {
                        try await active.validate(internet: false)
                        if active.mode == .transparent && active.hasGeminiDNS && ownsRunningInstance(.gemini) {
                            try await active.validate(internet: false, gemini: true)
                        }
                    }
                    else {
                        let choice = active.provider, socks = active.requiresSOCKS, strict = active.mode.usesExtension
                        try await Commands.background { try RouteChecks.inspect(choice, requireSOCKS: socks, systemRouting: strict) }
                    }
                } catch is CancellationError { return }
                catch {
                    guard !Task.isCancelled, session === active, !busy else { continue }
                    let trace = traceForMonitor(origin, active: active)
                    trace.followUp("会话监护失败，已暂停中继 · \(LaunchTrace.failure(error))", .fail)
                    active.pause(); protected = false; stage = "代理已暂停"; report(error, trace: trace)
                    if active.mode.usesExtension {
                        busy = true
                        for instance in active.launched where !instance.isTerminated { _ = instance.terminate() }
                        await active.stop(trace: trace)
                        if !active.hasChildren { session = nil; mode = .application; stage = "本次接管已停止"; appStatus.removeAll(); geminiWatch = nil }
                        if let message = active.bridgeError { report(LaunchIssue(message), trace: trace) }
                        trace.finish(.failed, "会话监护触发清理", followingCompletion: true)
                        busy = false
                        return
                    }
                    if let evidence = active.claudeReceipt, !evidence.app.isTerminated { _ = evidence.app.terminate(); appStatus[AppTarget.claudeID] = nil }
                    trace.finish(.failed, "代理会话已暂停", followingCompletion: true)
                    if !active.alive { NSApplication.shared.requestUserAttention(.criticalRequest) }
                }
            }
        }
    }

    private func allCoveredAppsStopped(_ active: RoutingSession) async throws -> Bool {
        let targets = active.targets.filter(active.covers)
        let scopes = targets.compactMap { AppProcessScope($0, excluding: active.providers) }
        guard !scopes.isEmpty, scopes.count == targets.count else { return false }
        return try await AppExit.confirmedStopped {
            let states = try await self.processReader.read(scopes)
            return scopes.allSatisfy { states[$0.id]?.stopped == true }
        }
    }

    private func traceForMonitor(_ origin: LaunchTrace?, active: RoutingSession) -> LaunchTrace {
        if let origin, journal.attempts.contains(where: { $0.id == origin.id && $0.state == .completed }) { return origin }
        return journal.begin(nil, provider: active.provider, mode: active.mode, action: "会话监护")
    }

    private static func showConfirmation(_ title: String, _ message: String, _ action: String) -> Bool {
        let alert = NSAlert(); alert.messageText = title; alert.informativeText = message
        alert.addButton(withTitle: action); alert.addButton(withTitle: "取消").keyEquivalent = "\u{1b}"
        return alert.runModal() == .alertFirstButtonReturn
    }

    private static func showRegionConfirmation(_ title: String, _ message: String, _ action: String) -> Bool {
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = title; alert.informativeText = message
        let cancel = alert.addButton(withTitle: "取消")
        alert.addButton(withTitle: action).keyEquivalent = ""
        cancel.keyEquivalent = "\u{1b}"
        alert.window.defaultButtonCell = cancel.cell as? NSButtonCell
        return alert.runModal() == .alertSecondButtonReturn
    }

    private func quit(_ instances: [NSRunningApplication]) async throws {
        for instance in instances { _ = instance.terminate() }
        for _ in 0..<200 {
            if instances.allSatisfy(\.isTerminated) { return }
            try await Task.sleep(nanoseconds: 150_000_000)
        }
        throw LaunchIssue("应用还在运行。请完成保存或退出提示，再点启动。")
    }

    private func launch(_ target: AppTarget, _ active: RoutingSession, trace: LaunchTrace, pacReport: PACReport?, regionCheck: LaunchRegionCheck) async throws {
        guard target.url != nil else { throw LaunchIssue("找不到 \(target.name)。") }
        trace.note("检查原生 App 与登录回跳处理程序", .start)
        guard target.callbackOK else { throw LaunchIssue("\(target.name) 的登录链接当前由另一个应用打开。请用该行菜单的「修复登录回跳」确认默认应用。") }
        let claude = target.id == AppTarget.claudeID
        let gemini = target.id == AppTarget.geminiID
        if gemini { trace.note("Gemini 使用本机回环回跳，规则保留回环 TCP") }
        else if AppTarget.callbacks[target.id] != nil { trace.note("登录回跳处理程序匹配", .pass) }
        let port = active.port(for: target)
        let selected = active.provider
        let loginCheck = claude ? try await ClaudeLoginCheck.inspect(provider: selected, port: port, trace: trace, pacReport: pacReport) : nil
        try Task.checkCancellation()
        let old = target.running.filter { instance in
            if claude { return active.claudeReceipt?.app != instance }
            return !active.launched.contains(instance)
        }
        if !old.isEmpty {
            trace.note("检测到先前的 App 实例，等待用户确认重新打开", .notice)
            let names = Set(old.compactMap(\.localizedName)).sorted().joined(separator: "、")
            guard confirm("重新打开\(names)？", "保存工作后重新打开该 App，让它使用本次启动的代理设置。", "退出并重新打开") else {
                throw LaunchIssue("已保留现有窗口。准备好后点启动，或先手动退出\(names)。")
            }
            try await regionCheck.check(port: port, serviceRegion: loginCheck?.region)
            try await trace.measure("等待旧实例正常退出") { try await quit(old) }
            trace.note("旧实例已退出，复核启动通路")
            try await active.validate(internet: true, gemini: gemini, claude: claude, reuseEndpointCheck: true, trace: trace)
        }
        detail = "正在核对 \(target.name) 本次启动的代理出口地区。"
        try await regionCheck.beforeOpening(port: port, serviceRegion: loginCheck?.region) {
            try await openNativeApp(target, active, port: port, loginCheck: loginCheck, trace: trace)
        }
    }

    private func openNativeApp(_ target: AppTarget, _ active: RoutingSession, port: Int, loginCheck: ClaudeLoginCheck?, trace: LaunchTrace) async throws {
        guard session === active, active.alive, active.verified, protected, active.port(for: target) == port else { throw LaunchIssue("代理已暂停，请重新检查。") }
        guard let url = target.url else { throw LaunchIssue("找不到 \(target.name)。") }
        let claude = target.id == AppTarget.claudeID
        let gemini = target.id == AppTarget.geminiID
        if let instance = target.running.first {
            trace.reachedNativeInstance(existing: true)
            if let loginCheck {
                guard let receipt = active.claudeReceipt, receipt.app == instance else { throw LaunchIssue("Claude 已自行重新打开。请退出该实例，再点启动。") }
                try await confirmClaude(instance, active, cursor: receipt.cursor, bridgeBaseline: receipt.bridgeBaseline, port: port, loginCheck: loginCheck, trace: trace)
                instance.activate(options: []); return
            }
            active.recordLaunch(instance)
            if gemini {
                if appStatus[target.id] == "原生 TCP 已匹配所选代理" { trace.note("当前实例已有原生 TCP 命中记录", .pass) }
                else {
                    if geminiWatch == nil { geminiWatch = (active.geminiConnections, trace) }
                    trace.note("已切换至现有实例，等待 Gemini 自身的 TCP 连接")
                }
            }
            instance.activate(options: []); detail = "已切换到 \(target.name)。"; return
        }
        let settings = NSWorkspace.OpenConfiguration()
        let proxy = "http://127.0.0.1:\(port)"
        var env: [String: String] = [:]
        for key in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"] { env[key] = proxy; env[key.lowercased()] = proxy }
        env["NO_PROXY"] = "localhost,127.0.0.1,::1,[::1]"; env["no_proxy"] = env["NO_PROXY"]
        if gemini && active.hasGeminiDNS {
            RoutingMode.geminiOnly.configureGeminiResolver(&env, inheritedDebug: ProcessInfo.processInfo.environment["GODEBUG"])
            trace.note("已为随 Gemini 启动的 Go 辅助进程配置按进程接管的 DNS 查询")
        }
        settings.environment = env
        if FileManager.default.fileExists(atPath: url.appendingPathComponent("Contents/Frameworks/Electron Framework.framework").path) {
            settings.arguments = ["--proxy-server=\(proxy)", "--disable-quic"]
            trace.note("已配置 Electron 代理参数并关闭 QUIC")
        }
        if claude { settings.createsNewApplicationInstance = true }
        try Task.checkCancellation()
        let cursor = claude ? ClaudeLogCursor() : nil
        let claudeBaseline = active.claudeConnections
        let baseline = active.geminiConnections
        let instance = try await trace.measure("通过 macOS 打开原生 App，传入代理端口 \(port) 与回环例外") {
            try await NSWorkspace.shared.openApplication(at: url, configuration: settings)
        }
        guard !Task.isCancelled, !active.closed, session === active else { _ = instance.terminate(); throw CancellationError() }
        trace.reachedNativeInstance(existing: false)
        active.recordLaunch(instance)
        if let cursor, let loginCheck {
            do { try await confirmClaude(instance, active, cursor: cursor, bridgeBaseline: claudeBaseline, port: port, loginCheck: loginCheck, trace: trace) }
            catch { if !instance.isTerminated { _ = instance.terminate() }; throw error }
        } else if gemini {
            geminiWatch = (baseline, trace)
            trace.note("等待 Gemini 自身的 TCP 连接，可在原生 App 内发起登录")
            appStatus[target.id] = "等待原生连接"
            detail = "Google 授权码兑换服务已回应探针。请在 Gemini 重新点登录，启动台会检测应用自己的连接。"
        } else { detail = "已向 \(target.name) 传入\(provider.name)的代理设置。" }
    }

    private func confirmClaude(_ instance: NSRunningApplication, _ active: RoutingSession, cursor: ClaudeLogCursor, bridgeBaseline: Int, port: Int, loginCheck: ClaudeLoginCheck, trace: LaunchTrace) async throws {
        let receipt = ClaudeReceipt(app: instance, cursor: cursor, bridgeBaseline: bridgeBaseline, login: loginCheck, trace: trace)
        if active.mode.usesExtension {
            active.claudeReceipt = receipt
            stage = "Claude 规则已就绪"; appStatus[AppTarget.claudeID] = "等待原生连接"
            detail = "可在 Claude 中继续登录。" + loginCheck.summary
            trace.note("等待 Claude 自己的连接命中专用规则或所选代理端口")
            try await observeDedicatedClaude(receipt, active)
            guard !instance.isTerminated else { throw LaunchIssue("Claude 已在验证期间退出。") }
            return
        }
        appStatus[AppTarget.claudeID] = nil
        stage = "正在验证 Claude 客户端"; detail = "正在核对 Claude 的代理日志与进程连接。"
        try await trace.measure("核对 Claude 进程的代理日志及到所选端口的连接") { try await ClaudeRoute.verify(instance, port: port, cursor: cursor) }
        try Task.checkCancellation()
        guard active.alive, session === active else { throw LaunchIssue("验证期间代理会话已退出。") }
        active.claudeReceipt = receipt
        showClaudeEvidence(.explicitProxy, receipt, port: port)
    }

    private func observeDedicatedClaude(_ receipt: ClaudeReceipt, _ active: RoutingSession) async throws {
        let pid = receipt.app.processIdentifier, port = active.port
        let path = try await ClaudeRoute.dedicatedEvidence(bridgeMatched: active.claudeConnections > receipt.bridgeBaseline, decision: receipt.cursor.current()) {
            try await Commands.background { ClaudeRoute.ownsConnection(mainPID: pid, port: port) }
        }
        try Task.checkCancellation()
        guard session === active, !active.closed else { throw CancellationError() }
        guard active.alive && active.verified else { throw LaunchIssue("验证期间代理会话已退出。") }
        guard let path, !receipt.app.isTerminated, active.claudeReceipt?.trace.id == receipt.trace.id else { return }
        showClaudeEvidence(path, receipt, port: port)
    }

    private func showClaudeEvidence(_ path: ClaudeRoute.Evidence, _ receipt: ClaudeReceipt, port: Int) {
        let region = receipt.login.region
        let location = region == "JP" ? "日本（JP）" : region
        appStatus[AppTarget.claudeID] = "原生连接已验证 · \(location)"
        stage = "Claude 原生连接已验证"; checked = Date()
        let connection = path == .processRule ? "Claude 的 TCP 连接已命中 ProxyBridge 规则。" : "Claude 进程已连到代理端口 \(port)。"
        detail = connection + receipt.login.summary
        receipt.trace.followUp(connection, .pass)
    }

    func fixCallback(_ app: AppTarget) {
        guard let scheme = AppTarget.callbacks[app.id], let url = app.url else { return }
        if app.callbackOK { detail = "\(scheme):// 已交给 \(app.name)。"; return }
        NSWorkspace.shared.setDefaultApplication(at: url, toOpenURLsWithScheme: scheme) { error in
            DispatchQueue.main.async { self.detail = error?.localizedDescription ?? "已更新 \(app.name) 的登录回跳。" }
        }
    }

    func end(reason: String = "结束会话", onAbort: (() -> Void)? = nil, after: (() -> Void)? = nil) {
        guard !dismissing, exitingAppID == nil else { onAbort?(); return }
        let running: [NSRunningApplication]
        if let session, session.verified, session.mode.usesExtension {
            running = session.targets.filter(session.covers).flatMap(\.running)
        } else {
            running = session?.launched.filter { !$0.isTerminated } ?? []
        }
        if !running.isEmpty {
            let names = Set(running.compactMap(\.localizedName)).sorted().joined(separator: "、")
            guard confirm(reason, "\(names) 正在使用这条线路。保存工作后可正常退出这些应用，再\(reason)。", "退出应用并继续") else { onAbort?(); return }
        }
        let interrupted = operationTrace
        let trace = interrupted ?? session?.activityTrace
        trace?.followUp(interrupted == nil ? "结束本次会话" : "收到取消请求，开始结束会话", .notice)
        operationTrace = nil; continuingSession = nil
        dismissing = true; operationID = UUID(); operation?.cancel(); watchdog?.cancel(); busy = true
        let active = session
        Task {
            defer { dismissing = false }
            do {
                try await quit(running)
                await active?.stop(trace: trace)
                if active?.hasChildren == true { throw LaunchIssue("网络组件正在退出，稍后再试。") }
                session = nil; protected = false; checked = nil; pending = nil; busy = false; hasError = false; appStatus.removeAll(); geminiWatch = nil; checkingClaudeOnly = false
                resetAutomaticMode()
                stage = "待启动"; detail = "会话已结束。点应用可重新连接。"
                interrupted?.finish(.cancelled, "本次操作已取消")
                if let warning = active?.bridgeError { stage = "请检查网络"; report(LaunchIssue(warning), trace: trace) }
                after?()
            } catch {
                trace?.finish(.failed, "结束会话失败 · \(LaunchTrace.failure(error))", followingCompletion: true)
                busy = false; report(error, trace: trace); if let active { monitor(active) }; onAbort?()
            }
        }
    }
}
