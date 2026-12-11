import AppKit
import Foundation

enum RoutingMode {
    case application, transparent, geminiOnly, claudeOnly

    var usesExtension: Bool { self != .application }

    var dedicatedApp: AppTarget? {
        switch self {
        case .geminiOnly: return .gemini
        case .claudeOnly: return .claude
        case .application, .transparent: return nil
        }
    }

    func requestsSharing(for target: AppTarget?) -> Bool {
        guard self == .application, let target else { return false }
        return target.id == AppTarget.claudeID || target.id == AppTarget.geminiID
    }

    func allows(_ target: AppTarget) -> Bool {
        guard let dedicatedApp else { return true }
        return target.id == dedicatedApp.id
    }

    func configureGeminiResolver(_ environment: inout [String: String], inheritedDebug: String?) {
        guard self == .geminiOnly else { return }
        let options = (inheritedDebug ?? "").split(separator: ",").filter { !$0.hasPrefix("netdns=") }
        environment["GODEBUG"] = (options + ["netdns=go"]).joined(separator: ",")
    }
}

struct GeminiRouteIssue: LocalizedError {
    let result: String
    let explicitProxy: Bool
    var socksRetry = false

    var mayRetry: Bool {
        result.hasPrefix("TIMEOUT") || ["DNS", "DNS PATH", "TRANSPORT", "TLS", "HTTP 502", "HTTP 503", "HTTP 504"].contains(result)
    }

    var diagnosticCode: String {
        EndpointProbeMessages.code(result)
    }

    var errorDescription: String? {
        let reason: String
        switch diagnosticCode {
        case "DNS": reason = "域名解析失败"
        case "DNS PATH": reason = "未收到本次专用 DNS 通道的解析回执"
        case "TIMEOUT DNS": reason = "域名解析超时"
        case "TIMEOUT CONNECT": reason = "建立 TCP 连接超时"
        case "TIMEOUT TLS": reason = "TLS 握手超时"
        case "TIMEOUT RESPONSE": reason = "等待 Google 响应超时"
        case "TIMEOUT": reason = "连接超时"
        case "TLS": reason = "TLS 验证失败"
        case let response where response.hasPrefix("HTTP "):
            reason = "返回 \(response)，响应不符合空请求预期"
        default: reason = "传输失败"
        }
        if explicitProxy { return "通过所选 VPN 端口访问 Google 授权服务时\(reason)。" }
        if socksRetry { return "已用同一条线路的 SOCKS5 重试，Gemini 专用通路仍在访问 Google 授权服务时\(reason)。" }
        return "Gemini 专用通路访问 Google 授权服务时\(reason)。"
    }
}

struct ClaudeProbeIssue: LocalizedError {
    let code: String

    init(_ result: String) {
        code = result == "VPN DNS" ? result : EndpointProbeMessages.code(result)
    }

    var errorDescription: String? {
        let reason: String
        switch code {
        case "DNS", "TIMEOUT DNS": reason = "域名解析失败或超时"
        case "VPN DNS": reason = "通过所选代理查询备用 DNS 失败"
        case "TIMEOUT CONNECT": reason = "TCP 连接超时"
        case "TIMEOUT TLS": reason = "TLS 握手超时"
        case "TIMEOUT RESPONSE": reason = "等待服务应答超时"
        case "TLS": reason = "TLS 验证失败"
        case "TIMEOUT": reason = "探测超时"
        case "HTTP 403": reason = "服务拒绝了本次请求"
        case let status where status.hasPrefix("HTTP "): reason = "收到 \(status)，响应与预期的匿名鉴权错误不符"
        default: reason = "传输失败，请查看最后一个探测阶段"
        }
        return "Claude 专用通路访问 api.anthropic.com 时\(reason)。"
    }
}

struct EndpointProbeMessages {
    var claude = false
    private(set) var failure = "TRANSPORT"

    static func code(_ line: String) -> String {
        if ["DNS", "DNS PATH", "TIMEOUT DNS", "TIMEOUT CONNECT", "TIMEOUT TLS", "TIMEOUT RESPONSE", "TIMEOUT", "TLS"].contains(line) { return line }
        if line.utf8.count == 8, line.range(of: "^HTTP [1-5][0-9]{2}$", options: .regularExpression) != nil { return line }
        return "TRANSPORT"
    }

    private static let steps = ["DNS START": "探针开始 DNS 解析", "DNS OK": "探针已取得 DNS 解析结果",
                                "TCP START": "探针开始 TCP 连接", "TCP OK": "探针 TCP 已连接",
                                "TLS START": "探针开始 TLS 握手", "TLS OK": "探针 TLS 握手通过",
                                "REQUEST SENT": "已发出空请求，等待授权服务响应", "RESPONSE START": "收到授权服务的首个响应字节"]

    mutating func receive(_ line: String) -> String? {
        if line.hasPrefix("PROGRESS ") {
            let step = String(line.dropFirst("PROGRESS ".count))
            if claude {
                switch step {
                case "RETRY DNS", "RETRY TIMEOUT DNS": return "本次域名解析失败（\(step.dropFirst(6))），通过所选代理重查 api.anthropic.com"
                case "VPN DNS OK": return "已取得备用 DNS 结果，按进程规则重试 Claude API"
                case "REQUEST SENT": return "已发出 Claude API 匿名请求，等待响应"
                case "RESPONSE START": return "收到 Claude API 的首个响应字节"
                default: break
                }
            }
            if let text = Self.steps[step] { return text }
            if step.hasPrefix("HTTP "), Self.code(step) == step { return claude ? "Claude API 匿名请求收到 \(step)" : "空请求收到 \(step)" }
        } else if Self.code(line) == line || (claude && line == "VPN DNS") {
            failure = line
        }
        return nil
    }
}

struct ChildMessages {
    private(set) var error: String?
    private(set) var startupWarning: String?
    private(set) var rulesCleared = false
    private(set) var recovered: Bool?

    mutating func receive(_ line: String) {
        if line == "Rules cleared, tunnel stopped." { rulesCleared = true }
        if line.hasPrefix("ERROR:") {
            if line.contains("组件已确认撤回规则。") { rulesCleared = true }
            if line.hasSuffix("日常网络复测通过。") { recovered = true }
            if line.hasSuffix("日常网络尚未恢复，请在系统设置关闭 ProxyBridge。") { recovered = false }
        }
        if line.hasPrefix("warning: The tunnel stopped before it was ready") || line.hasPrefix("warning: The tunnel did not start in 30 seconds") {
            startupWarning = line.contains("(NEVPNConnectionErrorDomain 14)")
                ? "macOS 无法载入 ProxyBridge 网络扩展（错误 14）。请在「\(BridgeRegistration.settingsPath)」确认 ProxyBridge 已启用。"
                : String(line.dropFirst("warning: ".count).prefix(360))
        } else if line == "Redirecting traffic. Press Ctrl+C to stop." {
            startupWarning = nil
        } else if line.hasPrefix("ERROR: The tunnel still does not start"), let startupWarning {
            error = "ProxyBridge 重试后仍未就绪。\(startupWarning)"
        } else if line.hasPrefix("ERROR:") || line.hasPrefix("warning:") {
            error = String(line.prefix(360))
        }
    }
}

@MainActor
final class Child {
    let process = Process()
    private let input = Pipe()
    private var inputClosed = false
    private(set) var messages = ChildMessages()
    var lastError: String? { messages.error }
    private(set) var outputEnded = false

    init(_ url: URL, _ arguments: [String], filter: @escaping (String) -> String? = { $0 }, line: @escaping (String) -> Void) throws {
        let output = Pipe()
        process.executableURL = url
        process.arguments = arguments
        process.standardInput = input
        process.standardOutput = output
        process.standardError = output
        try process.run()
        DispatchQueue.global(qos: .utility).async { [weak self] in
            var buffer = Data()
            let handle = output.fileHandleForReading
            while true {
                let data = handle.availableData
                if data.isEmpty { break }
                buffer.append(data)
                while let end = buffer.firstIndex(of: 10) {
                    let text = String(decoding: buffer[..<end], as: UTF8.self)
                    buffer.removeSubrange(...end)
                    guard let text = filter(text) else { continue }
                    DispatchQueue.main.async { [weak self] in
                        self?.messages.receive(text)
                        line(text)
                    }
                }
                if buffer.count > 8192 { buffer.removeAll() }
            }
            DispatchQueue.main.async { [weak self] in self?.outputEnded = true }
        }
    }

    func write(_ data: Data) throws { try input.fileHandleForWriting.write(contentsOf: data) }
    func closeInput() {
        if !inputClosed { inputClosed = true; try? input.fileHandleForWriting.close() }
    }
    func stop() {
        closeInput()
        if process.isRunning { process.terminate() }
    }
}

@MainActor
final class RoutingSession {
    let provider: Provider
    let targets: [AppTarget]
    private(set) var mode: RoutingMode
    let providers: [Provider]
    private(set) var launched: [NSRunningApplication] = []
    private var wire: Child?
    private var engine: Child?
    private var geminiPeer: RoutingSession?
    private weak var bridgeOwner: RoutingSession?
    private var probe: URL { bridgeOwner == nil ? Engine.probe : Engine.geminiProbe }
    private var witness = 0
    private var secret = ""
    private(set) var port = 0
    private(set) var udp = false
    private var socksBackup = false
    private var socksSelected = false
    private var dnsAnswers = 0
    private var dnsFailures = 0
    private var dnsQueries = 0
    var requiresSOCKS: Bool { udp || socksBackup || geminiPeer?.requiresSOCKS == true }
    private(set) var verified = false
    private(set) var geminiConnections = 0
    private(set) var claudeConnections = 0
    var claudeReceipt: ClaudeReceipt?
    var activityTrace: LaunchTrace?
    private var ordinaryReady = false
    private var acknowledged = false
    private var redirecting = false
    private(set) var closed = false
    private var paused = false
    private var coveredIDs = Set<String>()
    var alive: Bool {
        let bridgeReady = mode == .application || (bridgeOwner?.engine ?? engine)?.process.isRunning == true
        return !closed && wire?.process.isRunning == true && bridgeReady && (geminiPeer == nil || geminiPeer?.wire?.process.isRunning == true)
    }
    var hasChildren: Bool { wire?.process.isRunning == true || engine?.process.isRunning == true || geminiPeer?.hasChildren == true }
    var bridgeError: String? { engine?.lastError }

    init(_ provider: Provider, _ targets: [AppTarget], mode: RoutingMode = .application, providers: [Provider] = Provider.builtIns) {
        self.provider = provider
        self.targets = targets.filter(mode.allows)
        self.mode = mode
        self.providers = providers
    }

    func recordLaunch(_ application: NSRunningApplication) {
        launched.removeAll { $0.isTerminated }
        if !launched.contains(application) { launched.append(application) }
    }

    func port(for target: AppTarget) -> Int {
        if target.id == AppTarget.geminiID, let geminiPeer { return geminiPeer.port }
        if target.id == AppTarget.claudeID, mode == .application { return provider.http ?? port }
        return port
    }

    var hasGeminiDNS: Bool { mode == .geminiOnly || geminiPeer != nil }

    func covers(_ target: AppTarget) -> Bool { !mode.usesExtension || coveredIDs.contains(target.id) }

    func wait(_ seconds: Double, child: Child, until condition: () -> Bool) async throws {
        let deadline = ProcessInfo.processInfo.systemUptime + seconds
        while true {
            try Task.checkCancellation()
            guard !closed else { throw CancellationError() }
            if let error = child.lastError { throw LaunchIssue(error) }
            if child.process.isRunning && condition() { return }
            if !child.process.isRunning && child.outputEnded { throw LaunchIssue(child.messages.startupWarning ?? "连接组件已退出，请重新连接。") }
            guard ProcessInfo.processInfo.systemUptime < deadline else { throw LaunchIssue(child.messages.startupWarning ?? "等待连接组件超时。请检查当前连接状态后重试。") }
            try await Task.sleep(nanoseconds: 120_000_000)
        }
    }

    func start(trace: LaunchTrace? = nil, update: @escaping (String) -> Void) async throws {
        let trace = trace ?? .silent
        if let dedicated = mode.dedicatedApp {
            guard targets.count == 1, targets[0].url != nil else { throw LaunchIssue("请将已安装的 \(dedicated.name) 添加到应用清单。") }
        }
        if mode.usesExtension { try await verifyBridge(trace) }
        try await startRelay(trace)
        if mode.usesExtension { try await startBridge(trace, update: update) }
    }

    private func verifyBridge(_ trace: LaunchTrace) async throws {
        let selected = provider
        try await trace.measure("核验 ProxyBridge 4.1.3 签名与系统代理兼容性") {
            try await Commands.background { try Engine.verify(); try RouteChecks.inspect(selected, systemRouting: true) }
        }
    }

    func enableSharing(trace: LaunchTrace, update: @escaping (String) -> Void) async throws {
        guard mode == .application, verified, alive else { throw LaunchIssue("原有代理会话需要重新验证。") }
        try await verifyBridge(trace)
        try Task.checkCancellation()
        mode = .transparent
        do {
            try await startBridge(trace, update: update)
            try await validate(internet: false, trace: trace)
        } catch {
            await closeComponents(keepPrimary: true)
            if !closed, engine?.process.isRunning != true, geminiPeer?.hasChildren != true,
               !redirecting || engine?.messages.rulesCleared == true {
                engine = nil; geminiPeer = nil; udp = false; ordinaryReady = false; acknowledged = false; redirecting = false
                mode = .application
                let selected = provider
                let owned: Void? = try? await Commands.background { try RouteChecks.inspect(selected, systemRouting: false) }
                verified = owned != nil && alive
                if verified { trace.note("已保留原会话的中继和正在运行的应用", .notice) }
            } else { verified = false }
            throw error
        }
    }

    private func startRelay(_ trace: LaunchTrace) async throws {
        try Task.checkCancellation()
        guard !closed else { throw CancellationError() }
        let selected = provider
        let ownedSOCKS = mode == .geminiOnly ? try await Commands.background { RouteChecks.owned(selected.socks, by: selected) } : false
        if mode == .geminiOnly && selected.http == nil && !ownedSOCKS { throw LaunchIssue("无法确认所选 VPN 的 SOCKS5 端口。") }
        socksBackup = ownedSOCKS && selected.http != nil
        if mode == .geminiOnly {
            if selected.http == nil { trace.note("主通路使用所选 VPN 的 SOCKS5 端口") }
            else { trace.note(socksBackup ? "主通路使用 HTTP，同一 VPN 的备用 SOCKS5 端口归属已确认" : "主通路使用 HTTP，未识别到可用的同线路备用 SOCKS5 端口") }
        }
        try Task.checkCancellation()
        trace.note("启动本机回环中继", .start)
        let relay = try Child(Engine.wire, selected.relayArguments(mode: mode, ownedSOCKS: ownedSOCKS)) { [weak self] line in
            if line == "GEMINI DNS QUERY" { self?.dnsQueries += 1; return }
            if line == "GEMINI DNS OK" { self?.dnsAnswers += 1; return }
            if line == "GEMINI DNS FAILED" { self?.dnsFailures += 1; return }
            if line == "GEMINI SOCKS READY" { self?.socksSelected = true; return }
            let fields = line.split(separator: " ")
            guard let self, fields.count == 4, fields[0] == "READY", let port = Int(fields[1]), let witness = Int(fields[2]), fields[3].count == 60 else { return }
            self.port = port
            self.witness = witness
            self.secret = String(fields[3])
        }
        wire = relay
        try await trace.measure("等待本机回环中继就绪") { try await wait(5, child: relay) { port > 0 } }
    }

    private func startBridge(_ trace: LaunchTrace, update: @escaping (String) -> Void) async throws {
        let selected = provider
        let relayPort = String(port)
        if mode == .geminiOnly {
            try await trace.measure("显式代理预检 · oauth2.googleapis.com/token（空请求）") {
                try await checkTokenService(Engine.wire, port: relayPort, trace: trace)
            }
        } else {
            udp = try await trace.measure("检查 UDP 转发能力") {
                try await Commands.background { RouteChecks.owned(selected.socks, by: selected) && Commands.sync(Engine.wire.path, ["udp-check", relayPort]).code == 0 }
            }
            trace.note(udp ? "UDP 往返探测通过" : "本次规则阻断 UDP")
        }
        try Task.checkCancellation()
        guard !closed else { throw CancellationError() }
        let installedTargets = targets.filter { $0.url != nil }
        var primaryTargets = installedTargets
        var geminiPlan: RoutePlan?
        if mode == .transparent, let gemini = targets.first(where: { $0.id == AppTarget.geminiID && $0.url != nil }) {
            let peer = RoutingSession(provider, [gemini], mode: .geminiOnly, providers: providers)
            peer.bridgeOwner = self; geminiPeer = peer
            try await peer.startRelay(trace)
            primaryTargets.removeAll { $0.id == gemini.id }
            geminiPlan = try RoutePlan(provider: provider, apps: [gemini], port: peer.port, geminiDNS: true, providers: providers,
                                       probe: Engine.geminiProbe, probeID: "local.proxylaunchpad.gemini-probe")
        }
        let plan = try RoutePlan(provider: provider, apps: primaryTargets, port: port, udp: udp, geminiDNS: mode == .geminiOnly, providers: providers)
        if hasGeminiDNS { trace.note("Gemini 的 Google 登录域名由所选 VPN 转发到 Google 加密 DNS，其余 Gemini UDP 流量阻断") }
        let data = try plan.json(gemini: geminiPlan)
        let ruleCount = plan.ruleCount + (geminiPlan?.ruleCount ?? 0)
        let expected = "Profile \"\(plan.name)\": \(plan.proxyCount + (geminiPlan?.proxyCount ?? 0)) proxies, \(ruleCount) rules applied"
        update("正在记录日常网络，随后启用应用规则。")
        trace.note("网络监护开始检查日常网络基线，准备提交 \(ruleCount) 条临时规则", .start)
        guard let executable = Bundle.main.executableURL else { throw LaunchIssue("找不到网络监护程序。") }
        let bridge = try Child(executable, ["--bridge-supervisor"]) { [weak self] line in
            guard let self, !self.closed else { return }
            if line == expected { self.acknowledged = true; trace.note("ProxyBridge 已确认应用规则数量", .pass) }
            if line == "Redirecting traffic. Press Ctrl+C to stop." { self.redirecting = true; trace.note("ProxyBridge 已开始转发", .pass) }
            if line == "GUARD HEALTHY" { self.ordinaryReady = true; trace.note("开启转发后，日常网络基线复测通过", .pass) }
            if line == "GEMINI PROXY" { self.geminiConnections += 1 }
            if line == "CLAUDE PROXY" { self.claudeConnections += 1 }
            if line.hasPrefix("warning: The tunnel ") { trace.note(line.contains("(NEVPNConnectionErrorDomain 14)") ? "隧道未就绪 · macOS 无法载入扩展（错误 14）" : "ProxyBridge 报告隧道尚未就绪", .notice) }
            if line.hasPrefix("Removing the saved network configuration") { trace.note("ProxyBridge 正在重建自身配置并重试", .notice); update("ProxyBridge 正在重建自己的隧道配置并重试一次。") }
            if line.contains("waiting for your approval") { trace.note("正在等待系统扩展授权", .notice); update("请在「系统设置 → 通用 → 登录项与扩展 → 网络扩展」允许 ProxyBridge。") }
            if line.hasPrefix("Network configuration:") { trace.note("macOS 请求添加网络配置", .notice); update("请允许 macOS 添加 ProxyBridge 的网络配置。") }
        }
        engine = bridge
        try bridge.write(data + Data([10]))
        try await trace.measure("等待扩展转发与日常网络监护就绪") { try await wait(150, child: bridge) { redirecting && ordinaryReady } }
        guard acknowledged && bridge.lastError == nil else { throw LaunchIssue("网络扩展未确认全部应用规则，请检查组件版本与授权。") }
        coveredIDs = Set(installedTargets.map(\.id))
    }

    func pause() {
        if !paused { try? wire?.write(Data("PAUSE\n".utf8)); paused = true }
        geminiPeer?.pause()
    }

    static func verifyGeminiRoute(usingBackup: Bool, canSwitch: Bool, primaryIsSOCKS: Bool = false, trace: LaunchTrace? = nil,
                                  probe: (Bool) async throws -> Void, switchRoute: () async throws -> Void) async throws {
        let trace = trace ?? .silent
        let endpoint = "进程规则探测 · oauth2.googleapis.com/token"
        let firstRoute = usingBackup || primaryIsSOCKS ? "SOCKS5 优先" : "HTTP 优先"
        do {
            try await trace.measure("\(endpoint)（第 1 次，\(firstRoute)）") { try await probe(usingBackup) }
        } catch let issue as GeminiRouteIssue where !issue.explicitProxy && issue.mayRetry && canSwitch && !usingBackup {
            try Task.checkCancellation()
            trace.note("首测失败，使用同一 VPN 的备用 SOCKS5 再测一次", .notice)
            try await trace.measure("切换至备用 SOCKS5 并等待中继确认") { try await switchRoute() }
            try Task.checkCancellation()
            try await trace.measure("\(endpoint)（第 2 次，SOCKS5）") { try await probe(true) }
        }
    }

    func validate(internet: Bool, gemini: Bool = false, claude: Bool = false, reuseEndpointCheck: Bool = false,
                  trace: LaunchTrace? = nil, update: ((String) -> Void)? = nil) async throws {
        let trace = trace ?? .silent
        guard alive, mode == .application || (bridgeOwner?.acknowledged ?? acknowledged) else { throw LaunchIssue(engine?.lastError ?? "代理组件已中断。请结束会话后重新连接。") }
        let selected = provider, witnessPort = String(witness), challenge = Data(secret.utf8)
        let probePath = probe.path
        let checkSOCKS = requiresSOCKS, checkUDP = udp
        let strict = mode.usesExtension
        do {
            try await trace.measure("复核代理监听端口及线路归属") {
                try await Commands.background { try RouteChecks.inspect(selected, requireSOCKS: checkSOCKS, systemRouting: strict) }
            }
        } catch { if !Task.isCancelled { (bridgeOwner ?? self).verified = false }; throw error }
        try Task.checkCancellation()
        guard alive else { throw CancellationError() }
        if paused { try wire?.write(Data("RESUME\n".utf8)); paused = false; trace.note("恢复本机会话中继") }
        if let peer = geminiPeer, peer.paused { try peer.wire?.write(Data("RESUME\n".utf8)); peer.paused = false }
        if gemini, let geminiPeer {
            try await geminiPeer.validate(internet: internet, gemini: true, trace: trace, update: update)
            verified = true
            return
        }
        let relayPort = port, checkGemini = mode == .geminiOnly || gemini
        if strict {
            try await trace.measure("原始 TCP 接管挑战") {
                guard try await Commands.background({ Commands.sync(probePath, ["probe", witnessPort], input: challenge).code == 0 }) else {
                    verified = false
                    throw LaunchIssue("原始 TCP 未通过所选代理规则。请检查 ProxyBridge 的启用状态，再重试。")
                }
            }
            if checkUDP {
                try await trace.measure("原始 UDP 接管挑战") {
                    guard try await Commands.background({ Commands.sync(probePath, ["probe-udp", witnessPort], input: challenge).code == 0 }) else {
                        verified = false
                        throw LaunchIssue("原始 UDP 未通过所选代理规则。请检查 ProxyBridge 的启用状态，再重试。")
                    }
                }
            }
            if internet && (mode == .claudeOnly || claude) {
                try await trace.measure("Claude 专用通路 HTTPS 验证 · api.anthropic.com/v1/models") {
                    try await checkClaudeService(Engine.probe, relayPort: relayPort, trace: trace)
                }
            } else if internet && !checkGemini && verified && reuseEndpointCheck {
                try await trace.measure("共享中继 HTTPS 出口验证") { try await Commands.background { try RouteChecks.https(port: relayPort) } }
            } else if internet && !checkGemini {
                try await trace.measure("透明通路 HTTPS 验证") {
                    guard try await Commands.background({ Commands.sync(probePath, ["https"]).code == 0 }) else { throw LaunchIssue("透明通路的 HTTPS 验证失败。请检查节点或 DNS 后重试。") }
                }
            }
        } else if internet {
            try await trace.measure("本机中继 HTTPS 验证") { try await Commands.background { try RouteChecks.https(port: relayPort) } }
        }
        if strict && internet && checkGemini {
            if bridgeOwner != nil {
                try await trace.measure("Gemini 显式代理预检 · oauth2.googleapis.com/token（空请求）") {
                    try await checkTokenService(Engine.wire, port: String(port), trace: trace)
                }
            }
            try await Self.verifyGeminiRoute(usingBackup: socksSelected, canSwitch: socksBackup, primaryIsSOCKS: selected.http == nil, trace: trace) { backup in
                let baseline = dnsAnswers, errorsBefore = dnsFailures, queriesBefore = dnsQueries
                let scopedDNS = mode == .geminiOnly
                if scopedDNS { trace.note("通过本次进程规则向所选 VPN 请求解析 oauth2.googleapis.com") }
                defer {
                    if scopedDNS && dnsAnswers > baseline { trace.note("所选 VPN 已返回 Google 授权域名的加密 DNS 结果", .pass) }
                    else if dnsFailures > errorsBefore { trace.note("所选 VPN 通往 Google 加密 DNS 的查询失败", .fail) }
                    else if scopedDNS { trace.note(dnsQueries > queriesBefore ? "中继收到了授权域名查询，等待有效 DNS 应答超时" : "本机中继未观察到授权域名的 DNS 查询", .notice) }
                }
                try await checkTokenService(probe, scopedDNS: scopedDNS, backup: backup, trace: trace)
                if scopedDNS, let wire, dnsAnswers == baseline {
                    do { try await wait(1, child: wire) { dnsAnswers > baseline } }
                    catch is CancellationError { throw CancellationError() }
                    catch { throw GeminiRouteIssue(result: "DNS PATH", explicitProxy: false, socksRetry: backup) }
                }
            } switchRoute: {
                guard alive, let wire else { throw CancellationError() }
                try await Commands.background { try RouteChecks.inspect(selected, requireSOCKS: true, systemRouting: true) }
                try Task.checkCancellation()
                update?("正在通过同一 VPN 的 SOCKS5 端口重试 Gemini 专用通路。")
                try wire.write(Data("GEMINI SOCKS\n".utf8))
                trace.note("已向中继发送 SOCKS5 切换指令")
                try await wait(3, child: wire) { socksSelected }
            }
        }
        try Task.checkCancellation()
        guard alive else { throw LaunchIssue("验证期间连接组件已退出。") }
        verified = true
    }

    func checkTokenService(_ executable: URL, port: String? = nil, scopedDNS: Bool = false, backup: Bool = false, trace: LaunchTrace) async throws {
        let arguments = scopedDNS ? ["gemini-routed-endpoint-trace", String(witness)] : (["gemini-endpoint-trace"] + [port].compactMap { $0 })
        try await runEndpointProbe(executable, arguments: arguments, input: scopedDNS ? Data(secret.utf8) : nil,
                                   timeout: port == nil ? 18 : 11, trace: trace) { GeminiRouteIssue(result: $0, explicitProxy: port != nil, socksRetry: backup) }
    }

    func checkClaudeService(_ executable: URL, relayPort: Int, trace: LaunchTrace) async throws {
        try await runEndpointProbe(executable, arguments: ["claude-routed-https", String(relayPort)], timeout: 25,
                                   claude: true, trace: trace, failure: ClaudeProbeIssue.init)
    }

    private func runEndpointProbe(_ executable: URL, arguments: [String], input: Data? = nil, timeout: Double,
                                  claude: Bool = false, trace: LaunchTrace, failure: (String) -> Error) async throws {
        var messages = EndpointProbeMessages(claude: claude)
        let child = try Child(executable, arguments) { line in
            if let step = messages.receive(line) { trace.note(step) }
        }
        defer { child.stop() }
        if let input { try child.write(input) }
        child.closeInput()
        let deadline = ProcessInfo.processInfo.systemUptime + timeout
        while !child.outputEnded || child.process.isRunning {
            try Task.checkCancellation()
            guard !closed else { throw CancellationError() }
            guard ProcessInfo.processInfo.systemUptime < deadline else { throw failure("TIMEOUT") }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        try Task.checkCancellation()
        guard child.process.terminationStatus == 0 else { throw failure(messages.failure) }
    }

    private func closeComponents(keepPrimary: Bool) async {
        engine?.closeInput()
        if !keepPrimary { wire?.closeInput() }
        geminiPeer?.wire?.closeInput()
        let deadline = ProcessInfo.processInfo.systemUptime + 22
        while (engine?.process.isRunning == true || engine?.outputEnded == false || geminiPeer?.hasChildren == true ||
               (!keepPrimary && wire?.process.isRunning == true)) && ProcessInfo.processInfo.systemUptime < deadline {
            await Task.detached { try? await Task.sleep(nanoseconds: 100_000_000) }.value
        }
    }

    func stop(trace: LaunchTrace? = nil) async {
        trace?.followUp("开始清理会话并请求退出本次启动的网络组件", .start)
        closed = true
        pause()
        await closeComponents(keepPrimary: false)
        if let engine {
            if engine.messages.rulesCleared { trace?.followUp("ProxyBridge 已确认撤回规则", .pass) }
            else { trace?.followUp(redirecting ? "未收到 ProxyBridge 撤回规则的确认" : "ProxyBridge 未报告开始转发", .notice) }
            if let recovered = engine.messages.recovered { trace?.followUp(recovered ? "停止后日常网络复测通过" : "停止后日常网络复测仍失败", recovered ? .pass : .fail) }
            if let error = engine.lastError { trace?.followUp("组件报告 · \(LaunchTrace.failure(LaunchIssue(error)))", .notice) }
        }
        trace?.followUp(hasChildren ? "网络组件仍在退出" : "本次会话的网络组件已退出", hasChildren ? .notice : .pass)
    }
}
