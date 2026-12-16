import AppKit
import CFNetwork
import Combine
import Foundation

enum PACUse: String, CaseIterable {
    case login = "浏览器登录", conditional = "按登录方式选用", service = "原生服务参考", dedicated = "启动台专用通道"
}

struct PACSite: Identifiable {
    let host: String
    let path: String
    let purpose: String
    let use: PACUse
    var id: String { host }
    var url: URL { URL(string: "https://" + host + path)! }

    init(_ host: String, _ path: String, _ purpose: String, _ use: PACUse) {
        self.host = host; self.path = path; self.purpose = purpose; self.use = use
    }

    static func sites(for app: String) -> [Self] {
        let google = Self("accounts.google.com", "/o/oauth2/v2/auth", "Google 账号授权", .login)
        let googleSignIn = Self(google.host, google.path, "选择使用 Google 登录时", .conditional)
        let challenge = Self("challenges.cloudflare.com", "/", "登录页要求人机验证时", .conditional)
        let token = Self("oauth2.googleapis.com", "/token", "授权码兑换与续期", .service)
        switch app {
        case "com.openai.codex":
            return [Self("auth.openai.com", "/oauth/authorize", "使用 ChatGPT 账号授权", .login), googleSignIn, challenge,
                    Self("chatgpt.com", "/backend-api/codex", "ChatGPT 账号的 Codex 服务", .service), Self("api.openai.com", "/v1/responses", "使用 OpenAI API 密钥时", .service)]
        case AppTarget.claudeID:
            return [Self("claude.ai", "/login", "Claude 账号登录", .login), Self("claude.com", "/", "从官网进入登录页时", .conditional), googleSignIn, challenge,
                    Self("api.anthropic.com", "/v1/models", "Claude API", .service), Self("bridge.claudeusercontent.com", "/", "使用 Cowork 或远程工具时", .service)]
        case AppTarget.geminiID:
            return [google, token, Self("gemini.google.com", "/", "Gemini 服务", .service), Self("generativelanguage.googleapis.com", "/", "Gemini 模型 API", .service),
                    Self("dns.google", "/dns-query", "Gemini 专用会话中的加密 DNS", .dedicated)]
        case "com.google.antigravity":
            return [google, Self("antigravity.google", "/oauth-callback", "使用 Google 的网页授权回跳时", .conditional), token,
                    Self("daily-cloudcode-pa.googleapis.com", "/", "个人版代码服务", .service), Self("cloudcode-pa.googleapis.com", "/", "代码服务与客户端功能", .service),
                    Self("businessaicode.googleapis.com", "/", "企业账号的许可与模型目录", .service)]
        default: return []
        }
    }
}

enum PACRoute: String, Codable {
    case selected = "所选 VPN", direct = "直连", other = "其他代理", unknown = "待核对"
    var mismatch: Bool { self == .direct || self == .other }
}

struct PACReport: Codable {
    enum Mode: String, Codable { case active, inactive, unknown }
    let mode: Mode
    let message: String
    var routes: [String: PACRoute] = [:]

    static func unavailable(_ message: String) -> Self { Self(mode: .unknown, message: message) }

    func missingLogin(_ app: String) -> [PACSite] {
        guard mode == .active else { return [] }
        return PACSite.sites(for: app).filter { $0.use == .login && routes[$0.host]?.mismatch == true }
    }

    func shouldPause(_ app: String, strict: Bool) -> Bool { strict && !missingLogin(app).isEmpty }

    func browserDetails(_ app: String) -> String {
        let headline = summary(app)
        guard mode == .active else { return headline }
        let items = PACSite.sites(for: app).filter { $0.use == .conditional && routes[$0.host] != nil && routes[$0.host] != .selected }
        guard !items.isEmpty else { return headline }
        return headline + "。按登录方式核对：" + items.map { "\($0.host)（\(routes[$0.host]!.rawValue)）" }.joined(separator: "、") + "。"
    }

    func summary(_ app: String) -> String {
        guard mode == .active else { return message }
        let missing = missingLogin(app)
        if !missing.isEmpty {
            return missing.map { "\($0.host) 首选\(routes[$0.host]!.rawValue)" }.joined(separator: "、")
        }
        let login = PACSite.sites(for: app).filter { $0.use == .login }
        if !login.isEmpty && login.allSatisfy({ routes[$0.host] == .selected }) { return "浏览器登录域名首选所选 VPN" }
        return "浏览器登录域名的分流结果待核对"
    }

    static func rules(_ sites: [PACSite], for provider: Provider) -> String {
        var seen = Set<String>()
        return sites.filter { $0.use != .dedicated && seen.insert($0.host).inserted }
            .map { provider.profile != nil ? "||\($0.host)^" : $0.host }.joined(separator: "\n")
    }
}

struct PACLoginPause: LocalizedError {
    let app: String
    let report: PACReport
    var errorDescription: String? { "\(report.summary(app))。在「PAC 配置」复制需调整的登录规则，保存后重新检查并启动。" }
}

enum PACInspector {
    static func route(_ value: [String: Any], provider: Provider) -> PACRoute {
        let type = value[kCFProxyTypeKey as String] as? String
        if type == (kCFProxyTypeNone as String) { return .direct }
        guard let type, [kCFProxyTypeHTTP, kCFProxyTypeHTTPS, kCFProxyTypeSOCKS].contains(where: { $0 as String? == type }),
              let host = value[kCFProxyHostNameKey as String] as? String,
              let number = (value[kCFProxyPortNumberKey as String] as? NSNumber)?.intValue, (1...65535).contains(number) else { return .unknown }
        guard ProviderDiscovery.local.contains(host.lowercased()) else { return .other }
        let port = type == (kCFProxyTypeSOCKS as String) ? provider.socks : provider.http
        guard let port else { return provider.profile != nil ? .other : .unknown }
        return port == number ? .selected : .other
    }

    static func inspect(app: String, provider: Provider, full: Bool, settings: [String: Any]?,
                        owns: (Int) -> Bool, load: (URL) -> String?, plans: (URL, [String: Any]) -> [[String: Any]] = systemPlan) -> PACReport {
        guard let settings else { return .unavailable("macOS 的系统代理设置暂不可读。") }
        func enabled(_ value: [String: Any], _ key: String) -> Bool { (value[key] as? NSNumber)?.boolValue == true }
        let automatic = "ProxyAutoConfigEnable", discovery = "ProxyAutoDiscoveryEnable"
        let scopes = settings["__SCOPED__"] as? [String: [String: Any]] ?? [:]
        guard enabled(settings, automatic) else {
            if enabled(settings, discovery) || scopes.values.contains(where: { enabled($0, automatic) || enabled($0, discovery) }) {
                return .unavailable("系统使用自动发现或按网络接口分流，请在实际使用的浏览器或 VPN 中核对。")
            }
            return PACReport(mode: .inactive, message: "系统当前未启用 PAC。使用浏览器扩展或 VPN 内部分流时，可按下方清单核对。")
        }
        guard let address = settings["ProxyAutoConfigURLString"] as? String, let url = URL(string: address),
              url.scheme == "http", ["127.0.0.1", "[::1]", "::1"].contains(url.host), let port = url.port, (1...65535).contains(port),
              url.user == nil, url.password == nil, url.fragment == nil, url.path.hasSuffix(".pac") || url.path == "/pac",
              provider.pac.map({ $0 == port }) ?? true, owns(port) else {
            return .unavailable("系统已启用 PAC，当前脚本的本机来源待确认。可在 VPN 的规则预览里核对下方域名。")
        }
        if scopes.values.contains(where: { enabled($0, discovery) || (enabled($0, automatic) && $0["ProxyAutoConfigURLString"] as? String != address) }) {
            return .unavailable("不同网络接口的 PAC 设置存在差异，请在实际使用的网络中核对。")
        }
        guard let script = load(url), !script.isEmpty else { return .unavailable("所选 VPN 的 PAC 脚本暂不可读。请在客户端确认 PAC 已生效，再重新检查。") }
        var report = PACReport(mode: .active, message: "已读取所选 VPN 当前生效的系统 PAC。")
        for site in PACSite.sites(for: app) where site.use == .login || site.use == .conditional || (full && site.use == .service) {
            guard let first = plans(site.url, settings).first else { report.routes[site.host] = .unknown; continue }
            if first[kCFProxyTypeKey as String] as? String == (kCFProxyTypeAutoConfigurationURL as String) {
                let reference = first[kCFProxyAutoConfigurationURLKey as String]
                let address = (reference as? URL)?.absoluteString ?? (reference as? String)
                guard address == url.absoluteString else { report.routes[site.host] = .unknown; continue }
                var evaluationError: Unmanaged<CFError>?
                let result = CFNetworkCopyProxiesForAutoConfigurationScript(script as CFString, site.url as CFURL, &evaluationError)?.takeRetainedValue() as? [[String: Any]]
                guard evaluationError?.takeRetainedValue() == nil, let preferred = result?.first else { report.routes[site.host] = .unknown; continue }
                report.routes[site.host] = route(preferred, provider: provider)
            } else { report.routes[site.host] = route(first, provider: provider) }
        }
        return report
    }

    static func systemPlan(_ url: URL, _ settings: [String: Any]) -> [[String: Any]] {
        CFNetworkCopyProxiesForURL(url as CFURL, settings as CFDictionary).takeRetainedValue() as? [[String: Any]] ?? []
    }

    static func local(_ app: String, provider: Provider, full: Bool) -> PACReport {
        let settings = CFNetworkCopySystemProxySettings()?.takeRetainedValue() as? [String: Any]
        return inspect(app: app, provider: provider, full: full, settings: settings, owns: { RouteChecks.owned($0, by: provider) }, load: { url in
            let file = Commands.sync("/usr/bin/curl", ["-q", "-fs", "--proto", "=http", "--noproxy", "*", "--max-time", "2", "--max-filesize", "4194304", url.absoluteString])
            return file.code == 0 ? file.output : nil
        })
    }

    static func runHelper() -> Int32 {
        let args = CommandLine.arguments
        guard args.count == 4, !PACSite.sites(for: args[2]).isEmpty,
              let provider = try? JSONDecoder().decode(Provider.self, from: FileHandle.standardInput.readDataToEndOfFile()) else { return 2 }
        let report = local(args[2], provider: provider, full: args[3] == "full")
        guard let data = try? JSONEncoder().encode(report) else { return 1 }
        print(String(decoding: data, as: UTF8.self)); return 0
    }

    @MainActor static func bounded(_ app: String, provider: Provider, full: Bool) async -> PACReport {
        let unknown = PACReport.unavailable("本次 PAC 检查未完成，可以在配置面板重新检查。")
        guard let executable = Bundle.main.executableURL else { return unknown }
        var report: PACReport?
        do {
            let child = try Child(executable, ["--pac-report", app, full ? "full" : "login"]) { line in
                if let decoded = try? JSONDecoder().decode(PACReport.self, from: Data(line.utf8)) { report = decoded }
            }
            defer { child.stop() }
            try child.write(JSONEncoder().encode(provider)); child.closeInput()
            let deadline = ProcessInfo.processInfo.systemUptime + (full ? 12 : 4)
            while !child.outputEnded || child.process.isRunning {
                try Task.checkCancellation()
                if ProcessInfo.processInfo.systemUptime >= deadline { return unknown }
                try await Task.sleep(nanoseconds: 40_000_000)
            }
            return child.process.terminationStatus == 0 ? (report ?? unknown) : unknown
        } catch { return unknown }
    }
}

@MainActor final class PACAdvisor: ObservableObject {
    @Published private(set) var reports: [String: PACReport] = [:]
    @Published var selectedApp = AppTarget.presets[0].id
    @Published private(set) var lastLaunchApp: String?
    @Published private(set) var checking = Set<String>()
    @Published var strict: Bool { didSet { defaults.set(strict, forKey: Self.key) } }
    private static let key = "pauseForConfirmedPACLoginMismatch"
    private let defaults: UserDefaults
    private var tickets: [String: UUID] = [:]

    init(_ defaults: UserDefaults) { self.defaults = defaults; strict = defaults.bool(forKey: Self.key) }

    func reset() { tickets.removeAll(); reports.removeAll(); checking.removeAll(); lastLaunchApp = nil }

    @discardableResult func check(_ id: String, provider: Provider, full: Bool) async -> PACReport {
        if !full { lastLaunchApp = id }
        let ticket = UUID(); tickets[id] = ticket; checking.insert(id)
        let report = await PACInspector.bounded(id, provider: provider, full: full)
        if tickets[id] == ticket {
            if !Task.isCancelled { reports[id] = report }
            checking.remove(id)
        }
        return report
    }
}
