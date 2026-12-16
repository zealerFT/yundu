import AppKit
import Combine
import Foundation

enum AttemptState: String, Codable {
    case running = "进行中", completed = "完成", failed = "失败", cancelled = "已取消", interrupted = "上次运行中断"
}

enum LaunchLevel: String, Codable {
    case info = "记录", start = "开始", pass = "通过", fail = "失败", notice = "提示"
}

struct LaunchEntry: Codable {
    let milliseconds: Int
    let level: LaunchLevel
    let message: String
}

struct LaunchAttempt: Codable, Identifiable {
    let id: UUID
    let started: Date
    let subject: String
    let provider: String
    let mode: String
    let version: String
    let system: String
    var state = AttemptState.running
    var entries = [LaunchEntry]()
    var omitted = 0

    var plainText: String {
        let clock = DateFormatter()
        clock.locale = Locale(identifier: "en_US_POSIX")
        clock.dateFormat = "yyyy-MM-dd HH:mm:ss.SSS ZZZZZ"
        var lines = ["\(launchpadName) \(version) · macOS \(system)", "\(subject) · \(state.rawValue) · #\(id.uuidString.prefix(8))",
                     "\(clock.string(from: started)) · \(provider) · \(mode)", ""]
        for (index, entry) in entries.enumerated() {
            if omitted > 0 && index == LaunchJournal.lineLimit / 2 { lines.append("… 已略去 \(omitted) 条中间记录 …") }
            lines.append(String(format: "+%7.3fs", Double(entry.milliseconds) / 1000) + "  [\(entry.level.rawValue)] \(entry.message)")
        }
        return lines.joined(separator: "\n")
    }

    @MainActor func copy(to board: NSPasteboard = .general) -> Bool {
        board.clearContents()
        return board.setString(plainText, forType: .string)
    }
}

@MainActor
final class LaunchJournal: ObservableObject {
    static let version: String = {
        let release = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "开发版"
        return (Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String).map { "\(release) (\($0))" } ?? release
    }()
    nonisolated static let lineLimit = 160
    static let attemptLimit = 8
    private static let key = "launch-diagnostics-v1"
    private let defaults: UserDefaults
    @Published private(set) var attempts: [LaunchAttempt]

    init(_ defaults: UserDefaults) {
        self.defaults = defaults
        var saved = defaults.data(forKey: Self.key).flatMap { try? JSONDecoder().decode([LaunchAttempt].self, from: $0) } ?? []
        saved = Array(saved.prefix(Self.attemptLimit))
        for index in saved.indices where saved[index].state == .running { saved[index].state = .interrupted }
        attempts = saved
    }

    func begin(_ target: AppTarget?, provider: Provider, mode: RoutingMode, action: String = "启动") -> LaunchTrace {
        let name = target.flatMap { target in AppTarget.presets.first(where: { $0.id == target.id })?.name ?? "自定义 App" }
        let vpn = Provider.builtIns.first(where: { $0.id == provider.id })?.name ?? "自定义 VPN"
        let os = ProcessInfo.processInfo.operatingSystemVersion
        let report = LaunchAttempt(id: UUID(), started: Date(), subject: "\(action)\(name.map { " · " + $0 } ?? "")", provider: vpn,
                                   mode: mode.dedicatedApp.map { "\($0.name) 专用" } ?? (mode == .transparent ? "清单强制接管" : "按应用启动"),
                                   version: Self.version, system: "\(os.majorVersion).\(os.minorVersion).\(os.patchVersion)")
        attempts = [report] + attempts.prefix(Self.attemptLimit - 1)
        let trace = LaunchTrace(journal: self, id: report.id)
        trace.note("收到\(action)请求")
        return trace
    }

    fileprivate func append(id: UUID, entry: LaunchEntry, state: AttemptState? = nil, followUp: Bool = false) {
        guard let index = attempts.firstIndex(where: { $0.id == id }), attempts[index].state == .running || (followUp && attempts[index].state == .completed) else { return }
        var attempt = attempts[index]
        if attempt.entries.count >= Self.lineLimit {
            attempt.entries.remove(at: Self.lineLimit / 2)
            attempt.omitted += 1
        }
        attempt.entries.append(entry)
        if let state { attempt.state = state }
        attempts[index] = attempt
        if let data = try? JSONEncoder().encode(attempts) { defaults.set(data, forKey: Self.key) }
    }
}

@MainActor
final class LaunchTrace {
    static let silent = LaunchTrace(journal: nil, id: UUID())
    private weak var journal: LaunchJournal?
    let id: UUID
    private(set) var reachedNativeApp = false
    private let start = ProcessInfo.processInfo.systemUptime
    fileprivate init(journal: LaunchJournal?, id: UUID) { self.journal = journal; self.id = id }

    private func entry(_ text: String, _ level: LaunchLevel) -> LaunchEntry {
        LaunchEntry(milliseconds: Int((ProcessInfo.processInfo.systemUptime - start) * 1000), level: level, message: text)
    }

    func note(_ text: String, _ level: LaunchLevel = .info) { journal?.append(id: id, entry: entry(text, level)) }

    func followUp(_ text: String, _ level: LaunchLevel = .info) { journal?.append(id: id, entry: entry(text, level), followUp: true) }

    func reachedNativeInstance(existing: Bool) {
        reachedNativeApp = true
        note(existing ? "已找到本次线路下运行的原生 App" : "macOS 已返回新启动的原生 App 实例", .pass)
    }

    func finish(_ state: AttemptState, _ text: String, followingCompletion: Bool = false) {
        let level: LaunchLevel = state == .failed ? .fail : state == .completed ? .pass : .notice
        journal?.append(id: id, entry: entry(text, level), state: state, followUp: followingCompletion)
    }

    func measure<T>(_ label: String, _ work: () async throws -> T) async throws -> T {
        guard journal != nil else { return try await work() }
        let began = ProcessInfo.processInfo.systemUptime
        note(label, .start)
        func duration() -> String { String(format: "%.2f s", ProcessInfo.processInfo.systemUptime - began) }
        do {
            let result = try await work()
            note("\(label)（\(duration())）", .pass)
            return result
        } catch {
            let cancelled = Task.isCancelled || error is CancellationError
            note("\(label)（\(duration())）· \(cancelled ? "已取消" : Self.failure(error))", cancelled ? .notice : .fail)
            throw error
        }
    }

    static func failure(_ error: Error) -> String {
        if let google = error as? GeminiRouteIssue { return "\(google.errorDescription ?? "Google 授权服务探针失败") [\(google.diagnosticCode)]" }
        if let claude = error as? ClaudeProbeIssue { return "\(claude.localizedDescription) [\(claude.code)]" }
        if let issue = error as? LaunchIssue {
            let categories = [("错误 14", "系统未能载入扩展（错误 14）"), ("NEVPNConnectionErrorDomain 14", "系统未能载入扩展（错误 14）"),
                              ("日常网络", "日常网络检查失败"), ("原始 TCP", "TCP 接管挑战失败"), ("原始 UDP", "UDP 接管挑战失败"),
                              ("需要安装 ProxyBridge", "缺少所需版本的 ProxyBridge"), ("处于关闭", "ProxyBridge 扩展已关闭"),
                              ("签名", "网络组件签名校验失败"), ("冲突", "系统代理与所选线路冲突"), ("PAC", "系统 PAC 归属检查失败"),
                              ("SOCKS5", "SOCKS5 端口检查失败"), ("端口", "本地代理端口检查失败"), ("HTTPS", "HTTPS 出口检查失败"),
                              ("回跳", "登录回跳处理程序不匹配"), ("直连", "客户端报告直连"), ("HTTP 403", "服务返回 HTTP 403"),
                              ("尚未观察", "未取得客户端代理连接证据"), ("未登录连通检查", "Claude API 响应不符合预期"),
                              ("连接 Claude 服务失败", "Claude API 无响应"), ("应用还在运行", "等待原生 App 退出超时"),
                              ("地区限制", "登录页指向地区限制页面"), ("未确认", "组件未确认规则或撤回状态"), ("超时", "操作超时"),
                              ("已退出", "组件或应用已退出"), ("已保留现有窗口", "保留现有窗口"), ("找不到", "未找到所需应用或组件")]
            return categories.first { issue.message.contains($0.0) }?.1 ?? "当前步骤未通过"
        }
        let issue = error as NSError
        let known = [NSCocoaErrorDomain, NSURLErrorDomain, NSPOSIXErrorDomain, NSOSStatusErrorDomain]
        return "\(known.contains(issue.domain) ? issue.domain : "系统错误")（\(issue.code)）"
    }
}
