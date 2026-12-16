import Foundation

enum ExitRegion {
    private static let traceURL = "https://www.cloudflare.com/cdn-cgi/trace"
    private static let regions = Set(Locale.Region.isoRegions.map(\.identifier))

    static func code(from trace: String) -> String? {
        let locations = trace.split(whereSeparator: \.isNewline).filter { $0.hasPrefix("loc=") }
        guard locations.count == 1, let line = locations.first else { return nil }
        let raw = line.dropFirst(4).trimmingCharacters(in: .whitespaces)
        guard raw.utf8.count == 2, raw.allSatisfy({ $0.isASCII && $0.isLetter }) else { return nil }
        let value = raw.uppercased()
        return regions.contains(value) && !["XX", "ZZ"].contains(value) ? value : nil
    }

    static func warningLocation(for code: String?) -> String? {
        switch code?.uppercased() {
        case "HK": return "中国香港（HK）"
        case "MO": return "中国澳门（MO）"
        default: return nil
        }
    }

    static func label(_ code: String) -> String {
        if let location = warningLocation(for: code) { return location }
        return Locale(identifier: "zh_Hans").localizedString(forRegionCode: code).map { "\($0)（\(code)）" } ?? code
    }

    static func needsConfirmation(_ code: String, provider: Provider) -> Bool {
        warningLocation(for: code) != nil || provider.profile?.confirmEveryLaunch == true
    }

    static func query(port: Int, scheme: String, run: ([String]) -> (code: Int32, output: String) = { Commands.sync("/usr/bin/curl", $0) }) -> String? {
        guard (1...65535).contains(port), ["http", "socks5h"].contains(scheme) else { return nil }
        let result = run([
            "-q", "-fs", "--max-time", "5", "--connect-timeout", "3", "--max-filesize", "8192",
            "--proxy", "\(scheme)://127.0.0.1:\(port)", "--noproxy", "", "-w", "\n%{http_code}", traceURL
        ])
        guard result.code == 0, result.output.hasSuffix("\n200") else { return nil }
        return code(from: String(result.output.dropLast(4)))
    }

    static func detect(port: Int, scheme: String) async throws -> String? {
        try await Commands.background { query(port: port, scheme: scheme) }
    }
}

@MainActor
final class LaunchRegionCheck {
    private let target: AppTarget
    private let provider: Provider
    private let trace: LaunchTrace
    private let confirm: (String, String, String) -> Bool
    private let detect: (Int, String) async throws -> String?
    private var approved: String?

    init(_ target: AppTarget, provider: Provider, trace: LaunchTrace, detect: @escaping (Int, String) async throws -> String? = ExitRegion.detect,
         confirm: @escaping (String, String, String) -> Bool) {
        self.target = target
        self.provider = provider
        self.trace = trace
        self.detect = detect
        self.confirm = confirm
    }

    func beforeOpening(port: Int, serviceRegion: String?, open: () async throws -> Void) async throws {
        try await check(port: port, serviceRegion: serviceRegion)
        try Task.checkCancellation()
        try await open()
    }

    func check(port: Int, scheme: String = "http", serviceRegion: String? = nil) async throws {
        while true {
            try Task.checkCancellation()
            trace.note("识别代理出口地区", .start)
            let result = try await detect(port, scheme)
            try Task.checkCancellation()
            guard let code = result else {
                trace.note("无法确认代理出口地区，已暂停启动", .notice)
                guard confirm("无法确认代理出口地区", "尚未打开 \(target.name)。请核对代理线路后重新检测。", "重新检测") else {
                    trace.note("用户取消地区复查", .notice)
                    throw CancellationError()
                }
                continue
            }
            trace.note("代理出口地区 · \(code)")
            if let serviceRegion, ExitRegion.warningLocation(for: serviceRegion) != nil, serviceRegion != code {
                trace.note("服务与代理出口地区不一致，已阻止启动", .notice)
                throw LaunchIssue("服务检测到\(ExitRegion.label(serviceRegion))，与代理出口\(ExitRegion.label(code))不一致。请核对线路后重新启动。")
            }
            if let approved {
                guard approved == code else {
                    trace.note("确认后出口地区已变化，已阻止启动", .notice)
                    throw LaunchIssue("确认后代理出口从\(ExitRegion.label(approved))变为\(ExitRegion.label(code))。请核对线路后重新启动。")
                }
                trace.note("已复核本次确认的代理出口地区", .pass)
                return
            }
            guard ExitRegion.needsConfirmation(code, provider: provider) else { return }
            let warning = ExitRegion.warningLocation(for: code)
            let title = warning.map { "当前代理出口为\($0)" } ?? "请核对当前代理节点"
            let message = warning != nil
                ? "\(target.name) 可能根据网络地区限制登录或使用。若这不是你要用的线路，请取消启动，切换节点后重试。"
                : "实测出口：\(ExitRegion.label(code))。云渡无法读取当前节点名称，请确认你没有误选中国香港或中国澳门线路。"
            trace.note(warning == nil ? "无法读取所选节点名称，等待用户核对" : "检测到港澳出口，等待本次启动确认", .notice)
            let action = warning == nil ? "确认启动 \(target.name)" : "仍要启动 \(target.name)"
            guard confirm(title, message, action) else {
                trace.note("用户取消本次线路启动", .notice)
                throw CancellationError()
            }
            try Task.checkCancellation()
            approved = code
            trace.note("用户已确认本次线路，正在复核出口地区", .notice)
        }
    }
}
