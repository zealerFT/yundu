import Foundation

struct ClaudeLoginCheck {
    let region: String
    let page: String
    let browser: String

    var summary: String {
        let exit = region == "JP" ? "日本（JP）" : region
        return "出口\(exit)，Claude API 已回应。\(page)\n\(browser)"
    }

    @MainActor static func inspect(provider: Provider, port: Int, scheme: String = "http", trace: LaunchTrace, pacReport: PACReport? = nil) async throws -> Self {
        let region = try await trace.measure("检查所选出口地区及 Claude API 匿名响应") {
            try await Commands.background { try ClaudeRoute.region(port: port, scheme: scheme) }
        }
        trace.note("出口地区 · \(region)")
        try Task.checkCancellation()
        let page = try await trace.measure("检查 Claude 登录页响应") {
            try await Commands.background {
                let result = Commands.sync("/usr/bin/curl", ["-q", "-s", "--head", "--proxy", "\(scheme)://127.0.0.1:\(port)", "--noproxy", "", "--connect-timeout", "3", "--max-time", "7", "-o", "/dev/null", "-w", "%{http_code}\\n%header{cf-mitigated}\\n%{redirect_url}", "https://claude.ai/login"])
                return try pageResult(result.code, result.output)
            }
        }
        trace.note(page)
        try Task.checkCancellation()
        let report: PACReport
        if let pacReport { report = pacReport }
        else { report = await PACInspector.bounded(AppTarget.claudeID, provider: provider, full: true) }
        let browser = report.browserDetails(AppTarget.claudeID)
        trace.note(browser)
        return Self(region: region, page: page, browser: browser)
    }

    static func pageResult(_ code: Int32, _ result: String) throws -> String {
        let parts = result.components(separatedBy: "\n")
        guard code == 0, let raw = parts.first, let status = Int(raw), (100...599).contains(status) else { return "登录页探测未完成。" }
        if (300..<400).contains(status), parts.count >= 3, let target = URLComponents(string: parts[2]),
           let host = target.host?.lowercased(), ["claude.ai", "claude.com", "www.anthropic.com", "anthropic.com", "www.claude.com"].contains(host),
           target.path.lowercased().split(separator: "/").contains(where: { ["region-unavailable", "unavailable-region", "unsupported-region", "unavailable_country", "unsupported-country", "unavailable-country"].contains(String($0)) }) {
            throw LaunchIssue("Claude 登录页明确将所选线路引向地区限制页面。请核对客户端当前连接的节点。")
        }
        if parts.count >= 2, parts[1].lowercased() == "challenge" { return "登录页要求浏览器完成 Cloudflare 验证。" }
        if (200..<400).contains(status) { return "登录页可达（HTTP \(status)）。" }
        return "登录页探针收到 HTTP \(status)，浏览器交互结果待确认。"
    }
}
