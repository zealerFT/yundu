import AppKit
import Darwin
import Foundation

struct ClaudeLogCursor {
    private let file: URL
    private let fileNumber: UInt64?
    private let offset: UInt64

    init(file: URL = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Logs/Claude/main.log")) {
        self.file = file
        let attributes = try? FileManager.default.attributesOfItem(atPath: file.path)
        fileNumber = (attributes?[.systemFileNumber] as? NSNumber)?.uint64Value
        offset = (attributes?[.size] as? NSNumber)?.uint64Value ?? 0
    }

    enum Decision { case proxied, direct }

    static func decision(in text: String) -> Decision? {
        for line in text.split(separator: "\n").reversed() {
            guard line.contains("[bootPreconnect] proxy for https://claude.ai resolved in ") else { continue }
            if line.hasSuffix("(proxied)") { return .proxied }
            if line.hasSuffix("(direct)") { return .direct }
        }
        return nil
    }

    func current() -> Decision? {
        guard let attributes = try? FileManager.default.attributesOfItem(atPath: file.path), attributes[.type] as? FileAttributeType == .typeRegular,
              let handle = try? FileHandle(forReadingFrom: file) else { return nil }
        defer { try? handle.close() }
        let end = (try? handle.seekToEnd()) ?? 0
        let same = fileNumber == (attributes[.systemFileNumber] as? NSNumber)?.uint64Value && end >= offset
        let start = max(same ? offset : 0, end > 262_144 ? end - 262_144 : 0)
        try? handle.seek(toOffset: start)
        guard let data = try? handle.read(upToCount: 262_144) else { return nil }
        return Self.decision(in: String(decoding: data, as: UTF8.self))
    }
}

struct ClaudeReceipt {
    let app: NSRunningApplication
    let cursor: ClaudeLogCursor
    let bridgeBaseline: Int
    let login: ClaudeLoginCheck
    let trace: LaunchTrace
}

enum ClaudeRoute {
    enum Evidence { case processRule, explicitProxy }

    static func dedicatedEvidence(bridgeMatched: Bool, decision: ClaudeLogCursor.Decision?,
                                  ownsRelay: () async throws -> Bool) async rethrows -> Evidence? {
        if bridgeMatched { return .processRule }
        guard decision == .proxied, try await ownsRelay() else { return nil }
        return .explicitProxy
    }

    static func region(port: Int, scheme: String = "http") throws -> String {
        let flags = ["-q", "-s", "--max-time", "7", "--connect-timeout", "3", "--max-filesize", "8192", "--proxy", "\(scheme)://127.0.0.1:\(port)", "--noproxy", ""]
        let trace = Commands.sync("/usr/bin/curl", flags + ["https://claude.ai/cdn-cgi/trace"])
        let api = Commands.sync("/usr/bin/curl", flags + ["-w", "\n%{http_code}", "https://api.anthropic.com/v1/models"])
        guard api.code == 0, let boundary = api.output.lastIndex(of: "\n") else { throw LaunchIssue("所选线路连接 Claude 服务失败。") }
        let status = api.output[api.output.index(after: boundary)...]
        let body = String(api.output[..<boundary])
        guard status == "401", let object = try? JSONSerialization.jsonObject(with: Data(body.utf8)) as? [String: Any],
              (object["error"] as? [String: Any])?["type"] as? String == "authentication_error" else {
            if status == "403" { throw LaunchIssue("Claude API 拒绝了所选线路（HTTP 403）。请在 VPN 客户端检查出口后重试。") }
            throw LaunchIssue("Claude API 的未登录连通检查返回 HTTP \(status)。")
        }
        if trace.code == 0, let loc = trace.output.split(separator: "\n").first(where: { $0.hasPrefix("loc=") })?.dropFirst(4),
           loc.count == 2, loc.utf8.allSatisfy({ (65...90).contains($0) }) { return String(loc) }
        return "地区待识别"
    }

    static func ownsConnection(mainPID: pid_t, port: Int) -> Bool {
        let value = Commands.sync("/usr/sbin/lsof", ["-nP", "-a", "-i4TCP:\(port)", "-sTCP:ESTABLISHED", "-Fpn"])
        var candidate: pid_t?
        for line in value.output.split(separator: "\n") {
            if line.first == "p" { candidate = Int32(line.dropFirst()); continue }
            guard line.first == "n", line.hasSuffix("->127.0.0.1:\(port)"), var current = candidate else { continue }
            for _ in 0..<16 where current > 1 {
                if current == mainPID { return true }
                var info = proc_bsdinfo()
                let size = Int32(MemoryLayout<proc_bsdinfo>.size)
                guard proc_pidinfo(current, PROC_PIDTBSDINFO, 0, &info, size) == size, info.pbi_ppid < UInt32(Int32.max) else { break }
                current = Int32(info.pbi_ppid)
            }
        }
        return false
    }

    static func verify(_ app: NSRunningApplication, port: Int, cursor: ClaudeLogCursor) async throws {
        let pid = app.processIdentifier
        var connected = false
        for _ in 0..<24 {
            try Task.checkCancellation()
            guard !app.isTerminated else { throw LaunchIssue("Claude 已在验证期间退出。") }
            let decision = cursor.current()
            if decision == .direct { throw LaunchIssue("Claude 自报直连。请重新通过启动台打开 Claude。") }
            if !connected { connected = try await Commands.background { ownsConnection(mainPID: pid, port: port) } }
            if connected && decision == .proxied { return }
            try await Task.sleep(nanoseconds: 400_000_000)
        }
        throw LaunchIssue("尚未观察到这次 Claude 启动同时报告代理并连接所选端口。")
    }
}
