import Darwin
import Foundation

struct ConnectivityFailures {
    private var previous = Set<URL>()

    mutating func repeated(_ failed: Set<URL>) -> Bool {
        defer { previous = failed }
        return !previous.isDisjoint(with: failed)
    }
}

@MainActor
final class BridgeLease {
    private(set) var stopping = false
    private(set) var failure: String?
    var ownedProcess: Process?

    func stop(error: String? = nil) {
        guard !stopping else { return }
        failure = error
        stopping = true
        if let process = ownedProcess, process.isRunning { process.terminate() }
    }
}

enum BridgeSupervisor {
    static let controls = [URL(string: "https://www.apple.com/library/test/success.html")!,
                           URL(string: "https://www.baidu.com/")!,
                           URL(string: "https://accounts.google.com/.well-known/openid-configuration")!]

    static func reachable(_ urls: Set<URL>) async -> Set<URL> {
        await withTaskGroup(of: URL?.self) { group in
            for url in urls {
                group.addTask {
                    let config = URLSessionConfiguration.ephemeral
                    config.httpShouldSetCookies = false
                    config.urlCredentialStorage = nil
                    config.urlCache = nil
                    config.timeoutIntervalForRequest = 3
                    config.timeoutIntervalForResource = 4
                    let session = URLSession(configuration: config)
                    defer { session.invalidateAndCancel() }
                    var request = URLRequest(url: url)
                    request.httpMethod = "HEAD"
                    guard let (_, reply) = try? await session.data(for: request), let http = reply as? HTTPURLResponse,
                          http.url?.host == url.host, (200..<300).contains(http.statusCode) else { return nil }
                    return url
                }
            }
            var result = Set<URL>()
            for await item in group { if let item { result.insert(item) } }
            return result
        }
    }

    static func publicLine(_ line: String, relayPort: Int, observedApps: Set<String> = [AppTarget.geminiID]) -> String? {
        if line.hasPrefix("[") {
            guard let end = line.range(of: "] TCP "), let arrow = line[end.upperBound...].range(of: " -> "),
                  line.hasSuffix(" via HTTP 127.0.0.1:\(relayPort)") else { return nil }
            let source = String(line[end.upperBound..<arrow.lowerBound])
            if observedApps.contains(AppTarget.geminiID), ["Gemini", AppTarget.geminiID].contains(source) { return "GEMINI PROXY" }
            if observedApps.contains(AppTarget.claudeID), source == AppTarget.claudeID || source.hasPrefix(AppTarget.claudeID + ".") ||
                ["Claude", "Claude Helper", "Claude Helper (Renderer)", "Claude Helper (GPU)", "Claude Helper (Plugin)"].contains(source) { return "CLAUDE PROXY" }
            return nil
        }
        let allowed = ["Extension:", "Network configuration:", "Removing the saved network configuration", "Profile \"Launchpad-", "Redirecting traffic.", "Rules cleared, tunnel stopped.", "ERROR:", "warning:"]
        return allowed.contains(where: line.hasPrefix) ? String(line.prefix(360)) : nil
    }

    @MainActor static func run(executable: URL = Engine.binary, verify: () throws -> Void = Engine.verify,
                               check: (Set<URL>) async -> Set<URL> = reachable, interval: UInt64 = 2_000_000_000) async -> Int32 {
        guard let line = readLine(), line.utf8.count <= 4_194_304, let profile = line.data(using: .utf8),
              let json = try? JSONSerialization.jsonObject(with: profile) as? [String: Any], json["dnsEnabled"] as? Bool == false,
              let configs = json["proxyConfigs"] as? [[String: Any]], let port = configs.first?["port"] as? Int,
              configs.first?["host"] as? String == "127.0.0.1", (1...65535).contains(port) else { return 2 }
        let rules = json["proxyRules"] as? [[String: Any]] ?? []
        let processNames = rules.flatMap { ($0["processNames"] as? String)?.components(separatedBy: ";") ?? [] }
        let observedApps = Set([AppTarget.geminiID, AppTarget.claudeID]).intersection(processNames)
        func say(_ text: String) { print(text); fflush(stdout) }
        let lease = BridgeLease()
        let signals = [SIGTERM, SIGHUP, SIGINT].map { number in
            signal(number, SIG_IGN)
            let source = DispatchSource.makeSignalSource(signal: number, queue: .main)
            source.setEventHandler { lease.stop() }
            source.resume()
            return source
        }
        defer { signals.forEach { $0.cancel() } }
        DispatchQueue.global(qos: .utility).async {
            while !FileHandle.standardInput.availableData.isEmpty { }
            DispatchQueue.main.async { lease.stop() }
        }
        let baseline = await check(Set(controls))
        guard !lease.stopping else { return 0 }
        guard !baseline.isEmpty else { say("ERROR: 日常网络基线检查失败，已取消扩展启动。"); return 1 }
        var engine: Child?
        var redirecting = false, healthy = false, cleared = false
        do {
            try verify()
            let geminiPort = configs.first { $0["id"] as? String == "launchpad-gemini-http" }?["port"] as? Int
            let child = try Child(executable, ["--cli", "--profile", "-", "--verbose", observedApps.isEmpty ? "0" : "2"], filter: { text in
                if let geminiPort {
                    return publicLine(text, relayPort: port, observedApps: observedApps.subtracting([AppTarget.geminiID])) ??
                        publicLine(text, relayPort: geminiPort, observedApps: observedApps.intersection([AppTarget.geminiID]))
                }
                return publicLine(text, relayPort: port, observedApps: observedApps)
            }) { text in
                if text == "Redirecting traffic. Press Ctrl+C to stop." { redirecting = true }
                if text == "Rules cleared, tunnel stopped." { cleared = true }
                say(text)
            }
            engine = child
            lease.ownedProcess = child.process
            try child.write(profile)
            child.closeInput()
        } catch {
            engine?.closeInput()
            lease.stop(error: error.localizedDescription)
        }
        var failures = ConnectivityFailures()
        while let engine, engine.process.isRunning {
            if !lease.stopping {
                let started = redirecting
                let available = await check(baseline)
                if failures.repeated(baseline.subtracting(available)) {
                    lease.stop(error: "日常网络连续两次检查失败，已请求停止本次接管。")
                } else if started && !healthy && !lease.stopping && baseline == available {
                    healthy = true; say("GUARD HEALTHY")
                }
            }
            if engine.process.isRunning { try? await Task.sleep(nanoseconds: lease.stopping ? 100_000_000 : interval) }
        }
        for _ in 0..<20 where engine?.outputEnded == false { try? await Task.sleep(nanoseconds: 25_000_000) }
        if let failure = lease.failure {
            let recovered = await check(baseline) == baseline
            let recovery = recovered ? "日常网络复测通过。" : "日常网络尚未恢复，请在系统设置关闭 ProxyBridge。"
            say("ERROR: \(failure)\(cleared ? "组件已确认撤回规则。" : "")\(recovery)"); return 1
        }
        if redirecting && !cleared { say("ERROR: 组件已退出，未确认撤回规则。请在系统设置检查 ProxyBridge。"); return 1 }
        return engine?.process.terminationStatus ?? 1
    }
}
