import AppKit
import Darwin
import Foundation
import Security
import SystemConfiguration

let launchpadName = Bundle.main.object(forInfoDictionaryKey: "CFBundleDisplayName") as? String ?? "云渡"

struct LaunchIssue: LocalizedError {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
}

struct AppTarget: Codable, Identifiable, Hashable {
    static let claudeID = "com.anthropic.claudefordesktop"
    static let geminiID = "com.google.GeminiMacOS"
    let id: String
    let name: String
    let path: String
    var url: URL? {
        let saved = URL(fileURLWithPath: (path as NSString).expandingTildeInPath)
        if Bundle(url: saved)?.bundleIdentifier == id { return saved }
        return NSWorkspace.shared.urlForApplication(withBundleIdentifier: id)
    }
    var running: [NSRunningApplication] {
        NSRunningApplication.runningApplications(withBundleIdentifier: id).filter { !$0.isTerminated }
    }
    static let claude = Self(id: claudeID, name: "Claude", path: "/Applications/Claude.app")
    static let gemini = Self(id: geminiID, name: "Gemini", path: "/Applications/Gemini.app")
    static let presets = [
        Self(id: "com.openai.codex", name: "Codex", path: "/Applications/ChatGPT.app"),
        claude, gemini,
        Self(id: "com.google.antigravity", name: "Antigravity", path: "/Applications/Antigravity.app")
    ]
    static let callbacks = ["com.openai.codex": "codex", "com.anthropic.claudefordesktop": "claude", "com.google.antigravity": "antigravity"]
    static func pick(_ url: URL) throws -> Self {
        guard url.pathExtension.lowercased() == "app", let bundle = Bundle(url: url),
              let id = bundle.bundleIdentifier, bundle.executableURL != nil,
              safePattern(url.path), safePattern(id),
              !([Engine.id, "local.proxylaunchpad.mac"] + LocalProviderSettings.current.reservedIDs + LocalProviderSettings.current.providers.map(\.id)).contains(id) else {
            throw LaunchIssue("请选择要使用代理的 macOS 应用本体。路径和标识须能作为精确匹配规则。")
        }
        let name = presets.first(where: { $0.id == id })?.name ?? url.deletingPathExtension().lastPathComponent
        return Self(id: id, name: name, path: url.path)
    }
    static func safePattern(_ text: String) -> Bool {
        !text.isEmpty && text.rangeOfCharacter(from: CharacterSet(charactersIn: ",;*?\\").union(.controlCharacters)) == nil
    }
    static var browser: Self? {
        guard let url = NSWorkspace.shared.urlForApplication(toOpen: URL(string: "https://example.com")!) else { return nil }
        return try? pick(url)
    }
    var callbackOK: Bool {
        guard let scheme = Self.callbacks[id], let link = URL(string: scheme + "://login") else { return true }
        return NSWorkspace.shared.urlForApplication(toOpen: link).flatMap { Bundle(url: $0)?.bundleIdentifier } == id
    }
}

enum BridgeRegistration {
    case enabled, disabled, undetermined

    static let settingsPath = "系统设置 → 通用 → 登录项与扩展 → 网络扩展"
    static let disabledMessage = "ProxyBridge 已安装，网络扩展处于关闭状态。请在「\(settingsPath)」打开 ProxyBridge。"

    static func parse(_ listing: String) -> Self {
        var result: Self = .undetermined
        for line in listing.split(separator: "\n") {
            let fields = line.split(whereSeparator: \.isWhitespace).drop(while: { $0 == "*" })
            guard fields.prefix(2).elementsEqual(["L4HJT32Z59", "com.interceptsuite.ProxyBridge.extension"]) else { continue }
            if line.hasSuffix("[activated enabled]") { return .enabled }
            if line.hasSuffix("[activated disabled]") { result = .disabled }
        }
        return result
    }

    static func current() -> Self {
        let result = Commands.sync("/usr/bin/systemextensionsctl", ["list"])
        return result.code == 0 ? parse(result.output) : .undetermined
    }

    @MainActor static func waitIfDisabled(timeout: Double = 180, interval: UInt64 = 1_000_000_000,
                                         read: () async throws -> Self = { try await Commands.background { current() } },
                                         onDisabled: () -> Void) async throws {
        let initial = try await read()
        try Task.checkCancellation()
        guard initial == .disabled else { return }
        onDisabled()
        let deadline = ProcessInfo.processInfo.systemUptime + timeout
        while ProcessInfo.processInfo.systemUptime < deadline {
            try await Task.sleep(nanoseconds: interval)
            let status = try await read()
            try Task.checkCancellation()
            if status == .enabled { return }
        }
        throw LaunchIssue("等待启用 ProxyBridge 超时。请在「\(settingsPath)」确认开关后重试。")
    }
}

enum Engine {
    static let id = "com.interceptsuite.ProxyBridge"
    static let url = URL(fileURLWithPath: "/Applications/ProxyBridge.app")
    static let binary = url.appendingPathComponent("Contents/MacOS/ProxyBridge")
    static var wire: URL { Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/LaunchpadWire") }
    static var probe: URL { Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/LaunchpadProbe") }
    static var geminiProbe: URL { Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/LaunchpadGeminiProbe") }

    static func verify() throws {
        guard let bundle = Bundle(url: url), bundle.bundleIdentifier == id,
              bundle.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String == "4.1.3" else {
            throw LaunchIssue("需要安装 ProxyBridge 4.1.3。点「安装网络组件」运行随附的官方安装包。")
        }
        var code: SecStaticCode?
        var requirement: SecRequirement?
        let flags = SecCSFlags(rawValue: 0)
        let expression = "anchor apple generic and identifier \"\(id)\" and certificate leaf[subject.OU] = \"L4HJT32Z59\"" as CFString
        guard SecStaticCodeCreateWithPath(url as CFURL, flags, &code) == errSecSuccess, let code,
              SecRequirementCreateWithString(expression, flags, &requirement) == errSecSuccess, let requirement,
              SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSCheckNestedCode), requirement) == errSecSuccess else {
            throw LaunchIssue("网络组件的开发者签名校验失败。请从随附的官方安装包重新安装。")
        }
        if BridgeRegistration.current() == .disabled { throw LaunchIssue(BridgeRegistration.disabledMessage) }
    }
}

struct RoutePlan {
    let name = "Launchpad-" + UUID().uuidString
    let match: String
    let provider: Provider
    let port: Int
    let udp: Bool
    let geminiDNS: Bool
    let blockedPorts: [Int]
    var ruleCount: Int { 3 + (blockedPorts.isEmpty ? 0 : 1) + (geminiDNS ? 1 : 0) }
    var proxyCount: Int { udp || geminiDNS ? 2 : 1 }
    init(provider: Provider, apps: [AppTarget], port: Int, udp: Bool = false, geminiDNS: Bool = false, providers: [Provider] = [], probe: URL = Engine.probe, probeID: String = "local.proxylaunchpad.probe") throws {
        if geminiDNS && (udp || apps.map(\.id) != [AppTarget.geminiID]) { throw LaunchIssue("专用 DNS 仅适用于 Gemini 单应用会话。") }
        var patterns = Set<String>()
        for target in apps {
            guard !(providers + [provider]).contains(where: { $0.id == target.id }) else { throw LaunchIssue("\(target.name) 已用作 VPN。请从受管应用清单中移除它，并使用独立的默认浏览器。") }
            guard let url = target.url else { continue }
            let root = url.resolvingSymlinksInPath().path
            guard AppTarget.safePattern(root), AppTarget.safePattern(target.id) else { throw LaunchIssue("\(target.name) 的路径含有规则分隔符。") }
            patterns.formUnion([target.id, target.id + ".*", root + "/*"])
        }
        let path = probe.resolvingSymlinksInPath().path
        guard AppTarget.safePattern(path), AppTarget.safePattern(probeID), (1...65535).contains(port) else { throw LaunchIssue("应用规则无效。") }
        patterns.formUnion([path, probeID])
        self.match = patterns.sorted().joined(separator: ";")
        self.provider = provider
        self.port = port
        self.udp = udp
        self.geminiDNS = geminiDNS
        blockedPorts = Set(providers.filter { $0.id != provider.id }.flatMap(\.ports)).subtracting(provider.ports + [port]).sorted()
    }
    private func entries(httpID proxyID: String) -> (configs: [[String: Any]], rules: [[String: Any]]) {
        let loopback = "127.0.0.0-127.255.255.255;::1;::ffff:127.0.0.1"
        func rule(_ proto: String, _ host: String, _ ports: String, _ action: String) -> [String: Any] {
            ["processNames": match, "targetHosts": host, "targetPorts": ports, "protocol": proto, "action": action, "enabled": true]
        }
        var configs: [[String: Any]] = [["id": proxyID, "type": "http", "host": "127.0.0.1", "port": port, "sendDomain": false]]
        let datagramID = geminiDNS ? "launchpad-gemini-dns" : "launchpad-udp"
        if udp || geminiDNS { configs.append(["id": datagramID, "type": "socks5", "host": "127.0.0.1", "port": port, "sendDomain": false]) }
        var rules = [rule("TCP", loopback, "*", "DIRECT"), rule("UDP", "*", "*", udp || geminiDNS ? datagramID : "BLOCK"), rule("TCP", "*", "*", proxyID)]
        if geminiDNS { rules.insert(rule("TCP", "*", "53", proxyID), at: 0) }
        if !blockedPorts.isEmpty { rules.insert(rule("TCP", loopback, blockedPorts.map(String.init).joined(separator: ";"), "BLOCK"), at: 0) }
        return (configs, rules)
    }

    func json(gemini: RoutePlan? = nil) throws -> Data {
        var (configs, rules) = entries(httpID: "launchpad-http")
        if let gemini {
            let primaryNames = Set(match.components(separatedBy: ";"))
            guard !geminiDNS, gemini.geminiDNS, provider == gemini.provider, port != gemini.port,
                  primaryNames.isDisjoint(with: gemini.match.components(separatedBy: ";")) else {
                throw LaunchIssue("Gemini 的专用规则和共享线路范围重叠。")
            }
            let special = gemini.entries(httpID: "launchpad-gemini-http")
            configs += special.configs
            rules = special.rules + rules
        }
        let document: [String: Any] = ["name": name, "dnsEnabled": false, "proxyConfigs": configs, "proxyRules": rules]
        return try JSONSerialization.data(withJSONObject: document, options: [.sortedKeys])
    }
}

enum RouteChecks {
    static func proxyConflict(_ settings: [String: Any], _ provider: Provider, ownsPAC: (Int) -> Bool = { _ in false }) -> Bool {
        func enabled(_ key: String) -> Bool { (settings[key] as? NSNumber)?.boolValue == true }
        let local = ProviderDiscovery.local
        if enabled("ProxyAutoDiscoveryEnable") { return true }
        if enabled("ProxyAutoConfigEnable") {
            guard let text = settings["ProxyAutoConfigURLString"] as? String, let url = URL(string: text),
                  url.scheme == "http", local.contains(url.host ?? ""), let port = url.port, (1...65535).contains(port),
                  url.user == nil, url.password == nil else { return true }
            if let pac = provider.pac {
                if port != pac || url.path != "/proxy.pac" { return true }
            } else if !ownsPAC(port) { return true }
        }
        for (key, port) in [("HTTP", provider.http), ("HTTPS", provider.http), ("SOCKS", provider.socks), ("FTP", provider.http)] where enabled(key + "Enable") {
            guard let port, local.contains(settings[key + "Proxy"] as? String ?? ""), (settings[key + "Port"] as? NSNumber)?.intValue == port else { return true }
        }
        if let scoped = settings["__SCOPED__"] as? [String: [String: Any]], scoped.values.contains(where: { proxyConflict($0, provider, ownsPAC: ownsPAC) }) { return true }
        if let supplemental = settings["__SUPPLEMENTAL__"] as? [[String: Any]], supplemental.contains(where: { proxyConflict($0, provider, ownsPAC: ownsPAC) }) { return true }
        return false
    }

    static func listenerPIDs(_ port: Int) -> [Int32] {
        let result = Commands.sync("/usr/sbin/lsof", ["-nP", "-a", "-i4TCP:\(port)", "-sTCP:LISTEN", "-Fpn"])
        var pid: Int32?
        var owners = Set<Int32>()
        for line in result.output.split(separator: "\n") {
            if line.first == "p" { pid = Int32(line.dropFirst()) }
            if let pid, line == "n127.0.0.1:\(port)" || line == "n*:\(port)" { owners.insert(pid) }
        }
        return Array(owners)
    }

    static func owned(_ port: Int?, by provider: Provider) -> Bool {
        guard let port else { return false }
        let owners = listenerPIDs(port)
        return !owners.isEmpty && owners.allSatisfy { provider.owns(pid: $0, port: port) }
    }

    static func inspect(_ provider: Provider, requireSOCKS: Bool = false, systemRouting: Bool) throws {
        guard provider.url != nil else { throw LaunchIssue("在本机找不到「\(provider.name)」，请重新选择客户端。") }
        guard let port = provider.primary else { throw LaunchIssue("请连接「\(provider.name)」，或在「管理 VPN」填写客户端的本机 HTTP 或 SOCKS5 端口。") }
        let listeners = listenerPIDs(port)
        guard !listeners.isEmpty else { throw LaunchIssue("请在「\(provider.name)」连接一个节点，等待本机端口 \(port) 就绪。") }
        guard listeners.allSatisfy({ provider.owns(pid: $0, port: port) }) else { throw LaunchIssue("无法确认端口 \(port) 由「\(provider.name)」或其辅助进程监听。请核对客户端和端口。") }
        guard systemRouting else { return }
        guard let settings = SCDynamicStoreCopyProxies(nil) as? [String: Any] else { throw LaunchIssue("暂时无法读取 macOS 的代理设置。") }
        if proxyConflict(settings, provider, ownsPAC: { owned($0, by: provider) }) { throw LaunchIssue("现有系统代理与所选线路冲突，已取消透明接管。可以选择当前系统代理所属的 VPN。") }
        let scoped = (settings["__SCOPED__"] as? [String: [String: Any]])?.values.map { $0 } ?? []
        let all = [settings] + scoped + (settings["__SUPPLEMENTAL__"] as? [[String: Any]] ?? [])
        if let knownPAC = provider.pac, all.contains(where: { ($0["ProxyAutoConfigEnable"] as? NSNumber)?.boolValue == true }), !owned(knownPAC, by: provider) {
            throw LaunchIssue("系统 PAC 的监听进程与所选客户端不一致，请重新连接节点。")
        }
        if requireSOCKS || all.contains(where: { ($0["SOCKSEnable"] as? NSNumber)?.boolValue == true }), !owned(provider.socks, by: provider) {
            throw LaunchIssue("所选客户端的 SOCKS5 监听进程已改变，请重新连接节点。")
        }
    }

    static func https(port: Int, scheme: String = "http") throws {
        for (address, expected) in [("https://www.gstatic.com/generate_204", "204"), ("https://www.apple.com/library/test/success.html", "200")] {
            let result = Commands.sync("/usr/bin/curl", ["-q", "--silent", "--output", "/dev/null", "--write-out", "%{http_code}", "--proxy", "\(scheme)://127.0.0.1:\(port)", "--noproxy", "", "--connect-timeout", "3", "--max-time", "6", address])
            if result.code == 0 && result.output == expected { return }
        }
        throw LaunchIssue("代理节点的 HTTPS 检查失败。请在客户端更换节点后重试。")
    }
}

enum Commands {
    static func sync(_ path: String, _ args: [String], input: Data = Data()) -> (code: Int32, output: String) {
        let task = Process(), output = Pipe(), source = Pipe()
        task.executableURL = URL(fileURLWithPath: path)
        task.arguments = args
        task.standardOutput = output
        task.standardError = FileHandle.nullDevice
        task.standardInput = source
        do {
            try task.run()
            if !input.isEmpty { try source.fileHandleForWriting.write(contentsOf: input) }
            try source.fileHandleForWriting.close()
            let data = output.fileHandleForReading.readDataToEndOfFile()
            task.waitUntilExit()
            return (task.terminationStatus, String(decoding: data, as: UTF8.self))
        } catch { return (-1, "") }
    }
    static func background<T>(_ work: @escaping () throws -> T) async throws -> T {
        try await Task.detached(priority: .userInitiated, operation: work).value
    }
}
