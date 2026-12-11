import AppKit
import Darwin
import Foundation
import SystemConfiguration

struct Provider: Identifiable, Codable, Equatable {
    let client: AppTarget
    var http: Int?
    var socks: Int?

    static let verified = Self(client: AppTarget(id: "local.verified-proxy.mac", name: "真实代理", path: FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Applications/真实代理.app").path), http: 11888, socks: 11886)
    static let west = Self(client: AppTarget(id: "com.wwss.WWSS", name: "西部世界VPN", path: "/Applications/西部世界VPN.app"), http: 10888, socks: 10886)
    static let builtIns: [Self] = [.verified, .west]
    var id: String { bundleID }
    var bundleID: String { client.id }
    var name: String { client.name }
    var url: URL? { client.url }
    var builtIn: Bool { Self.builtIns.contains { $0.id == id } }
    var pac: Int? { id == Self.verified.id ? 11889 : id == Self.west.id ? 10889 : nil }
    var ports: [Int] { [http, socks, pac].compactMap { $0 } }
    var primary: Int? { http ?? socks }
    func relayArguments(mode: RoutingMode, ownedSOCKS: Bool) -> [String] {
        let socksPort = mode == .geminiOnly && !ownedSOCKS ? 0 : (socks ?? 0)
        return [mode == .geminiOnly ? "serve-gemini" : "serve", String(http ?? 0), String(socksPort)]
    }
    var endpointSummary: String {
        if primary == nil { return "自动识别本机代理端口" }
        return [http.map { "HTTP \($0)" }, socks.map { "SOCKS5 \($0)" }].compactMap { $0 }.joined(separator: " · ")
    }

    func owns(_ executable: String, port: Int) -> Bool {
        let path = URL(fileURLWithPath: executable).resolvingSymlinksInPath().path
        guard let root = url?.resolvingSymlinksInPath().path else { return false }
        if id == Self.verified.id {
            if port == pac { return path == root + "/Contents/MacOS/VerifiedProxy" }
            return path == root + "/Contents/Resources/engines/" + (port == http ? "privoxy" : "trojan")
        }
        if id == Self.west.id {
            let support = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support").path
            let roots = [root + "/Contents/Resources/", support + "/WWSS/", support + "/WestWorldSS4/"]
            let name = (path as NSString).lastPathComponent
            if port == pac && path == root + "/Contents/MacOS/WestWorldSS" { return true }
            return roots.contains(where: path.hasPrefix) && (port == http ? name == "privoxy" : ["trojan", "ss-local", "privoxy"].contains(name))
        }
        return path.hasPrefix(root + "/Contents/")
    }

    func owns(pid: Int32, port: Int) -> Bool {
        var current = pid
        for _ in 0..<16 where current > 1 {
            var path = [CChar](repeating: 0, count: 4096)
            if proc_pidpath(current, &path, UInt32(path.count)) > 0, owns(String(cString: path), port: port) { return true }
            var info = proc_bsdinfo()
            let size = Int32(MemoryLayout<proc_bsdinfo>.stride)
            guard !builtIn, proc_pidinfo(current, PROC_PIDTBSDINFO, 0, &info, size) == size, info.pbi_ppid < UInt32(Int32.max) else { return false }
            current = Int32(info.pbi_ppid)
        }
        return false
    }

    static func custom(at url: URL) throws -> Self {
        let client = try AppTarget.pick(url.resolvingSymlinksInPath())
        return Self(client: client, http: nil, socks: nil)
    }

    static func port(_ text: String) throws -> Int? {
        let value = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if value.isEmpty { return nil }
        guard value.allSatisfy({ $0.isASCII && $0.isNumber }), let port = Int(value), (1...65535).contains(port) else {
            throw LaunchIssue("请填入 1 至 65535 之间的端口号。")
        }
        return port
    }
}

struct ProviderCatalog {
    private struct Saved: Codable {
        var custom: [Provider]
        var defaultID: String
    }
    private var saved: Saved
    static let key = "vpnCatalog.v1"
    var all: [Provider] { Provider.builtIns + saved.custom }
    var startup: Provider { find(saved.defaultID) ?? .verified }
    func find(_ id: String) -> Provider? { all.first { $0.id == id } }

    init(_ defaults: UserDefaults) {
        let previous: Provider = defaults.string(forKey: "provider") == "west" ? .west : .verified
        saved = Saved(custom: [], defaultID: previous.id)
        guard let data = defaults.data(forKey: Self.key), let stored = try? JSONDecoder().decode(Saved.self, from: data) else { return }
        for candidate in stored.custom where find(candidate.id) == nil && Self.valid(candidate) { saved.custom.append(candidate) }
        saved.defaultID = find(stored.defaultID)?.id ?? Provider.verified.id
    }

    static func valid(_ candidate: Provider) -> Bool {
        !candidate.builtIn && ![Engine.id, "local.proxylaunchpad.mac", "local.codex.proxy"].contains(candidate.id) &&
        AppTarget.safePattern(candidate.id) && candidate.client.path.hasPrefix("/") &&
        (candidate.client.path as NSString).pathExtension.lowercased() == "app" &&
        candidate.ports.allSatisfy { (1...65535).contains($0) }
    }

    mutating func put(_ candidate: Provider, editing: Bool) throws {
        guard Self.valid(candidate) else { throw LaunchIssue("请选择其他 VPN 客户端，并核对本机端口。") }
        if let index = saved.custom.firstIndex(where: { $0.id == candidate.id }) {
            guard editing else { throw LaunchIssue("这个 VPN 已在清单中，可直接编辑。") }
            saved.custom[index] = candidate
        } else {
            guard !editing else { throw LaunchIssue("该 VPN 已经移除。") }
            saved.custom.append(candidate)
        }
    }
    mutating func setDefault(_ id: String) throws {
        guard find(id) != nil else { throw LaunchIssue("请选择清单中的 VPN。") }
        saved.defaultID = id
    }
    mutating func remove(_ id: String) {
        saved.custom.removeAll { $0.id == id }
        if find(saved.defaultID) == nil { saved.defaultID = Provider.verified.id }
    }
    func persist(_ defaults: UserDefaults) throws { defaults.set(try JSONEncoder().encode(saved), forKey: Self.key) }
}

enum ProviderDiscovery {
    static let local = ["127.0.0.1", "localhost", "::1", "[::1]"]

    static func discover(_ provider: Provider, settings: [String: Any], owns: (Int) -> Bool) -> Provider {
        func port(_ key: String) -> Int? {
            guard (settings[key + "Enable"] as? NSNumber)?.boolValue == true,
                  local.contains(settings[key + "Proxy"] as? String ?? ""),
                  let number = (settings[key + "Port"] as? NSNumber)?.intValue, (1...65535).contains(number), owns(number) else { return nil }
            return number
        }
        return Provider(client: provider.client, http: port("HTTPS") ?? port("HTTP"), socks: port("SOCKS"))
    }

    static func discover(_ provider: Provider) -> Provider {
        discover(provider, settings: SCDynamicStoreCopyProxies(nil) as? [String: Any] ?? [:]) { RouteChecks.owned($0, by: provider) }
    }
}
