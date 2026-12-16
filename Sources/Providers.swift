import AppKit
import Darwin
import Foundation
import SystemConfiguration

struct LocalProviderSettings: Decodable {
    let reservedIDs: [String]
    let providers: [Provider]

    static let current: Self = {
        let empty = Self(reservedIDs: [], providers: [])
        guard let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first,
              let data = try? Data(contentsOf: support.appendingPathComponent("local.proxylaunchpad.mac/Providers.json")),
              let settings = try? JSONDecoder().decode(Self.self, from: data),
              Set(settings.providers.map(\.id)).count == settings.providers.count,
              settings.providers.allSatisfy({ provider in
                  guard let profile = provider.profile, provider.primary != nil,
                        !settings.reservedIDs.contains(provider.id), ProviderCatalog.valid(provider) else { return false }
                  let components = profile.supportFolders + profile.httpHelpers + profile.socksHelpers + [profile.resourceFolder].compactMap { $0 }
                  return components.allSatisfy { !$0.isEmpty && !$0.contains("/") && $0 != "." && $0 != ".." }
              }) else { return empty }
        return settings
    }()
}

struct Provider: Identifiable, Codable, Equatable {
    struct Profile: Codable, Equatable {
        var legacyKey: String?
        let pac: Int
        let confirmEveryLaunch: Bool
        var resourceFolder: String?
        let supportFolders: [String]
        let httpHelpers: [String]
        let socksHelpers: [String]
    }

    let client: AppTarget
    var http: Int?
    var socks: Int?
    var profile: Profile?

    static let unconfigured = Self(client: AppTarget(id: "", name: "添加 VPN…", path: ""))
    var id: String { bundleID }
    var bundleID: String { client.id }
    var name: String { client.name }
    var url: URL? { id.isEmpty ? nil : client.url }
    var pac: Int? { profile?.pac }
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
        guard let app = url?.resolvingSymlinksInPath() else { return false }
        guard let profile else { return path.hasPrefix(app.path + "/Contents/") }
        if port == profile.pac { return path == Bundle(url: app)?.executableURL?.resolvingSymlinksInPath().path }
        let name = (path as NSString).lastPathComponent
        let helpers = port == http ? profile.httpHelpers : port == socks ? profile.socksHelpers : []
        guard helpers.contains(name) else { return false }
        let resources = app.path + "/Contents/Resources/"
        if let folder = profile.resourceFolder { return path == resources + folder + "/" + name }
        let support = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support").path
        return path.hasPrefix(resources) || profile.supportFolders.contains { path.hasPrefix(support + "/" + $0 + "/") }
    }

    func owns(pid: Int32, port: Int) -> Bool {
        var current = pid
        for _ in 0..<16 where current > 1 {
            var path = [CChar](repeating: 0, count: 4096)
            if proc_pidpath(current, &path, UInt32(path.count)) > 0, owns(String(cString: path), port: port) { return true }
            var info = proc_bsdinfo()
            let size = Int32(MemoryLayout<proc_bsdinfo>.stride)
            guard profile == nil, proc_pidinfo(current, PROC_PIDTBSDINFO, 0, &info, size) == size, info.pbi_ppid < UInt32(Int32.max) else { return false }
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
    private let presets: [Provider]
    static let key = "vpnCatalog.v1"
    var all: [Provider] { presets + saved.custom }
    var startup: Provider { find(saved.defaultID) ?? all.first ?? .unconfigured }
    func find(_ id: String) -> Provider? { all.first { $0.id == id } }

    init(_ defaults: UserDefaults, presets: [Provider] = LocalProviderSettings.current.providers) {
        self.presets = presets
        let previous = defaults.string(forKey: "provider").flatMap { key in presets.first { $0.profile?.legacyKey == key } }
        saved = Saved(custom: [], defaultID: previous?.id ?? presets.first?.id ?? "")
        guard let data = defaults.data(forKey: Self.key), let stored = try? JSONDecoder().decode(Saved.self, from: data) else { return }
        for candidate in stored.custom where find(candidate.id) == nil && validCustom(candidate) { saved.custom.append(candidate) }
        if find(stored.defaultID) != nil { saved.defaultID = stored.defaultID }
    }

    static func valid(_ candidate: Provider) -> Bool {
        ![Engine.id, "local.proxylaunchpad.mac"].contains(candidate.id) &&
        AppTarget.safePattern(candidate.id) && (candidate.client.path as NSString).expandingTildeInPath.hasPrefix("/") &&
        (candidate.client.path as NSString).pathExtension.lowercased() == "app" &&
        candidate.ports.allSatisfy { (1...65535).contains($0) }
    }

    private func validCustom(_ candidate: Provider) -> Bool {
        candidate.profile == nil && !presets.contains { $0.id == candidate.id } &&
        !LocalProviderSettings.current.reservedIDs.contains(candidate.id) && Self.valid(candidate)
    }

    mutating func put(_ candidate: Provider, editing: Bool) throws {
        guard validCustom(candidate) else { throw LaunchIssue("请选择其他 VPN 客户端，并核对本机端口。") }
        if let index = saved.custom.firstIndex(where: { $0.id == candidate.id }) {
            guard editing else { throw LaunchIssue("这个 VPN 已在清单中，可直接编辑。") }
            saved.custom[index] = candidate
        } else {
            guard !editing else { throw LaunchIssue("该 VPN 已经移除。") }
            if all.isEmpty { saved.defaultID = candidate.id }
            saved.custom.append(candidate)
        }
    }
    mutating func setDefault(_ id: String) throws {
        guard find(id) != nil else { throw LaunchIssue("请选择清单中的 VPN。") }
        saved.defaultID = id
    }
    mutating func remove(_ id: String) {
        saved.custom.removeAll { $0.id == id }
        if find(saved.defaultID) == nil { saved.defaultID = all.first?.id ?? "" }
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
        return Provider(client: provider.client, http: port("HTTPS") ?? port("HTTP"), socks: port("SOCKS"), profile: provider.profile)
    }

    static func discover(_ provider: Provider) -> Provider {
        discover(provider, settings: SCDynamicStoreCopyProxies(nil) as? [String: Any] ?? [:]) { RouteChecks.owned($0, by: provider) }
    }
}
