import AppKit
import Foundation

@MainActor
enum Diagnostics {
    static func check() async -> Int32 {
        let catalog = ProviderCatalog(.standard)
        let configured = catalog.startup
        guard configured != .unconfigured else { print("尚未配置代理客户端。"); return 1 }
        let selected = configured.primary == nil ? ProviderDiscovery.discover(configured) : configured
        let active = RoutingSession(selected, AppTarget.presets, providers: catalog.all)
        do {
            try await Commands.background { try RouteChecks.inspect(selected, systemRouting: false) }
            try await active.start { print($0) }
            try await active.validate(internet: true)
            print("按应用启动 · 本机代理 HTTPS 验证通过")
            for target in AppTarget.presets {
                let callback = target.id == AppTarget.geminiID ? "使用本机回环回调" : (target.callbackOK ? "回跳正确" : "回跳待设置")
                print("\(target.name) · \(target.url?.lastPathComponent ?? "缺失") · \(callback)")
            }
            if CommandLine.arguments.contains("--show-rules") {
                let plan = try RoutePlan(provider: selected, apps: AppTarget.presets, port: active.port, providers: catalog.all)
                print(String(decoding: try plan.json(), as: UTF8.self))
            }
            await active.stop()
            return 0
        } catch { print(error.localizedDescription); await active.stop(); return 1 }
    }

    static func extensionTest() async -> Int32 {
        let catalog = ProviderCatalog(.standard)
        let configured = catalog.startup
        guard configured != .unconfigured else { print("尚未配置代理客户端。"); return 1 }
        let selected = configured.primary == nil ? ProviderDiscovery.discover(configured) : configured
        let active = RoutingSession(selected, [], mode: .transparent, providers: catalog.all)
        do {
            try await Commands.background { try RouteChecks.inspect(selected, systemRouting: true) }
            try await active.start { print($0); fflush(stdout) }
            try await active.validate(internet: true)
            print("原始 TCP 挑战和 HTTPS 出口通过")
            await active.stop(); return 0
        } catch { print(error.localizedDescription); await active.stop(); return 1 }
    }
}
