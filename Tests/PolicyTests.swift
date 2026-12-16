import AppKit
import Combine
import Foundation
import CFNetwork

private extension Provider {
    static let sampleOne = Self(client: AppTarget(id: "org.example.one", name: "Sample One", path: "/tmp/One.app"), http: 32101, socks: 32102,
                                profile: Profile(pac: 32103, confirmEveryLaunch: true, supportFolders: [], httpHelpers: ["http"], socksHelpers: ["socks"]))
    static let sampleTwo = Self(client: AppTarget(id: "org.example.two", name: "Sample Two", path: "/tmp/Two.app"), http: 32201, socks: 32202,
                                profile: Profile(legacyKey: "sample-two", pac: 32203, confirmEveryLaunch: false, supportFolders: [], httpHelpers: ["http"], socksHelpers: ["socks"]))
    static let samples = [sampleOne, sampleTwo]
}

@main enum PolicyTests {
    @MainActor static func main() async throws {
        if CommandLine.arguments.dropFirst().first == "--pac-report" { exit(PACInspector.runHelper()) }
        if CommandLine.arguments.dropFirst().first == "--region-fixtures" {
            try await checkLaunchRegion()
            try checkPublicDefaults()
            checkPACGuide()
            return
        }
        if CommandLine.arguments.dropFirst().first == "--claude-https-fixture" {
            try await checkClaudeHTTPSProbe()
            try await checkLaunchJournal()
            return
        }
        if CommandLine.arguments.dropFirst().first == "--app-exit-fixtures" {
            try await checkAppExit()
            print("通过单应用退出与后台进程隔离测试。")
            return
        }
        if CommandLine.arguments.dropFirst().first == "--read-claude-login" {
            let provider = ProviderCatalog(.standard).startup
            guard let port = provider.http else { throw LaunchIssue("未配置 HTTP 端口。") }
            try RouteChecks.inspect(provider, systemRouting: false)
            print(try await ClaudeLoginCheck.inspect(provider: provider, port: port, trace: .silent).summary)
            return
        }
        if CommandLine.arguments.count == 4 && CommandLine.arguments[1] == "--guard-fixture" {
            signal(SIGPIPE, SIG_IGN)
            let directory = URL(fileURLWithPath: CommandLine.arguments[2], isDirectory: true)
            let scenario = CommandLine.arguments[3]
            var count = 0
            exit(await BridgeSupervisor.run(executable: directory.appendingPathComponent("fake-engine"), verify: {}, check: { urls in
                count += 1
                if scenario == "early" || scenario == "empty" { try? await Task.sleep(nanoseconds: 250_000_000) }
                if scenario == "empty" { return [] }
                if scenario == "loss", count > 1, FileManager.default.fileExists(atPath: directory.appendingPathComponent("started").path),
                   !FileManager.default.fileExists(atPath: directory.appendingPathComponent("stopped").path) { return [] }
                return urls
            }, interval: 50_000_000))
        }
        func check(_ value: Bool, _ reason: String) { if !value { fatalError(reason) } }
        try await checkLaunchRegion()
        try checkPublicDefaults()
        let samplePAC: [String: Any] = ["ProxyAutoConfigEnable": 1, "ProxyAutoConfigURLString": "http://127.0.0.1:32103/proxy.pac?revision=123"]
        check(!RouteChecks.proxyConflict(samplePAC, .sampleOne), "selected PAC")
        check(RouteChecks.proxyConflict(samplePAC, .sampleTwo), "other provider PAC")
        check(RouteChecks.proxyConflict(["__SCOPED__": ["en0": samplePAC]], .sampleTwo), "scoped PAC")
        check(RouteChecks.proxyConflict(["HTTPEnable": 1, "HTTPProxy": "elsewhere", "HTTPPort": 32201], .sampleTwo), "external proxy")
        check(RouteChecks.proxyConflict(["ProxyAutoDiscoveryEnable": 1], .sampleOne), "unbounded discovery")
        check(!RouteChecks.proxyConflict([:], .sampleTwo), "proxy disabled")
        check(!AppTarget.safePattern("/Applications/A;*.app"), "pattern delimiter")
        let browser = try AppTarget.pick(URL(fileURLWithPath: "/Applications/Google Chrome.app"))
        let single = RoutingSession(.sampleOne, AppTarget.presets + [browser], mode: .geminiOnly)
        check(single.targets.map(\.id) == [AppTarget.geminiID], "Gemini only even when Chrome is on the list")
        check(!single.mode.allows(browser) && !single.mode.allows(AppTarget.presets[0]), "other apps blocked in single-app session")
        let singlePlan = try RoutePlan(provider: .sampleOne, apps: single.targets, port: 24001, geminiDNS: true, providers: Provider.samples)
        let singleProfile = try JSONSerialization.jsonObject(with: singlePlan.json()) as! [String: Any]
        let dnsRules = singleProfile["proxyRules"] as! [[String: Any]]
        let dnsConfigs = singleProfile["proxyConfigs"] as! [[String: Any]]
        check(singlePlan.proxyCount == 2 && singlePlan.ruleCount == dnsRules.count && singleProfile["dnsEnabled"] as? Bool == false, "scoped DNS without a system DNS extension")
        check(dnsRules.allSatisfy { $0["processNames"] as? String == singlePlan.match }, "DNS matches only the managed Gemini app and probe")
        check(dnsRules.map { $0["action"] as! String } == ["BLOCK", "launchpad-http", "DIRECT", "launchpad-gemini-dns", "launchpad-http"], "scoped DNS precedes loopback bypass")
        check(dnsRules[1]["targetPorts"] as? String == "53" && dnsRules[1]["protocol"] as? String == "TCP", "TCP DNS includes loopback resolvers")
        check(dnsRules[3]["protocol"] as? String == "UDP" && dnsConfigs.last?["type"] as? String == "socks5" && dnsConfigs.last?["port"] as? Int == 24001, "UDP goes to the application DNS filter")
        check((try? RoutePlan(provider: .sampleOne, apps: single.targets + [browser], port: 24001, geminiDNS: true)) == nil, "DNS cannot be enabled for the browser")
        var environment = [String: String]()
        RoutingMode.application.configureGeminiResolver(&environment, inheritedDebug: "netdns=cgo")
        check(environment.isEmpty, "normal launch resolver preserved")
        RoutingMode.geminiOnly.configureGeminiResolver(&environment, inheritedDebug: "http2debug=0,netdns=cgo")
        check(environment["GODEBUG"] == "http2debug=0,netdns=go", "scoped resolver for Gemini Go helpers")
        let selected = Set(singlePlan.match.components(separatedBy: ";"))
        check(selected.contains(AppTarget.geminiID) && selected.contains("local.proxylaunchpad.probe"), "Gemini auth test included")
        for other in (AppTarget.presets + [browser]).filter({ $0.id != AppTarget.geminiID }) {
            check(!selected.contains(other.id) && !selected.contains(other.id + ".*") && !selected.contains(other.url!.resolvingSymlinksInPath().path + "/*"), "single-app isolation")
        }
        for provider in Provider.samples {
            let plan = try RoutePlan(provider: provider, apps: AppTarget.presets, port: 24001, providers: Provider.samples)
            let data = try plan.json()
            let json = try JSONSerialization.jsonObject(with: data) as! [String: Any]
            let rules = json["proxyRules"] as! [[String: Any]]
            check(rules.count == plan.ruleCount && rules.count == 4, "expected engine rules")
            check(rules.map { $0["action"] as! String } == ["BLOCK", "DIRECT", "BLOCK", "launchpad-http"], "policy order")
            let other = Provider.samples.first { $0.id != provider.id }!
            check((rules[0]["targetPorts"] as! String).components(separatedBy: ";").contains(String(other.http!)), "wrong-provider guard")
            check((rules[1]["targetHosts"] as! String).contains("::1") && rules[1]["protocol"] as? String == "TCP", "OAuth callback")
            check(rules[2]["protocol"] as? String == "UDP" && rules[3]["targetHosts"] as? String == "*", "UDP and full TCP coverage")
            let tokens = Set(plan.match.components(separatedBy: ";"))
            check(!tokens.contains("*") && !tokens.contains("com.apple.WebKit.Networking"), "unrelated apps")
            for app in AppTarget.presets { check(tokens.contains(app.id) && tokens.contains(app.url!.resolvingSymlinksInPath().path + "/*"), app.name) }
            check(!tokens.contains(browser.id) && !tokens.contains(browser.id + ".*") && !tokens.contains(browser.url!.resolvingSymlinksInPath().path + "/*"), "ordinary browser outside managed rules")
            check(json["dnsEnabled"] as? Bool == false, "existing DNS preserved")
            check(!provider.owns("/tmp/http", port: provider.http!), "unrelated listener")
            let udpPlan = try RoutePlan(provider: provider, apps: [], port: 24001, udp: true, providers: Provider.samples)
            let udpJSON = try JSONSerialization.jsonObject(with: udpPlan.json()) as! [String: Any]
            let configs = udpJSON["proxyConfigs"] as! [[String: Any]]
            check(configs.count == 2 && configs.last?["type"] as? String == "socks5", "UDP config")
            let udpRules = udpJSON["proxyRules"] as! [[String: Any]]
            check(udpRules[2]["action"] as? String == configs.last?["id"] as? String, "UDP policy")
        }
        try checkProviderLifecycle(browser: browser)
        try checkClientEvidence()
        try checkClaudeBrowser()
        try checkSharedLaunch(browser: browser)
        try await checkClaudeDedicated(browser: browser)
        try await checkClaudeHTTPSProbe()
        checkPACGuide()
        try await checkBridgeStartup()
        try await checkGeminiRouteRepair()
        try await checkLaunchJournal()
        try await checkAppExit()
        print("通过 VPN 清单、默认值、代理规则和单应用范围测试。")
    }

    @MainActor static func checkLaunchRegion() async throws {
        for scheme in ["http", "socks5h"] {
            let code = ExitRegion.query(port: 24001, scheme: scheme) { arguments in
                precondition(arguments.first == "-q" && arguments.last == "https://www.cloudflare.com/cdn-cgi/trace")
                precondition(arguments[arguments.firstIndex(of: "--proxy")! + 1] == "\(scheme)://127.0.0.1:24001")
                precondition(arguments[arguments.firstIndex(of: "--noproxy")! + 1].isEmpty)
                return (0, "ip=192.0.2.1\r\nloc=hk\r\n\n200")
            }
            precondition(code == "HK" && ExitRegion.warningLocation(for: code) == "中国香港（HK）")
        }
        precondition(ExitRegion.warningLocation(for: ExitRegion.code(from: "loc=MO\n")) == "中国澳门（MO）")
        for invalid in ["", "<html>", "loc=XX", "loc=ZZ", "loc=12", "loc=JP\nloc=HK", "loc=HK extra"] {
            precondition(ExitRegion.code(from: invalid) == nil)
        }
        precondition(ExitRegion.query(port: 0, scheme: "http") { _ in preconditionFailure("no direct fallback") } == nil)
        precondition(ExitRegion.query(port: 24001, scheme: "http") { _ in (28, "loc=JP\n200") } == nil)
        precondition(ExitRegion.query(port: 24001, scheme: "http") { _ in (0, "loc=JP\n302") } == nil)

        let suite = "local.proxylaunchpad.region-tests." + UUID().uuidString
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }
        let journal = LaunchJournal(defaults)
        let custom = AppTarget(id: suite, name: "private-fixture-name", path: "/tmp/fixture.app")
        enum Outcome { case opened, cancelled, blocked }
        func scenario(_ codes: [String?], _ answers: [Bool], _ expected: Outcome, target: AppTarget = AppTarget.presets[0],
                      provider: Provider = .sampleOne, shared: Bool = false, serviceRegion: String? = nil) async throws {
            let trace = journal.begin(target, provider: provider, mode: shared ? .transparent : .application)
            var samples = codes, choices = answers, opens = 0
            let gate = LaunchRegionCheck(target, provider: provider, trace: trace, detect: { port, scheme in
                precondition([24000, 24001].contains(port) && scheme == "http" && !samples.isEmpty)
                return samples.removeFirst()
            }, confirm: { title, message, action in
                precondition(!choices.isEmpty && (message.contains(target.name) || action.contains(target.name)))
                let sampled = codes[codes.count - samples.count - 1]
                if let location = ExitRegion.warningLocation(for: sampled) {
                    precondition(title.contains(location) && action.contains("仍要启动"))
                } else if sampled == nil {
                    precondition(action == "重新检测")
                } else {
                    precondition(title.contains("当前代理节点") && !title.contains(provider.name) && message.contains("香港") && message.contains("澳门"))
                }
                return choices.removeFirst()
            })
            do {
                if shared { try await gate.check(port: 24000) }
                try await gate.beforeOpening(port: 24001, serviceRegion: serviceRegion) { opens += 1 }
                precondition(expected == .opened)
            } catch is CancellationError { precondition(expected == .cancelled) }
            catch is LaunchIssue { precondition(expected == .blocked) }
            precondition(opens == (expected == .opened ? 1 : 0) && samples.isEmpty && choices.isEmpty)
            precondition(!journal.attempts[0].plainText.contains(custom.name))
        }
        for target in AppTarget.presets + [custom] {
            try await scenario(["HK"], [false], .cancelled, target: target)
            try await scenario(["MO"], [false], .cancelled, target: target, provider: .sampleTwo)
            try await scenario(["HK", "HK"], [true], .opened, target: target)
        }
        try await scenario(["JP"], [false], .cancelled)
        try await scenario(["JP"], [], .opened, provider: .sampleTwo)
        try await scenario([nil], [false], .cancelled)
        try await scenario([nil, "MO", "MO"], [true, true], .opened)
        try await scenario(["HK", nil], [true, false], .cancelled)
        try await scenario(["HK", "MO"], [true], .blocked)
        try await scenario(["JP", "JP", "HK"], [true], .blocked, target: .gemini, shared: true)
        try await scenario(["MO", "MO", "MO"], [true], .opened, target: .gemini, shared: true)
        try await scenario(["JP", "HK"], [false], .cancelled, target: .claude, provider: .sampleTwo, shared: true)
        try await scenario(["JP"], [], .blocked, target: .claude, provider: .sampleTwo, serviceRegion: "HK")
        print("代理出口：通过解析、代理端口、取消、重试、换线、逐次确认和启动次数检查。")
    }

    @MainActor static func checkClaudeDedicated(browser: AppTarget) async throws {
        let mode = RoutingMode.claudeOnly
        let all = AppTarget.presets + [browser]
        let session = RoutingSession(.sampleOne, all, mode: mode)
        precondition(mode.usesExtension && mode.dedicatedApp?.id == AppTarget.claudeID && session.targets == [.claude])
        let plan = try RoutePlan(provider: .sampleOne, apps: session.targets, port: 24000)
        let matches = Set(plan.match.components(separatedBy: ";"))
        let root = AppTarget.claude.url!.resolvingSymlinksInPath().path
        precondition(matches == [AppTarget.claudeID, AppTarget.claudeID + ".*", root + "/*", "local.proxylaunchpad.probe", Engine.probe.resolvingSymlinksInPath().path])
        precondition(!plan.geminiDNS && Provider.sampleOne.relayArguments(mode: mode, ownedSOCKS: true).first == "serve")
        var environment = [String: String]()
        mode.configureGeminiResolver(&environment, inheritedDebug: nil)
        precondition(environment.isEmpty)
        precondition(RoutingMode.application.requestsSharing(for: .claude) && RoutingMode.application.requestsSharing(for: .gemini))
        for target in all + [nil] where target?.id != AppTarget.claudeID && target?.id != AppTarget.geminiID {
            precondition(!RoutingMode.application.requestsSharing(for: target))
        }
        for existing in [mode, .transparent, .geminiOnly] { precondition(!existing.requestsSharing(for: .claude)) }
        precondition(!mode.allows(.gemini) && !mode.allows(browser) && !RoutingMode.geminiOnly.allows(.claude))

        let suite = "local.proxylaunchpad.claude-tests." + UUID().uuidString
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }
        var approved = false, actions = [String]()
        let model = Launcher(defaults: defaults, presets: Provider.samples) { title, message, action in
            precondition(title.contains("共享接管") && message.contains("Claude") && message.contains("Gemini"))
            actions.append(action); return approved
        }
        let missing = Provider(client: AppTarget(id: suite, name: "验证线路", path: "/tmp/\(suite).app"), http: 24401, socks: nil)
        try model.saveProvider(missing, editing: false)
        model.select(missing)
        for target in [AppTarget.claude, .gemini] {
            model.request(target)
            precondition(model.journal.attempts.first?.state == .cancelled && model.journal.attempts.first?.mode == "清单强制接管")
            precondition(model.mode == .application && model.session == nil && !model.busy)
        }
        approved = true
        model.request(.claude)
        precondition(model.mode == .transparent && model.busy && actions == ["启动 Claude", "启动 Gemini", "启动 Claude"])
        for _ in 0..<100 where model.busy { try await Task.sleep(nanoseconds: 10_000_000) }
        precondition(!model.busy && model.hasError && model.mode == .application && model.session == nil && model.retryGeminiTarget == nil)
        precondition(model.journal.attempts.first?.mode == "清单强制接管" && model.journal.attempts.first?.state == .failed)
        model.setMode(.transparent)
        model.request(.claude)
        for _ in 0..<100 where model.busy { try await Task.sleep(nanoseconds: 10_000_000) }
        precondition(actions.count == 3 && model.mode == .transparent && model.journal.attempts.first?.mode == "清单强制接管")

        let observed: Set<String> = [AppTarget.claudeID]
        let route = " -> private.example:443 via HTTP 127.0.0.1:24000"
        for name in ["Claude", "Claude Helper (Renderer)", AppTarget.claudeID, AppTarget.claudeID + ".helper"] {
            precondition(BridgeSupervisor.publicLine("[time] TCP " + name + route, relayPort: 24000, observedApps: observed) == "CLAUDE PROXY")
        }
        for line in ["[time] TCP ClaudeTest" + route, "[time] TCP Gemini" + route, "[time] TCP LaunchpadProbe" + route,
                     "[time] TCP Claude -> private.example:443 via Direct", "[time] TCP Claude" + route + "1", "[time] UDP Claude" + route] {
            precondition(BridgeSupervisor.publicLine(line, relayPort: 24000, observedApps: observed) == nil)
        }
        let transparent = await ClaudeRoute.dedicatedEvidence(bridgeMatched: true, decision: .direct) { preconditionFailure("already observed a rule hit") }
        let local = await ClaudeRoute.dedicatedEvidence(bridgeMatched: false, decision: .proxied) { true }
        let waiting = await ClaudeRoute.dedicatedEvidence(bridgeMatched: false, decision: .proxied) { false }
        let direct = await ClaudeRoute.dedicatedEvidence(bridgeMatched: false, decision: .direct) { preconditionFailure("no explicit proxy evidence") }
        precondition(transparent == .processRule && local == .explicitProxy && waiting == nil && direct == nil)
        print("通过 Claude 默认启动的确认、取消、隔离、失败复位及原生连接识别测试。")
    }

    @MainActor static func checkSharedLaunch(browser: AppTarget) throws {
        let ordinary = AppTarget.presets.filter { $0.id != AppTarget.geminiID }
        let primary = try RoutePlan(provider: .sampleOne, apps: ordinary, port: 24000, udp: true)
        let gemini = try RoutePlan(provider: .sampleOne, apps: [.gemini], port: 24001, geminiDNS: true, probe: Engine.geminiProbe, probeID: "local.proxylaunchpad.gemini-probe")
        let profile = try JSONSerialization.jsonObject(with: primary.json(gemini: gemini)) as! [String: Any]
        let configs = profile["proxyConfigs"] as! [[String: Any]], rules = profile["proxyRules"] as! [[String: Any]]
        precondition(configs.count == primary.proxyCount + gemini.proxyCount && rules.count == primary.ruleCount + gemini.ruleCount)
        precondition(Set(configs.compactMap { $0["id"] as? String }).count == configs.count && profile["dnsEnabled"] as? Bool == false)
        for rule in rules {
            let names = Set((rule["processNames"] as! String).components(separatedBy: ";"))
            precondition(!names.contains(browser.id) && !names.contains("*"))
            let isGemini = names.contains(AppTarget.geminiID)
            precondition(names.contains("local.proxylaunchpad.gemini-probe") == isGemini && names.contains("local.proxylaunchpad.probe") != isGemini)
            for app in ordinary { precondition(names.contains(app.id) != isGemini) }
            if let config = configs.first(where: { $0["id"] as? String == rule["action"] as? String }) {
                precondition(config["port"] as? Int == (isGemini ? 24001 : 24000))
            }
            if rule["targetPorts"] as? String == "53" { precondition(isGemini) }
        }
        let overlapping = try RoutePlan(provider: .sampleOne, apps: [.gemini], port: 24001, geminiDNS: true)
        precondition((try? primary.json(gemini: overlapping)) == nil)
        let running = AppLaunchAction.resolve(installed: true, pending: false, managed: true, mainRunning: true)
        let idle = AppLaunchAction.resolve(installed: true, pending: false, managed: false, mainRunning: false)
        let external = AppLaunchAction.resolve(installed: true, pending: false, managed: false, mainRunning: true)
        precondition(running == .running && !running.available && idle == .start && idle.available && external == .attach && external.available)
        precondition(!AppLaunchAction.resolve(installed: true, pending: true, managed: false, mainRunning: false).available)
        precondition(!AppLaunchAction.resolve(installed: false, pending: false, managed: false, mainRunning: false).available)
        print("共享清单、Gemini DNS 隔离和应用行操作状态检查通过。")
    }

    @MainActor static func checkClaudeHTTPSProbe() async throws {
        let suite = "local.proxylaunchpad.claude-https." + UUID().uuidString
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }
        let journal = LaunchJournal(defaults)
        let session = RoutingSession(.sampleOne, [.claude], mode: .claudeOnly)
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(suite)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let fixture = directory.appendingPathComponent("probe")
        let script = #"""
        #!/bin/sh
        test "$1" = claude-routed-https && test "$2" = 24000 && test "$#" = 2 || exit 2
        echo 'PROGRESS RETRY TIMEOUT DNS'
        echo 'PROGRESS VPN DNS OK'
        echo 'PROGRESS TLS START'
        echo 'PROGRESS private-fixture-data'
        if test -f "$0.success"; then
            echo 'PROGRESS HTTP 401'
            exit 0
        fi
        echo 'TIMEOUT TLS'
        exit 1
        """#
        try Data(script.utf8).write(to: fixture)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: fixture.path)
        let trace = journal.begin(.claude, provider: .sampleOne, mode: .claudeOnly)
        do {
            try await trace.measure("Claude 专用通路 HTTPS 验证") { try await session.checkClaudeService(fixture, relayPort: 24000, trace: trace) }
            preconditionFailure("failed probe authorized a launch")
        } catch let failure as ClaudeProbeIssue {
            precondition(failure.code == "TIMEOUT TLS" && LaunchTrace.failure(failure).contains("[TIMEOUT TLS]"))
        }
        let failed = journal.attempts[0].plainText
        precondition(failed.contains("TIMEOUT DNS") && failed.contains("TLS 握手超时") && !failed.contains("private-fixture-data"))
        try Data().write(to: fixture.appendingPathExtension("success"))
        try await session.checkClaudeService(fixture, relayPort: 24000, trace: trace)
        precondition(journal.attempts[0].plainText.contains("Claude API 匿名请求收到 HTTP 401"))
        precondition(ClaudeProbeIssue("private-fixture-data").code == "TRANSPORT")
        print("Claude 专用 HTTPS 探针的参数、失败阻断、阶段日志和匿名响应检查通过。")
    }

    @MainActor static func checkAppExit() async throws {
        let files = FileManager.default
        let suite = "local.proxylaunchpad.quit-tests." + UUID().uuidString
        let defaults = UserDefaults(suiteName: suite)!
        let folder = files.temporaryDirectory.appendingPathComponent(suite, isDirectory: true)
        defer { try? files.removeItem(at: folder); defaults.removePersistentDomain(forName: suite) }
        func fixture(_ name: String) throws -> AppTarget {
            let root = folder.appendingPathComponent(name + ".app")
            let contents = root.appendingPathComponent("Contents")
            let id = suite + "." + name
            let plist = ["CFBundleIdentifier": id, "CFBundleExecutable": "Fixture", "CFBundlePackageType": "APPL"]
            for directory in ["MacOS", "Helpers"] {
                try files.createDirectory(at: contents.appendingPathComponent(directory), withIntermediateDirectories: true)
            }
            try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0).write(to: contents.appendingPathComponent("Info.plist"))
            for binary in ["MacOS/Fixture", "Helpers/worker"] {
                try files.copyItem(at: URL(fileURLWithPath: "/bin/sleep"), to: contents.appendingPathComponent(binary))
            }
            return AppTarget(id: id, name: name, path: root.path)
        }
        let target = try fixture("First"), sibling = try fixture("Second")
        let scope = AppProcessScope(target, excluding: Provider.samples)!
        let siblingScope = AppProcessScope(sibling, excluding: Provider.samples)!
        precondition(AppProcessScope(target, excluding: [Provider(client: target, http: nil, socks: nil)]) == nil)
        func identity(_ pid: pid_t, _ path: String, born: UInt64 = 1) -> AppProcess {
            AppProcess(pid: pid, seconds: born, microseconds: 0, path: path)
        }
        let main = identity(20, scope.executable), helper = identity(21, scope.root + "/Contents/Helpers/worker")
        let renderer = identity(22, scope.root + "/Contents/Frameworks/Helper.app/Contents/MacOS/Helper")
        let child = identity(23, scope.root + "/Contents/Resources/tool")
        let other = identity(30, siblingScope.root + "/Contents/Helpers/worker")
        let shell = identity(31, "/bin/sh")
        let owned = scope.processes(in: [main: 1, helper: 1, renderer: 1, child: main.pid, other: main.pid, shell: main.pid], remembered: [])
        precondition(owned == [main, helper, renderer, child])
        precondition(scope.processes(in: [child: 1, other: 1], remembered: owned) == [child])
        let reusedChild = identity(child.pid, child.path, born: 2)
        precondition(scope.processes(in: [reusedChild: 1], remembered: owned).isEmpty)
        func state(_ processes: Set<AppProcess>, complete: Bool = true) -> AppProcessState {
            AppProcessState(scope: scope, processes: processes, complete: complete)
        }
        let both = state([main, helper]), background = state([helper]), empty = state([])
        let crashReporter = identity(24, scope.root + "/Contents/Frameworks/Codex Framework.framework/Versions/1/Helpers/browser_crashpad_handler")
        let cliPath = scope.root + "/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex"
        let appCLI = identity(25, cliPath), standaloneCLI = identity(26, cliPath)
        let privateProcesses = [main: pid_t(1), renderer: main.pid, crashReporter: 1, appCLI: renderer.pid]
        let confirmed = scope.processes(in: privateProcesses, remembered: [])
        precondition(confirmed == [main, renderer, crashReporter, appCLI] && state(confirmed).label == "运行中")
        var mixed = privateProcesses
        mixed[standaloneCLI] = shell.pid
        let mixedOwned = scope.processes(in: mixed, remembered: confirmed)
        let partial = state(mixedOwned, complete: mixedOwned.count == mixed.count)
        precondition(mixedOwned == confirmed && partial.label == "运行中（部分后台进程待确认）")
        precondition(!partial.stopped && !partial.covers(state(confirmed)))
        let unknown = state([], complete: false)
        precondition(!unknown.stopped && unknown.label == "进程状态待确认" && empty.label == "未运行")
        let newerMain = identity(main.pid, main.path, born: 2), newerHelper = identity(helper.pid, helper.path, born: 2)
        precondition(!both.covers(state([newerMain])) && !background.covers(state([newerHelper])) && !empty.covers(state([], complete: false)))
        var sent = [AppProcess](), readCount = 0, confirmations = 0
        func scenario(_ initial: AppProcessState, _ frames: [AppProcessState], force: Bool = false, approve: Bool = false) async throws -> AppExitResult {
            sent = []; readCount = 0; confirmations = 0
            return try await AppExit.perform(initial, force: force, rounds: frames.count - 1, interval: 0, confirmForce: {
                confirmations += 1
                return approve
            }, read: {
                defer { readCount += 1 }
                return frames[readCount]
            }, send: { process, forced in
                precondition(forced == force && (!forced || (confirmations == 1 && approve)))
                if !forced, process == helper { precondition(frames[readCount - 1].main.isEmpty) }
                sent.append(process)
            })
        }
        var result = try await scenario(both, [both, both, both, background, empty, empty])
        precondition(result == .stopped && sent == [main, helper] && readCount == 6 && confirmations == 0)
        do {
            _ = try await scenario(partial, [partial], force: true, approve: true)
            preconditionFailure("partial inventory offered force quit")
        } catch AppExitIssue.unavailable { precondition(sent.isEmpty && confirmations == 0) }
        result = try await scenario(both, [both, both, both]); precondition(result == .stillRunning(both) && sent == [main])
        result = try await scenario(background, [background, background], force: true); precondition(result == .cancelled && sent.isEmpty && readCount == 0)
        result = try await scenario(background, [background, empty, empty], force: true, approve: true); precondition(result == .stopped && sent == [helper])
        result = try await scenario(both, [state([newerMain, helper])], force: true, approve: true); precondition(result == .reopened && sent.isEmpty)
        result = try await scenario(background, [state([newerHelper]), state([newerHelper])], force: true, approve: true)
        precondition(result == .stillRunning(state([newerHelper])) && sent.isEmpty)
        result = try await scenario(both, [both, empty, state([newerMain])]); precondition(result == .reopened && sent == [main])
        do { _ = try await scenario(background, [state([], complete: false)]); preconditionFailure("unreadable is not stopped") } catch AppExitIssue.unavailable {}
        do { _ = try await scenario(background, [background, empty]); preconditionFailure("one empty scan cannot confirm exit") } catch AppExitIssue.unavailable {}
        var frames = [empty, background]
        let vanished = try await AppExit.confirmedStopped(interval: 0) { frames.removeFirst().stopped }
        precondition(!vanished)

        func sleepingHelper(_ scope: AppProcessScope) throws -> Process {
            let child = Process()
            child.executableURL = URL(fileURLWithPath: scope.root + "/Contents/Helpers/worker")
            child.arguments = ["30"]
            try child.run()
            return child
        }
        let selected = try sleepingHelper(scope)
        defer { if selected.isRunning { selected.terminate() }; selected.waitUntilExit() }
        let unrelated = try sleepingHelper(siblingScope)
        defer { if unrelated.isRunning { unrelated.terminate() }; unrelated.waitUntilExit() }
        defaults.set(try JSONEncoder().encode([target, sibling]), forKey: "apps")
        let model = Launcher(defaults: defaults, presets: Provider.samples)
        for _ in 0..<100 where !model.activityLabel(target).contains("后台运行") { try await Task.sleep(nanoseconds: 50_000_000) }
        guard model.activityLabel(target).contains("后台运行"), model.canQuit(target) else {
            var path = [CChar](repeating: 0, count: 4096)
            _ = proc_pidpath(selected.processIdentifier, &path, UInt32(path.count))
            let snapshot = try await AppProcessReader().read([scope])[target.id]
            throw LaunchIssue("Fixture did not register its worker: \(model.activityLabel(target)); root=\(scope.root), path=\(String(cString: path)), state=\(String(describing: snapshot))")
        }
        model.quitApp(target, force: true)
        precondition(model.exitingAppID == nil && selected.isRunning && !model.offersForceQuit(target))
        model.quitApp(target)
        for _ in 0..<320 where model.exitingAppID != nil { try await Task.sleep(nanoseconds: 50_000_000) }
        precondition(!selected.isRunning && unrelated.isRunning && model.session == nil && model.activityLabel(target) == "已退出", "verified normal exit through Launcher")
        precondition(model.journal.attempts.first?.state == .completed && !model.canQuit(target) && model.canQuit(sibling))
        let reader = AppProcessReader()
        func remaining() async throws -> AppProcessState { try await reader.read([siblingScope])[sibling.id]! }
        let live = try await remaining()
        precondition(live.complete && live.processes.map(\.pid) == [unrelated.processIdentifier])
        result = try await AppExit.perform(live, force: true, rounds: 12, interval: 50_000_000, confirmForce: { true }, read: remaining,
                                           send: { AppProcessReader.requestExit($0, scope: siblingScope, force: $1) })
        precondition(result == .stopped && !unrelated.isRunning && unrelated.terminationStatus == SIGKILL)
    }

    static func checkClaudeBrowser() throws {
        let url = URL(string: "https://claude.ai/login")!
        func firstRoute(_ pac: String) -> [String: Any] {
            let script = "function FindProxyForURL(url, host) { return '\(pac)'; }"
            return (CFNetworkCopyProxiesForAutoConfigurationScript(script as CFString, url as CFURL, nil)!.takeRetainedValue() as! [[String: Any]])[0]
        }
        precondition(PACInspector.route(firstRoute("PROXY 127.0.0.1:32101; DIRECT"), provider: .sampleOne) == .selected)
        precondition(PACInspector.route(firstRoute("DIRECT; PROXY 127.0.0.1:32101"), provider: .sampleOne) == .direct)
        precondition(PACInspector.route(firstRoute("PROXY 127.0.0.1:32201"), provider: .sampleOne) == .other)
        precondition(PACInspector.route(firstRoute("SOCKS 127.0.0.1:32102"), provider: .sampleOne) == .selected)
        let route = PACReport(mode: .active, message: "", routes: ["claude.ai": .selected, "challenges.cloudflare.com": .direct]).browserDetails(AppTarget.claudeID)
        precondition(route.contains("challenges.cloudflare.com") && !route.contains("accounts.google.com"))
        let page = try ClaudeLoginCheck.pageResult(0, "403\nchallenge\n")
        precondition(page.contains("Cloudflare"))
        let other = try ClaudeLoginCheck.pageResult(0, "302\n\nhttps://example.test/unsupported-country")
        precondition(other.contains("302"))
        do { _ = try ClaudeLoginCheck.pageResult(0, "302\n\nhttps://claude.ai/region-unavailable"); preconditionFailure("region restriction") } catch is LaunchIssue {}
        print("Claude 的 PAC 首选线路、验证域名与登录页状态检查通过。")
    }

    @MainActor static func checkPACGuide() {
        let id = AppTarget.geminiID
        let url = URL(string: "http://127.0.0.1:32103/proxy.pac?revision=fixture")!
        let settings: [String: Any] = ["ProxyAutoConfigEnable": 1, "ProxyAutoConfigURLString": url.absoluteString]
        let script = "function FindProxyForURL(url, host) { return dnsDomainIs(host, '.google.com') ? 'PROXY 127.0.0.1:32101; DIRECT' : 'DIRECT'; }"
        var loads = 0
        func evaluate(_ app: String, _ config: [String: Any]?, script body: String? = script, owned: Bool = true, full: Bool = true) -> PACReport {
            PACInspector.inspect(app: app, provider: .sampleOne, full: full, settings: config, owns: { $0 == 32103 && owned }, load: { requested in
                precondition(requested == url); loads += 1; return body
            })
        }
        let google = evaluate(id, settings)
        precondition(google.mode == .active && google.routes["accounts.google.com"] == .selected && google.routes["oauth2.googleapis.com"] == .direct)
        precondition(google.missingLogin(id).isEmpty && !google.shouldPause(id, strict: true) && loads == 1)
        precondition(google.routes["dns.google"] == nil && !PACReport.rules(PACSite.sites(for: id), for: .sampleOne).contains("dns.google"))
        let claude = evaluate(AppTarget.claudeID, settings, full: false)
        precondition(claude.routes["accounts.google.com"] == .selected && claude.routes["api.anthropic.com"] == nil)
        precondition(!claude.shouldPause(AppTarget.claudeID, strict: false) && claude.shouldPause(AppTarget.claudeID, strict: true))
        precondition(PACReport.rules(claude.missingLogin(AppTarget.claudeID), for: .sampleOne) == "||claude.ai^")
        let optionalOnly = evaluate(AppTarget.claudeID, settings, script: "function FindProxyForURL(u,h){return h=='claude.ai'?'PROXY 127.0.0.1:32101':'DIRECT';}")
        precondition(optionalOnly.routes["accounts.google.com"] == .direct && !optionalOnly.shouldPause(AppTarget.claudeID, strict: true))
        for app in AppTarget.presets {
            let sites = PACSite.sites(for: app.id)
            precondition(Set(sites.map(\.host)).count == sites.count && sites.contains { $0.use == .login } && sites.contains { $0.use == .service })
            let rules = PACReport.rules(sites + sites, for: .sampleTwo).split(separator: "\n")
            precondition(rules.count == sites.filter { $0.use != .dedicated }.count && rules.allSatisfy { $0.hasPrefix("||") && $0.hasSuffix("^") })
            precondition(!rules.contains { $0.contains("localhost") || $0.contains("127.0.0.1") || $0.contains("::1") })
        }
        let custom = Provider(client: AppTarget(id: "local.pac.example", name: "Example", path: "/missing"), http: nil, socks: nil)
        precondition(PACReport.rules(claude.missingLogin(AppTarget.claudeID), for: custom) == "claude.ai")
        let previous = loads
        for (config, expected): ([String: Any]?, PACReport.Mode) in [(nil, .unknown), ([:], .inactive), (["HTTPEnable": 1], .inactive), (["ProxyAutoDiscoveryEnable": 1], .unknown), (["__SCOPED__": ["en0": settings]], .unknown), (["ProxyAutoConfigEnable": 1, "ProxyAutoConfigURLString": "https://example.org/rules.pac"], .unknown)] {
            let result = evaluate(id, config)
            precondition(result.mode == expected && !result.shouldPause(id, strict: true))
        }
        precondition(evaluate(id, settings, owned: false).mode == .unknown && loads == previous)
        precondition(evaluate(id, settings, script: nil).mode == .unknown)
        let broken = evaluate(id, settings, script: "this is not valid JavaScript(")
        precondition(broken.routes["accounts.google.com"] == .unknown && !broken.shouldPause(id, strict: true))
        let suite = "local.proxylaunchpad.pac." + UUID().uuidString
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }
        let advisor = PACAdvisor(defaults)
        precondition(!advisor.strict); advisor.strict = true
        precondition(PACAdvisor(defaults).strict)
        print("四应用 PAC 分类、首选规则与通配命中、登录暂停、未识别模式和复制范围检查通过。")
    }

    @MainActor static func checkGeminiRouteRepair() async throws {
        precondition(Provider.sampleOne.relayArguments(mode: .geminiOnly, ownedSOCKS: true) == ["serve-gemini", "32101", "32102"])
        precondition(Provider.sampleOne.relayArguments(mode: .geminiOnly, ownedSOCKS: false) == ["serve-gemini", "32101", "0"])
        for mode in [RoutingMode.application, .transparent] { precondition(Provider.sampleOne.relayArguments(mode: mode, ownedSOCKS: true).first == "serve") }
        let timeout = GeminiRouteIssue(result: "TIMEOUT TLS", explicitProxy: false)
        var sequence = [String]()
        try await RoutingSession.verifyGeminiRoute(usingBackup: false, canSwitch: true) { backup in
            sequence.append(backup ? "probe SOCKS5" : "probe HTTP")
            if !backup { throw timeout }
        } switchRoute: { sequence.append("change relay") }
        precondition(sequence == ["probe HTTP", "change relay", "probe SOCKS5"])
        for (usingBackup, canSwitch, result, expected) in [(true, true, "TIMEOUT TLS", 1), (false, true, "HTTP 403", 1), (false, false, "TIMEOUT CONNECT", 1), (false, true, "TIMEOUT RESPONSE", 2)] {
            var count = 0
            do {
                try await RoutingSession.verifyGeminiRoute(usingBackup: usingBackup, canSwitch: canSwitch) { backup in
                    count += 1
                    throw GeminiRouteIssue(result: result, explicitProxy: false, socksRetry: backup)
                } switchRoute: {}
                preconditionFailure("failed probe must prevent launch")
            } catch let last as GeminiRouteIssue {
                precondition(count == expected && last.socksRetry == (usingBackup || count == 2))
            }
        }
        print("Gemini 专用线路的端口归属、重试顺序和二次失败检查通过。")
    }

    @MainActor static func checkLaunchJournal() async throws {
        let suite = "local.proxylaunchpad.journal-tests." + UUID().uuidString
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }
        let model = Launcher(defaults: defaults, presets: Provider.samples)
        let journal = model.journal
        let gemini = AppTarget.presets.first { $0.id == AppTarget.geminiID }!
        let trace = journal.begin(gemini, provider: .sampleOne, mode: .geminiOnly)
        let session = RoutingSession(.sampleOne, [gemini], mode: .geminiOnly)
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(suite, isDirectory: true)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let fixture = folder.appendingPathComponent("probe")
        let script = #"""
        #!/bin/sh
        test "$1" = gemini-endpoint-trace || exit 2
        if test "$#" = 2; then
            echo 'PROGRESS HTTP 400'
            exit 0
        fi
        echo 'PROGRESS DNS START'
        echo 'Cookie: sensitive-journal-fixture'
        if test -e "$0.switched"; then
            echo 'TIMEOUT DNS'
        else
            echo 'PROGRESS DNS OK'
            echo 'PROGRESS TLS START'
            ticks=0
            while test ! -e "$0.live" && test "$ticks" -lt 100; do sleep 0.02; ticks=$((ticks+1)); done
            test -e "$0.live" || exit 2
            echo 'TIMEOUT TLS'
        fi
        exit 1
        """#
        try Data(script.utf8).write(to: fixture)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: fixture.path)
        let subscription = journal.$attempts.sink { records in
            if records.first?.state == .running, records.first?.entries.last?.message == "探针开始 TLS 握手" {
                _ = FileManager.default.createFile(atPath: fixture.appendingPathExtension("live").path, contents: Data())
            }
        }
        defer { subscription.cancel() }
        try await session.checkTokenService(fixture, port: "7", trace: trace)
        do {
            try await RoutingSession.verifyGeminiRoute(usingBackup: false, canSwitch: true, trace: trace) { backup in
                try await session.checkTokenService(fixture, backup: backup, trace: trace)
            } switchRoute: {
                let live = journal.attempts[0]
                precondition(live.state == .running && live.plainText.contains("TIMEOUT TLS"))
                precondition(!live.plainText.contains("第 2 次"))
                try Data().write(to: fixture.appendingPathExtension("switched"))
            }
            preconditionFailure("both failed probes must abort")
        } catch let failure as GeminiRouteIssue {
            precondition(failure.result == "TIMEOUT DNS" && !trace.reachedNativeApp)
            await session.stop(trace: trace)
            trace.finish(.failed, "本次启动失败")
        }
        let attempt = journal.attempts[0]
        var remaining = attempt.plainText[...]
        for marker in ["空请求收到 HTTP 400", "第 1 次，HTTP", "探针已取得 DNS 解析结果", "探针开始 TLS 握手", "TIMEOUT TLS", "切换至备用 SOCKS5", "第 2 次，SOCKS5", "探针开始 DNS 解析", "TIMEOUT DNS", "开始清理会话", "网络组件已退出", "本次启动失败"] {
            guard let found = remaining.range(of: marker) else { preconditionFailure("missing or out of order: \(marker)") }
            remaining = remaining[found.upperBound...]
        }
        precondition(attempt.entries.map(\.milliseconds) == attempt.entries.map(\.milliseconds).sorted())
        let board = NSPasteboard.withUniqueName()
        defer { board.releaseGlobally() }
        precondition(attempt.copy(to: board) && board.string(forType: .string) == attempt.plainText)
        let restored = LaunchJournal(defaults).attempts[0]
        precondition(restored.id == trace.id && restored.plainText == attempt.plainText)

        let secret = "sensitive-journal-fixture"
        precondition(!attempt.plainText.contains(secret))
        let custom = AppTarget(id: suite, name: secret, path: "/\(secret)/missing.app")
        model.request(custom)
        let rejected = journal.attempts[0]
        precondition(model.hasError && !model.busy && model.errorAttemptID == rejected.id)
        precondition(rejected.state == .failed && rejected.subject.contains("自定义 App") && !rejected.plainText.contains(secret))
        let privateVPN = Provider(client: custom, http: 4330, socks: nil)
        let retry = journal.begin(custom, provider: privateVPN, mode: .application, action: "重试")
        for error: Error in [GeminiRouteIssue(result: "HTTP 403\ncode=\(secret)", explicitProxy: false),
                             LaunchIssue("/\(secret) 回跳 Cookie: \(secret)"), NSError(domain: secret, code: 7, userInfo: [NSLocalizedDescriptionKey: secret])] {
            retry.note(LaunchTrace.failure(error))
        }
        trace.followUp("过期的回调")
        let pending = journal.attempts[0]
        precondition(pending.id == retry.id && !pending.plainText.contains(secret) && !pending.plainText.contains("过期的回调"))
        precondition(pending.provider == "本机代理" && LaunchJournal(defaults).attempts[0].state == .interrupted)
        precondition(journal.attempts.first { $0.id == trace.id }?.plainText == attempt.plainText)
        let stored = defaults.persistentDomain(forName: suite)!.values.compactMap { $0 as? Data }
        precondition(stored.allSatisfy { $0.range(of: Data(secret.utf8)) == nil })

        retry.reachedNativeInstance(existing: false)
        retry.finish(.completed, "启动完成")
        let next = journal.begin(nil, provider: .sampleTwo, mode: .transparent, action: "验证连接")
        retry.followUp("原生连接已确认", .pass)
        precondition(journal.attempts[1].entries.last?.message == "原生连接已确认" && !journal.attempts[0].plainText.contains("原生连接已确认"))
        for index in 0..<(LaunchJournal.lineLimit + 3) { next.note("测试阶段 \(index)") }
        precondition(journal.attempts[0].entries.count == LaunchJournal.lineLimit && journal.attempts[0].omitted == 4)
        precondition(journal.attempts[0].plainText.contains("已略去 4 条") && journal.attempts[0].entries.last?.message == "测试阶段 162")
        for _ in 0..<LaunchJournal.attemptLimit { journal.begin(nil, provider: .sampleTwo, mode: .application).finish(.cancelled, "已取消") }
        precondition(journal.attempts.count == LaunchJournal.attemptLimit && LaunchJournal(defaults).attempts.allSatisfy { $0.state == .cancelled })
        print("启动日志的双探测、实时状态、清理、独立复制、隐私、限长与历史恢复检查通过。")
    }

    @MainActor static func checkBridgeStartup() async throws {
        let identity = "L4HJT32Z59\tcom.interceptsuite.ProxyBridge.extension (4.1.3/10)\textension"
        let disabled = "\t*\t" + identity + "\t[activated disabled]"
        let enabled = "*\t*\t" + identity + "\t[activated enabled]"
        let corporate = "*\t*\tAH4XFXJ7DK\tcom.fortinet.forticlient.macos.vpn.nwextension (7.0)\tvpnprovider\t[activated enabled]"
        precondition(BridgeRegistration.parse(corporate + "\n" + disabled) == .disabled)
        precondition(BridgeRegistration.parse(disabled + "\n" + enabled) == .enabled)
        precondition(BridgeRegistration.parse(corporate) == .undetermined)
        precondition(BridgeRegistration.parse("*\t*\tWRONGTEAM\tcom.interceptsuite.ProxyBridge.extension (4.1.3/10) ext [activated enabled]") == .undetermined)
        var states: [BridgeRegistration] = [.disabled, .undetermined, .enabled]
        var prompted = 0
        try await BridgeRegistration.waitIfDisabled(timeout: 1, interval: 1_000_000, read: { states.removeFirst() }) { prompted += 1 }
        precondition(states.isEmpty && prompted == 1)
        for status in [BridgeRegistration.enabled, .undetermined] {
            try await BridgeRegistration.waitIfDisabled(read: { status }) { preconditionFailure("blocked first-time activation or enabled extension") }
        }
        do {
            try await BridgeRegistration.waitIfDisabled(timeout: 0, read: { .disabled }) {}
            preconditionFailure("started while disabled")
        } catch is LaunchIssue {}
        let cancelled = Task {
            try await BridgeRegistration.waitIfDisabled(interval: 1_000_000, read: { .disabled }) {}
        }
        cancelled.cancel()
        do { try await cancelled.value; preconditionFailure("ignored cancellation") } catch is CancellationError {}

        let attempt = "warning: The tunnel stopped before it was ready. macOS says: VPN配置所使用的VPN App尚未安装 (NEVPNConnectionErrorDomain 14)"
        let ready = "Redirecting traffic. Press Ctrl+C to stop."
        let failure = "ERROR: The tunnel still does not start."
        for terminal in [ready, failure] {
            var seenReady = false
            let command = "printf '%s\\n' \"$1\"; read proceed; printf '%s\\n' \"$2\"; read done"
            let child = try Child(URL(fileURLWithPath: "/bin/sh"), ["-c", command, "fixture", attempt, terminal], filter: { BridgeSupervisor.publicLine($0, relayPort: 24000) }) { seenReady = $0 == ready }
            defer { child.stop() }
            let session = RoutingSession(.sampleOne, [], mode: .geminiOnly)
            try await session.wait(3, child: child) { child.messages.startupWarning != nil }
            precondition(child.lastError == nil && !seenReady)
            try child.write(Data("retry\n".utf8))
            if terminal == ready {
                try await session.wait(3, child: child) { seenReady }
                precondition(child.messages.startupWarning == nil && child.lastError == nil)
            } else {
                do { try await session.wait(3, child: child) { seenReady }; preconditionFailure("accepted failed repair") }
                catch let error as LaunchIssue { precondition(error.message.contains("错误 14")) }
            }
        }
        var partial = ChildMessages()
        partial.receive("warning: 1 rule(s) were rejected by the extension (invalid fields)")
        partial.receive(ready)
        precondition(partial.error != nil)
        print("扩展开关、取消、恢复后就绪、错误 14 与部分规则拒绝检查通过。")
    }

    static func checkClientEvidence() throws {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: file) }
        let prefix = "[bootPreconnect] proxy for https://claude.ai resolved in 3 ms "
        try Data((prefix + "(proxied)\n").utf8).write(to: file)
        let cursor = ClaudeLogCursor(file: file)
        precondition(cursor.current() == nil)
        let handle = try FileHandle(forWritingTo: file)
        try handle.seekToEnd()
        try handle.write(contentsOf: Data((prefix + "(direct)\n").utf8))
        precondition(cursor.current() == .direct)
        try handle.close()
        try Data((prefix + "(proxied)\n").utf8).write(to: file, options: .atomic)
        precondition(cursor.current() == .proxied)
        let address = "example.invalid:443 via HTTP 127.0.0.1:24000"
        precondition(BridgeSupervisor.publicLine("[time] TCP Gemini -> " + address, relayPort: 24000) == "GEMINI PROXY")
        for line in ["[time] TCP Google Chrome -> " + address, "[time] TCP Gemini -> loopback:80 via Direct", "[time] TCP Gemini -> " + address + "1", "[time] UDP Gemini -> " + address] {
            precondition(BridgeSupervisor.publicLine(line, relayPort: 24000) == nil)
        }
    }

    @MainActor static func checkPublicDefaults() throws {
        let suite = "local.proxylaunchpad.empty." + UUID().uuidString
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }
        let model = Launcher(defaults: defaults, presets: []) { _, _, _ in preconditionFailure("no launch without a provider") }
        precondition(model.catalog.all.isEmpty && model.provider == .unconfigured)
        model.request(.claude)
        precondition(model.hasError && model.session == nil && !model.busy)
        let sample = Provider(client: Provider.sampleOne.client, http: 32101, socks: nil)
        precondition(!ExitRegion.needsConfirmation("JP", provider: sample))
        precondition(ExitRegion.needsConfirmation("HK", provider: sample) && ExitRegion.needsConfirmation("MO", provider: sample))
        try model.saveProvider(sample, editing: false)
        precondition(model.provider == sample && ProviderCatalog(defaults, presets: []).startup == sample)
        try model.removeProvider(sample)
        precondition(model.provider == .unconfigured && ProviderCatalog(defaults, presets: []).all.isEmpty)
        let loaded = ProviderCatalog(defaults, presets: Provider.samples)
        try loaded.persist(defaults)
        precondition(ProviderCatalog(defaults, presets: []).all.isEmpty)
        let journal = LaunchJournal(defaults)
        journal.begin(nil, provider: .sampleOne, mode: .application).finish(.completed, "完成")
        var previous = journal.attempts
        precondition(!previous[0].plainText.contains(Provider.sampleOne.name))
        previous[0].provider = Provider.sampleOne.name
        defaults.set(try JSONEncoder().encode(previous), forKey: "launch-diagnostics-v1")
        precondition(!LaunchJournal(defaults).attempts[0].plainText.contains(Provider.sampleOne.name))
        print("空清单、首次添加、移除、预设隔离和历史日志脱敏通过。")
    }

    @MainActor static func checkProviderLifecycle(browser: AppTarget) throws {
        let suite = "local.proxylaunchpad.tests." + UUID().uuidString
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }
        precondition(ProviderCatalog(defaults, presets: Provider.samples).all == Provider.samples)
        precondition(ProviderCatalog(defaults, presets: Provider.samples).startup == .sampleOne)
        defaults.set("sample-two", forKey: "provider")
        let model = Launcher(defaults: defaults, presets: Provider.samples)
        precondition(model.mode == .application)
        model.setMode(.transparent)
        precondition(model.mode == .transparent && Launcher(defaults: defaults, presets: Provider.samples).mode == .application)
        model.setMode(.application)
        precondition(model.provider == .sampleTwo)
        model.select(.sampleOne)
        precondition(model.provider == .sampleOne && Launcher(defaults: defaults, presets: Provider.samples).provider == .sampleTwo)

        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(suite)
        defer { try? FileManager.default.removeItem(at: folder) }
        let bundle = folder.appendingPathComponent("Sample VPN.app")
        let macOS = bundle.appendingPathComponent("Contents/MacOS")
        try FileManager.default.createDirectory(at: macOS, withIntermediateDirectories: true)
        let info = ["CFBundleIdentifier": suite, "CFBundleExecutable": "Sample", "CFBundleName": "Sample VPN", "CFBundlePackageType": "APPL"]
        try PropertyListSerialization.data(fromPropertyList: info, format: .xml, options: 0).write(to: bundle.appendingPathComponent("Contents/Info.plist"))
        let executable = macOS.appendingPathComponent("Sample")
        try FileManager.default.copyItem(at: URL(fileURLWithPath: "/usr/bin/true"), to: executable)
        var selected = try Provider.custom(at: bundle)
        precondition(selected.primary == nil && selected.url != nil)
        precondition(selected.owns(executable.path, port: 4330) && !selected.owns("/tmp/other", port: 4330))
        var preset = selected
        preset.http = 32101
        preset.socks = 32102
        preset.profile = Provider.sampleOne.profile
        precondition(preset.owns(executable.path, port: 32103) && !preset.owns(executable.path, port: 32101))
        let helper = bundle.appendingPathComponent("Contents/Resources/http").path
        precondition(preset.owns(helper, port: 32101) && !preset.owns(helper, port: 32102))
        precondition(!preset.owns("/tmp/other/Contents/Resources/http", port: 32101))
        try model.saveProvider(selected, editing: false)
        precondition((try? model.saveProvider(selected, editing: false)) == nil)
        precondition(model.catalog.all.count == 3)
        try model.setDefaultProvider(selected.id)
        precondition(model.provider == .sampleOne && Launcher(defaults: defaults, presets: Provider.samples).provider.id == selected.id)
        let settings: [String: Any] = ["HTTPEnable": 1, "HTTPProxy": "elsewhere", "HTTPPort": 4330, "SOCKSEnable": 1, "SOCKSProxy": "127.0.0.1", "SOCKSPort": 4340]
        let detected = ProviderDiscovery.discover(selected, settings: settings) { $0 == 4340 }
        precondition(detected.http == nil && detected.socks == 4340)
        precondition(ProviderDiscovery.discover(selected, settings: settings) { _ in false }.primary == nil)
        let localPAC: [String: Any] = ["ProxyAutoConfigEnable": 1, "ProxyAutoConfigURLString": "http://127.0.0.1:4341/config"]
        precondition(!RouteChecks.proxyConflict(localPAC, selected, ownsPAC: { $0 == 4341 }))
        precondition(RouteChecks.proxyConflict(localPAC, selected))
        let validPort = try Provider.port(" 4340 ")
        precondition(validPort == 4340)
        for invalid in ["0", "65536", "-1", "http://remote", "12.1", "abc"] {
            do { _ = try Provider.port(invalid); preconditionFailure("invalid port") } catch is LaunchIssue { }
        }

        selected.http = Provider.sampleOne.http
        selected.socks = 4340
        try model.saveProvider(selected, editing: true)
        let persisted = ProviderCatalog(defaults, presets: Provider.samples)
        precondition(persisted.startup == selected)
        let plan = try RoutePlan(provider: selected, apps: [browser], port: 24001, providers: persisted.all)
        precondition(plan.match.components(separatedBy: ";").contains(browser.id))
        precondition(plan.blockedPorts.contains(Provider.sampleTwo.http!) && !plan.blockedPorts.contains(selected.http!))
        let other = try RoutePlan(provider: .sampleTwo, apps: [], port: 24001, providers: persisted.all)
        precondition(other.blockedPorts.contains(4340))
        do { _ = try RoutePlan(provider: selected, apps: [selected.client], port: 24001); preconditionFailure("provider as target") } catch is LaunchIssue { }
        model.select(selected)
        try model.removeProvider(selected)
        precondition(model.provider == .sampleOne && Launcher(defaults: defaults, presets: Provider.samples).catalog.all == Provider.samples)
        precondition(ProviderCatalog(defaults, presets: Provider.samples).startup == .sampleOne)
    }
}
