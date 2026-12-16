import AppKit
import Darwin
import Foundation

struct AppProcess: Hashable, Sendable {
    let pid: pid_t
    let seconds: UInt64
    let microseconds: UInt64
    let path: String
}

struct AppProcessScope: Hashable, Sendable {
    let id: String
    let root: String
    let executable: String
    let kernelRoot: String

    init?(_ app: AppTarget, excluding providers: [Provider]) {
        let reserved = [Engine.id, "local.proxylaunchpad.mac", Bundle.main.bundleIdentifier].compactMap { $0 } + LocalProviderSettings.current.reservedIDs
        guard !reserved.contains(app.id), !providers.contains(where: { $0.id == app.id }),
              let url = app.url?.resolvingSymlinksInPath(), url.pathExtension.lowercased() == "app",
              let bundle = Bundle(url: url), bundle.bundleIdentifier == app.id,
              let main = bundle.executableURL?.resolvingSymlinksInPath(), main.path.hasPrefix(url.path + "/Contents/") else { return nil }
        let reservedRoots = (providers.compactMap(\.url) + [Engine.url, Bundle.main.bundleURL])
            .filter { $0.pathExtension.lowercased() == "app" }.map { $0.resolvingSymlinksInPath().path }
        guard !reservedRoots.contains(where: { url.path == $0 || url.path.hasPrefix($0 + "/") || $0.hasPrefix(url.path + "/") }),
              let physical = realpath(url.path, nil) else { return nil }
        defer { free(physical) }
        id = app.id
        root = url.path
        executable = main.path
        kernelRoot = String(cString: physical)
    }

    func contains(_ path: String) -> Bool { path.hasPrefix(root + "/Contents/") }

    func processes(in candidates: [AppProcess: pid_t], remembered: Set<AppProcess>) -> Set<AppProcess> {
        let local = candidates.filter { contains($0.key.path) }
        var owned = Set(local.keys.filter { process in
            if process.path == executable || remembered.contains(process) { return true }
            let relative = process.path.dropFirst(root.count + "/Contents/".count)
            if relative.hasPrefix("Helpers/"), !relative.dropFirst("Helpers/".count).contains("/") { return true }
            if relative.hasPrefix("Frameworks/"),
               relative.hasSuffix("/Helpers/chrome_crashpad_handler") || relative.hasSuffix("/Helpers/browser_crashpad_handler") { return true }
            let privateDirectories = ["Frameworks/", "Helpers/", "XPCServices/", "PlugIns/", "Library/LoginItems/"]
            return privateDirectories.contains(where: relative.hasPrefix) &&
                [".app/Contents/MacOS/", ".xpc/Contents/MacOS/", ".appex/Contents/MacOS/"].contains(where: relative.contains)
        })
        while true {
            let parents = Set(owned.map(\.pid))
            let children = local.keys.filter { !owned.contains($0) && parents.contains(local[$0]!) }
            if children.isEmpty { return owned }
            owned.formUnion(children)
        }
    }
}

struct AppProcessState: Equatable, Sendable {
    let scope: AppProcessScope
    let processes: Set<AppProcess>
    let complete: Bool
    var main: Set<AppProcess> { processes.filter { $0.path == scope.executable } }
    var stopped: Bool { complete && processes.isEmpty }
    func covers(_ other: Self) -> Bool {
        scope == other.scope && complete && other.complete && other.processes.isSubset(of: processes)
    }
    var label: String {
        if !main.isEmpty { return complete ? "运行中" : "运行中（部分后台进程待确认）" }
        if !complete { return "进程状态待确认" }
        if !processes.isEmpty { return "后台运行（\(processes.count) 个进程）" }
        return "未运行"
    }
}

actor AppProcessReader {
    private var known = [AppProcessScope: Set<AppProcess>]()

    private func userPIDs() throws -> [pid_t] {
        let stride = MemoryLayout<pid_t>.stride
        let needed = proc_listpids(UInt32(PROC_UID_ONLY), geteuid(), nil, 0)
        guard needed > 0 else { throw AppExitIssue.unavailable }
        var capacity = Int(needed) / stride + 32
        for _ in 0..<3 {
            var ids = [pid_t](repeating: 0, count: capacity)
            let bytes = ids.withUnsafeMutableBytes { proc_listpids(UInt32(PROC_UID_ONLY), geteuid(), $0.baseAddress, Int32($0.count)) }
            guard bytes > 0 else { throw AppExitIssue.unavailable }
            if Int(bytes) < capacity * stride { return Array(ids.prefix(Int(bytes) / stride)) }
            capacity *= 2
        }
        throw AppExitIssue.unavailable
    }

    private static func info(_ pid: pid_t) -> proc_bsdinfo? {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.stride)
        guard pid > 1, pid != getpid(), proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size else { return nil }
        return info
    }

    private static func process(_ pid: pid_t, path: String, info: proc_bsdinfo) -> AppProcess {
        AppProcess(pid: pid, seconds: info.pbi_start_tvsec, microseconds: info.pbi_start_tvusec,
                   path: URL(fileURLWithPath: path).resolvingSymlinksInPath().path)
    }

    func read(_ scopes: [AppProcessScope]) throws -> [String: AppProcessState] {
        guard !scopes.isEmpty else { return [:] }
        let ordered = scopes.sorted { $0.root.count > $1.root.count }
        var candidates = [AppProcessScope: [AppProcess: pid_t]]()
        var unreadable = Set<pid_t>()
        var incomplete = Set<AppProcessScope>()
        var buffer = [CChar](repeating: 0, count: 4096)
        for pid in try userPIDs() where pid > 1 && pid != getpid() {
            guard proc_pidpath(pid, &buffer, UInt32(buffer.count)) > 0 else {
                if errno != ESRCH { unreadable.insert(pid) }
                continue
            }
            let path = String(cString: buffer)
            guard let scope = ordered.first(where: { $0.contains(path) || path.hasPrefix($0.kernelRoot + "/Contents/") }) else { continue }
            guard let info = Self.info(pid) else {
                if errno != ESRCH { incomplete.insert(scope); unreadable.insert(pid) }
                continue
            }
            guard info.pbi_uid == geteuid(), info.pbi_status != UInt32(SZOMB) else { continue }
            let item = Self.process(pid, path: path, info: info)
            candidates[scope, default: [:]][item] = pid_t(info.pbi_ppid)
        }
        if !unreadable.isEmpty {
            for app in NSWorkspace.shared.runningApplications where unreadable.contains(app.processIdentifier) && !app.isTerminated {
                guard let root = app.bundleURL?.resolvingSymlinksInPath().path else { continue }
                if let scope = ordered.first(where: { $0.root == root || $0.contains(root) }) { incomplete.insert(scope) }
            }
        }
        var result = [String: AppProcessState]()
        for scope in scopes {
            let previous = known[scope] ?? []
            let local = candidates[scope] ?? [:]
            let owned = scope.processes(in: local, remembered: previous)
            let uncertain = previous.filter { unreadable.contains($0.pid) }
            known[scope] = owned.union(uncertain)
            let complete = uncertain.isEmpty && !incomplete.contains(scope) && local.count == owned.count
            result[scope.id] = AppProcessState(scope: scope, processes: owned, complete: complete)
        }
        return result
    }

    private static func matches(_ process: AppProcess) -> Bool {
        guard let info = info(process.pid), info.pbi_uid == geteuid(), info.pbi_status != UInt32(SZOMB),
              process.seconds == info.pbi_start_tvsec, process.microseconds == info.pbi_start_tvusec else { return false }
        var buffer = [CChar](repeating: 0, count: 4096)
        guard proc_pidpath(process.pid, &buffer, UInt32(buffer.count)) > 0 else { return false }
        return URL(fileURLWithPath: String(cString: buffer)).resolvingSymlinksInPath().path == process.path
    }

    @MainActor static func requestExit(_ process: AppProcess, scope: AppProcessScope, force: Bool) {
        guard scope.contains(process.path), matches(process) else { return }
        if let app = NSRunningApplication(processIdentifier: process.pid), !app.isTerminated,
           app.executableURL?.resolvingSymlinksInPath().path == process.path,
           let root = app.bundleURL?.resolvingSymlinksInPath().path,
           (root == scope.root && app.bundleIdentifier == scope.id) || scope.contains(root), matches(process) {
            let accepted = force ? app.forceTerminate() : app.terminate()
            if accepted { return }
        }
        if process.path == scope.executable && !force { return }
        var port = mach_port_name_t(MACH_PORT_NULL)
        guard task_name_for_pid(mach_task_self_, process.pid, &port) == KERN_SUCCESS else { return }
        defer { mach_port_deallocate(mach_task_self_, port) }
        var token = audit_token_t()
        let capacity = MemoryLayout<audit_token_t>.size / MemoryLayout<integer_t>.size
        var count = mach_msg_type_number_t(capacity)
        let status = withUnsafeMutablePointer(to: &token) { pointer in
            pointer.withMemoryRebound(to: integer_t.self, capacity: capacity) {
                task_info(port, task_flavor_t(TASK_AUDIT_TOKEN), $0, &count)
            }
        }
        guard status == KERN_SUCCESS, count == capacity, matches(process) else { return }
        _ = proc_signal_with_audittoken(&token, force ? SIGKILL : SIGTERM)
    }
}

enum AppExitIssue: LocalizedError {
    case unavailable
    var errorDescription: String? { "进程归属或退出状态待确认，请稍后重试。" }
}

enum AppExitResult: Equatable {
    case stopped, stillRunning(AppProcessState), reopened, cancelled, unverified
}

@MainActor enum AppExit {
    static func perform(_ initial: AppProcessState, force: Bool, rounds: Int = 36, interval: UInt64 = 350_000_000,
                        confirmForce: () -> Bool = { false },
                        read: () async throws -> AppProcessState, send: (AppProcess, Bool) -> Void) async throws -> AppExitResult {
        guard !force || initial.complete else { throw AppExitIssue.unavailable }
        if force && !initial.stopped && !confirmForce() { return .cancelled }
        var sent = Set<AppProcess>()
        var emptyReads = 0
        for index in 0...rounds {
            try Task.checkCancellation()
            let current = try await read()
            try Task.checkCancellation()
            guard current.scope == initial.scope else { throw AppExitIssue.unavailable }
            guard current.main.isSubset(of: initial.main) else { return .reopened }
            if !current.complete && (force || current.main.isEmpty) { throw AppExitIssue.unavailable }
            emptyReads = current.stopped ? emptyReads + 1 : 0
            if emptyReads == 2 { return .stopped }
            if index == rounds {
                guard current.complete, !current.stopped else { throw AppExitIssue.unavailable }
                return .stillRunning(current)
            }
            let eligible = force || current.main.isEmpty ? current.processes : current.main
            for process in eligible.intersection(initial.processes).subtracting(sent) {
                send(process, force)
                sent.insert(process)
            }
            try await Task.sleep(nanoseconds: interval)
        }
        throw AppExitIssue.unavailable
    }

    static func confirmedStopped(interval: UInt64 = 350_000_000, allStopped: () async throws -> Bool) async throws -> Bool {
        guard try await allStopped() else { return false }
        try await Task.sleep(nanoseconds: interval)
        return try await allStopped()
    }
}
