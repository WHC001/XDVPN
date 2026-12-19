import AppKit
import Darwin.POSIX.net
import Foundation
import SwiftUI
import XDVPNCore

/// 高频流量采样独立于 VPNController，避免每秒采样触发整个主窗口的
/// `VPNController.objectWillChange`。SwiftUI 中只有诊断区域需要观察它；
/// 状态栏也直接订阅这一份合并后的快照。
struct TrafficSnapshot: Equatable, Sendable {
    var bytesIn: UInt64 = 0
    var bytesOut: UInt64 = 0
    var bytesInRate: UInt64 = 0
    var bytesOutRate: UInt64 = 0
}

@MainActor
final class TrafficMonitor: ObservableObject {
    @Published private(set) var snapshot = TrafficSnapshot()

    func update(_ next: TrafficSnapshot) {
        guard snapshot != next else { return }
        snapshot = next
    }

    func reset() {
        update(TrafficSnapshot())
    }

    func resetRates() {
        var next = snapshot
        next.bytesInRate = 0
        next.bytesOutRate = 0
        update(next)
    }
}

/// 总控。v0.3 相比 v0.2 大幅瘦身：
/// - 删掉 HealthChecker（1Hz 轮询路由表的复杂逻辑不再需要 —— def1 路由天然可恢复）
/// - 删掉 LifecycleWatcher（sleep 处理直接塞 init，没必要单起一个 class）
/// - 删掉 AutoReconnector（自动重连是独立 feature，v0.3 先不做；用户手动重连也是 2 秒的事）
/// - 删掉 needsRepair / intent / StatusDot / statusLockedUntil 等过度设计
///
/// 现在就是一个普通的 ObservableObject：
/// - init 时跑一次 cleanup（self-heal）
/// - connect 前再跑一次 cleanup（确保干净起点）
/// - 2s Timer 轮询 pid，发现异常死亡 → 自动 cleanup
/// - willSleep → 同步 cleanup
@MainActor
final class VPNController: ObservableObject {
    // MARK: - 表单

    // 这些字段属于「当前账户」。任何一次编辑都要回写到 profiles 里，
    // 保证切换账户时不会丢掉还没连接过的改动。
    @Published var protocolName: String = "anyconnect" {
        didSet {
            formFieldChanged()
            // EasyConnect 引擎不创建 utun，只能通过本地 SOCKS5 工作，
            // 另外两种内核模式对它没有意义。
            if engine == .easyconnect, runningMode != .proxy {
                runningMode = .proxy
            }
        }
    }
    @Published var server: String = "" {
        didSet { formFieldChanged() }
    }
    /// 服务端端口，仅 EasyConnect 引擎使用；openconnect 的端口写在服务器地址里。
    @Published var serverPort: Int = 443 {
        didSet { formFieldChanged() }
    }
    /// 认证组，可选。服务器登录页有「组」下拉框时才需要填。
    @Published var authGroup: String = "" {
        didSet { formFieldChanged() }
    }
    @Published var user: String = "" {
        didSet { formFieldChanged() }
    }
    @Published var password: String = ""
    @Published var rememberPassword: Bool = true {
        didSet { formFieldChanged() }
    }
    /// 信任服务器证书：首次连接自动记录指纹，之后只接受同一张证书。
    @Published var trustServerCertificate: Bool = false {
        didSet { formFieldChanged() }
    }
    /// 认证需要二次验证码：手动连接前弹窗输入，自动连接会跳过该账户。
    @Published var requiresOTP: Bool = false {
        didSet { formFieldChanged() }
    }
    /// 自定义 DNS 服务器（IPv4，逗号/空格分隔）。空 = 不指定，沿用服务器下发/系统 DNS。
    @Published var dnsServers: String = "" {
        didSet { formFieldChanged() }
    }

    // MARK: - 多账户

    /// 账户列表：每个账户 = 表单里除密码外的全部字段。
    @Published private(set) var profiles: [VPNProfile] = []
    @Published private(set) var selectedProfileID: UUID?
    /// 启动时自动连接 —— 远程维护机器场景：开机/重启后无需人工操作即可上线
    @Published var autoConnectOnLaunch: Bool = false {
        didSet { UserDefaults.standard.set(autoConnectOnLaunch, forKey: "xdvpn.autoConnectOnLaunch") }
    }

    // MARK: - Wi-Fi 按需连接

    @Published var wifiOnDemandEnabled: Bool = false {
        didSet {
            UserDefaults.standard.set(wifiOnDemandEnabled, forKey: "xdvpn.wifiOnDemand.enabled")
            guard !isLoadingPrefs else { return }
            if wifiOnDemandEnabled {
                _ = refreshCurrentWiFiSSID()
                _ = applyWiFiOnDemandPolicy(trigger: "启用 Wi-Fi 按需连接")
            } else {
                pausedByWiFiPolicy = false
                wifiOnDemandStatusText = "未启用"
            }
        }
    }
    @Published var wifiOnDemandRules: [WiFiOnDemandRule] = [] {
        didSet { saveWiFiOnDemandRules() }
    }
    @Published private(set) var currentWiFiSSID: String?
    @Published private(set) var wifiOnDemandStatusText: String = "未启用"
    @Published private(set) var pausedByWiFiPolicy: Bool = false
    @Published private(set) var wifiSSIDLocationPermissionRequired: Bool = false

    // MARK: - 分流（Split Tunnel）—— 仅在 runningMode == .split 时生效
    @Published var splitPreset10: Bool = true      // 10.0.0.0/8
    @Published var splitPreset172: Bool = true     // 172.16.0.0/12
    @Published var splitPreset192: Bool = false    // 192.168.0.0/16（通常是本地 LAN）
    /// 自定义 CIDR，多行/逗号分隔
    @Published var splitCustom: String = ""
    /// 域名分流后缀列表，一行一个（如 xindong.com），匹配该域名及所有子域名
    @Published var splitDomains: String = ""

    // MARK: - 状态

    @Published private(set) var isConnected: Bool = false {
        didSet {
            // 任何路径让 VPN 断开（手动 / 休眠 / 异常死亡 / 唤醒重连前清理）
            // 都把 SOCKS5 server 同步关掉 —— 它绑的 utun 接口已经无效
            if !isConnected, oldValue {
                socks5.stop()
                socks5Active = false
            }
        }
    }
    @Published private(set) var isBusy: Bool = false
    @Published private(set) var isConnecting: Bool = false
    @Published private(set) var statusText: String = "未连接"
    @Published private(set) var sudoConfigured: Bool = SudoersInstaller.isInstalled

    // MARK: - 诊断信息

    @Published private(set) var connectedAt: Date?
    @Published private(set) var tunnelInterface: String?
    @Published private(set) var tunnelIP: String?
    @Published private(set) var vpnGateway: String?
    @Published private(set) var activeRoutes: [String] = []
    @Published private(set) var dnsProxyActive: Bool = false
    let trafficMonitor = TrafficMonitor()
    var trafficIn: UInt64 { trafficMonitor.snapshot.bytesIn }
    var trafficOut: UInt64 { trafficMonitor.snapshot.bytesOut }
    /// 实时速率（字节/秒）—— 从两次 poll 之间的差值估算。
    /// 这些 computed property 不再触发 VPNController.objectWillChange。
    var trafficInRate: UInt64 { trafficMonitor.snapshot.bytesInRate }
    var trafficOutRate: UInt64 { trafficMonitor.snapshot.bytesOutRate }
    /// 菜单栏标题里是否外显实时速度
    @Published var showSpeedInMenuBar: Bool = false {
        didSet { UserDefaults.standard.set(showSpeedInMenuBar, forKey: "xdvpn.showSpeedInMenuBar") }
    }

    // MARK: - 运行模式（三选一）
    /// 三种模式语义：
    ///   - .proxy   纯代理：openconnect --script-tun + ocproxy 用户态，不动系统状态
    ///   - .split   VPN 分流：标准模式，仅指定 CIDR 走 VPN，其它走本地默认
    ///   - .full    VPN 全局：标准模式，所有流量走 VPN（def1）
    enum RunningMode: String, CaseIterable, Identifiable, Sendable {
        case proxy, split, full
        var id: String { rawValue }

        var label: String {
            switch self {
            case .proxy: return "纯代理模式"
            case .split: return "VPN 分流模式"
            case .full:  return "VPN 全局模式"
            }
        }

        var summary: String {
            switch self {
            case .proxy: return "不动系统路由 / DNS，只暴露 SOCKS5"
            case .split: return "标准 VPN，仅指定网段走隧道"
            case .full:  return "标准 VPN，所有外网流量走隧道"
            }
        }
    }

    @Published var runningMode: RunningMode = .split {
        didSet { UserDefaults.standard.set(runningMode.rawValue, forKey: "xdvpn.runningMode") }
    }

    /// 当前底层进程真实采用的模式。`runningMode` 是用户选择/下次连接模式；
    /// 已连接时清理必须按 activeMode 走，避免切换 UI 后杀错进程族。
    private var activeMode: RunningMode?

    /// 兼容旧调用方：内部代码大量用 useProxyMode/splitEnabled 这两个 bool，
    /// 通过 computed property 派生，保留单一数据源（runningMode）
    var useProxyMode: Bool { runningMode == .proxy }
    /// 当前协议对应的引擎。`protocolName` 是唯一数据源，见 `VPNEngine`。
    var engine: VPNEngine { VPNEngine(protocolName: protocolName) }
    var splitEnabled: Bool {
        get { runningMode == .split }
        set {
            // 兼容旧 UI：拖 split toggle 时只在 kernel 两种模式间切，不动 proxy
            if useProxyMode { return }
            runningMode = newValue ? .split : .full
        }
    }

    // MARK: - SOCKS5 代理（给 Surge / Clash 这类客户端用）
    @Published var socks5Enabled: Bool = true {
        didSet {
            UserDefaults.standard.set(socks5Enabled, forKey: "xdvpn.socks5.enabled")
            applySocks5State()
        }
    }
    @Published var socks5Port: Int = 5180 {
        didSet {
            UserDefaults.standard.set(socks5Port, forKey: "xdvpn.socks5.port")
            applySocks5State()
        }
    }
    @Published private(set) var socks5Active: Bool = false
    @Published private(set) var socks5Error: String?

    private let socks5 = Socks5Proxy()

    // MARK: - 私有

    private var lastTrafficSample: (inBytes: UInt64, outBytes: UInt64, at: Date)?
    private var pollTimer: Timer?
    private var connectionTask: Task<Void, Never>?
    private var connectionAttemptID: UUID?
    private var startupCleanupTask: Task<String?, Never>?

    // 自动重连：纯决策逻辑在 XDVPNCore.ReconnectPolicy（已单测），
    // 这里只持有它 + 退避计时器 + 「是否处于自动重连流程」标志。
    private var policy = ReconnectPolicy()
    private var autoReconnectTimer: Timer?
    /// 区分本次 connect 是自动重连发起（失败要推进退避）还是用户手动（失败就停）
    private var isAutoReconnecting = false

    // 网络可达性：NWPathMonitor 驱动，供「等网就绪再重连」门控与换网检测
    private let pathMonitor = NetworkPathMonitor()
    private var networkSatisfied = true
    private var changeDetector = NetworkChangeDetector()
    private let wifiSSIDReader = WiFiSSIDReader()
    private var lastObservedSSID: String?
    private var hasObservedSSID = false
    private var wifiSSIDFallbackInFlight = false
    private var lastWiFiSSIDFallbackStartedAt: Date?

    // 黑洞检测（full 模式）：跟踪入站字节是否长期停滞
    private var lastInboundBytes: UInt64 = 0
    private var lastInboundChangeAt: Date?
    private var hadInboundEverSinceConnect = false

    private var sleepObserver: NSObjectProtocol?
    private var wakeObserver: NSObjectProtocol?
    /// 睡前是否连着 → 醒来自动重连
    private var shouldReconnectAfterWake = false
    private var isLoadingPrefs = false
    /// 正在把账户灌进表单时，跳过字段 didSet 的回写，避免覆盖账户列表
    private var isApplyingProfile = false

    /// 当前模式映射到纯核心的 RunMode
    private var coreMode: RunMode {
        switch activeMode ?? runningMode {
        case .proxy: return .proxy
        case .split: return .split
        case .full:  return .full
        }
    }

    /// 凭据是否齐全（自动重连前置）
    private var hasCredentials: Bool {
        !server.isEmpty && !user.isEmpty && !password.isEmpty
    }

    init() {
        loadPrefs()
        wifiSSIDReader.onAuthorizationChanged = { [weak self] in
            guard let self else { return }
            self.updateWiFiSSIDLocationPermissionState()
            let changed = self.refreshCurrentWiFiSSID()
            if changed || self.wifiOnDemandEnabled {
                _ = self.applyWiFiOnDemandPolicy(trigger: "Wi-Fi 权限变更")
            }
        }
        updateWiFiSSIDLocationPermissionState()
        _ = refreshCurrentWiFiSSID()
        // 日志脱敏兜底：把当前内存密码注入 LogStore，万一某条 message 混入密码也被抹掉。
        // @MainActor 闭包；weak 捕获避免 LogStore.shared 长期持有 controller。
        LogStore.shared.secretsProvider = { [weak self] in
            self.map { [$0.password] } ?? []
        }
        // Self-heal：启动时清两种模式可能残留的进程
        //   - 标准模式：/tmp/xdvpn.pid 指的 openconnect + helper 启的 dns-proxy
        //   - 纯代理模式：/tmp/xdvpn-proxy.pid 指的 openconnect (用户身份) + 它的 ocproxy 子进程
        // 这两套必须分开清，否则上一次 GUI 被 kill 后留下的孤儿 VPN 会让新 GUI 显示"未连接"
        // 但底层 SOCKS5 仍能用的诡异状态
        Task.detached {
            // 用户态的（无需 sudo），永远跑
            OpenConnectRunner.disconnectProxyMode()
        }
        // root 那套需要 sudoers 已配 —— 首次启动时 cleanup helper 还不存在，跳过
        if sudoConfigured {
            let task = runCleanupDetached(reason: "启动清理上次残余")
            startupCleanupTask = task
            Task { [weak self] in
                _ = await task.value
                self?.startupCleanupTask = nil
            }
        }
        startPolling()
        registerSleepHook()
        startPathMonitor()
    }

    deinit {
        pollTimer?.invalidate()
        autoReconnectTimer?.invalidate()
        pathMonitor.cancel()
        let nc = NSWorkspace.shared.notificationCenter
        if let obs = sleepObserver { nc.removeObserver(obs) }
        if let obs = wakeObserver { nc.removeObserver(obs) }
    }

    // MARK: - 网络路径监听（换网 / 等网就绪）

    private func startPathMonitor() {
        pathMonitor.onUpdate = { [weak self] satisfied, names in
            // 回调在后台 queue，切回 MainActor 再读写状态
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.networkSatisfied = satisfied
                let changed = self.changeDetector.observe(
                    fingerprint: physicalInterfaceFingerprint(names))
                let ssidChanged = self.refreshCurrentWiFiSSID(
                    fallbackMinInterval: changed ? 8 : 30
                )
                if changed || ssidChanged {
                    self.handleNetworkChanged()
                }
            }
        }
        pathMonitor.start()
    }

    /// 物理出口变了（换网 / 漫游到不同接口 / 插拔网线）。
    /// 旧隧道基本作废 → 干净重建（走统一的自动重连路径，含等网门控）。
    private func handleNetworkChanged() {
        if applyWiFiOnDemandPolicy(trigger: "网络切换") { return }
        if isConnecting {
            appLog(.warn, "连接过程中网络切换，取消旧连接")
            cancelPendingConnection(
                status: "网络已切换，准备重新连接…",
                resetReconnect: false,
                reconnectAfterCleanup: true
            )
            return
        }
        guard isConnected, !isBusy else { return }
        statusText = "网络已切换，正在重建连接…"
        appLog(.warn, "网络已切换，重建连接")
        isBusy = true
        let mode = activeMode ?? runningMode
        if mode == .proxy {
            Task.detached { [weak self] in
                OpenConnectRunner.disconnectProxyMode()
                await MainActor.run { [weak self] in
                    guard let self else { return }
                    self.isConnected = false
                    self.activeMode = nil
                    self.isBusy = false
                    self.onTunnelLost()
                }
            }
        } else {
            runCleanupDetached(reason: "换网清理旧隧道") { [weak self] in
                guard let self else { return }
                self.isConnected = false
                self.activeMode = nil
                self.isBusy = false
                self.onTunnelLost()
            }
        }
    }

    // MARK: - Preferences / Keychain

    private var keychainAccount: String { "\(user)@\(server)" }

    var selectedProfile: VPNProfile? {
        guard let id = selectedProfileID else { return nil }
        return profiles.first { $0.id == id }
    }

    // MARK: - 多账户

    /// 切换账户。连接中/连接后不允许切换（表单同样处于禁用态），
    /// 避免把凭据换成另一套而底层进程还挂在旧账号上。
    func selectProfile(_ id: UUID) {
        guard id != selectedProfileID,
              !isBusy, !isConnected, !isConnecting,
              let profile = profiles.first(where: { $0.id == id }) else { return }
        syncCurrentProfileFromForm()
        selectedProfileID = id
        applyProfile(profile)
        persistProfiles()
        statusText = canConnect
            ? "已切换到账户「\(profile.displayName)」"
            : "已切换到账户「\(profile.displayName)」，请补全配置"
    }

    /// 新建一个空账户并选中，供用户直接填写。
    func addProfile() {
        guard !isBusy, !isConnected else { return }
        syncCurrentProfileFromForm()
        let profile = VPNProfile()
        profiles.append(profile)
        selectedProfileID = profile.id
        applyProfile(profile)
        persistProfiles()
        statusText = "已新建账户，填写服务器和用户名后连接"
    }

    /// 复制当前账户（同一套服务器/用户名，密码共用 Keychain 条目）。
    func duplicateSelectedProfile() {
        guard !isBusy, !isConnected, let current = selectedProfile else { return }
        syncCurrentProfileFromForm()
        let name = current.name.isEmpty ? "\(current.displayName) 副本" : "\(current.name) 副本"
        let copy = VPNProfile(
            name: name,
            protocolName: current.protocolName,
            server: current.server,
            serverPort: current.serverPort,
            authGroup: current.authGroup,
            user: current.user,
            rememberPassword: current.rememberPassword,
            trustServerCert: current.trustServerCert,
            serverCertPin: current.serverCertPin,
            requiresOTP: current.requiresOTP,
            dnsServers: current.dnsServers
        )
        profiles.append(copy)
        selectedProfileID = copy.id
        applyProfile(copy)
        persistProfiles()
        statusText = "已复制账户「\(copy.displayName)」"
    }

    func renameSelectedProfile(to newName: String) {
        guard let id = selectedProfileID,
              let index = profiles.firstIndex(where: { $0.id == id }) else { return }
        let trimmed = newName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard profiles[index].name != trimmed else { return }
        profiles[index].name = trimmed
        persistProfiles()
    }

    /// 删除当前账户，并切换到相邻账户。
    /// 只有没有其他账户共用同一 `user@server` 时才删 Keychain 里的密码。
    func deleteSelectedProfile() {
        guard profiles.count > 1, !isBusy, !isConnected,
              let id = selectedProfileID,
              let index = profiles.firstIndex(where: { $0.id == id }) else { return }
        let removed = profiles.remove(at: index)
        let removedKey = "\(removed.user)@\(removed.server)"
        if !profiles.contains(where: { "\($0.user)@\($0.server)" == removedKey }) {
            KeychainStore.delete(account: removedKey)
        }
        let next = profiles[min(index, profiles.count - 1)]
        selectedProfileID = next.id
        applyProfile(next)
        persistProfiles()
        statusText = "已删除账户「\(removed.displayName)」"
    }

    /// 字段编辑/连接成功/保存偏好时，把当前表单写回选中账户。
    private func formFieldChanged() {
        guard !isApplyingProfile else { return }
        syncCurrentProfileFromForm()
    }

    private func syncCurrentProfileFromForm() {
        guard let id = selectedProfileID,
              let index = profiles.firstIndex(where: { $0.id == id }) else { return }
        var updated = profiles[index]
        updated.protocolName = protocolName
        updated.server = server
        updated.serverPort = serverPort
        updated.authGroup = authGroup
        updated.user = user
        updated.rememberPassword = rememberPassword
        updated.trustServerCert = trustServerCertificate
        updated.requiresOTP = requiresOTP
        updated.dnsServers = dnsServers
        guard updated != profiles[index] else { return }
        profiles[index] = updated
        persistProfiles()
    }

    /// 首次连接学到的指纹写回当前账户，之后连接直接用同一指纹。
    private func recordServerCertPin(_ pin: String) {
        guard let id = selectedProfileID,
              let index = profiles.firstIndex(where: { $0.id == id }),
              profiles[index].serverCertPin != pin else { return }
        profiles[index].serverCertPin = pin
        persistProfiles()
    }

    /// 服务器更换证书后，允许清除旧指纹，下次连接重新学习。
    func clearServerCertPin() {
        guard let id = selectedProfileID,
              let index = profiles.firstIndex(where: { $0.id == id }),
              profiles[index].serverCertPin != nil else { return }
        profiles[index].serverCertPin = nil
        persistProfiles()
        statusText = "已清除服务器证书指纹，下次连接会重新记录"
    }

    /// 账户 → 表单。密码不进账户模型，按 user@server 从 Keychain 重新读取。
    private func applyProfile(_ profile: VPNProfile) {
        isApplyingProfile = true
        protocolName = profile.protocolName
        server = profile.server
        serverPort = profile.serverPort
        authGroup = profile.authGroup
        user = profile.user
        rememberPassword = profile.rememberPassword
        trustServerCertificate = profile.trustServerCert
        requiresOTP = profile.requiresOTP
        dnsServers = profile.dnsServers
        password = ""
        isApplyingProfile = false
        if rememberPassword, !user.isEmpty, !server.isEmpty {
            password = KeychainStore.load(account: keychainAccount) ?? ""
        }
    }

    private func persistProfiles() {
        let d = UserDefaults.standard
        if let data = try? JSONEncoder().encode(profiles) {
            d.set(data, forKey: "xdvpn.profiles")
        }
        if let id = selectedProfileID {
            d.set(id.uuidString, forKey: "xdvpn.selectedProfile")
        } else {
            d.removeObject(forKey: "xdvpn.selectedProfile")
        }
    }

    func savePrefs() {
        syncCurrentProfileFromForm()
        let d = UserDefaults.standard
        d.set(protocolName, forKey: "xdvpn.protocol")
        d.set(server, forKey: "xdvpn.server")
        d.set(serverPort, forKey: "xdvpn.serverPort")
        d.set(authGroup, forKey: "xdvpn.authGroup")
        d.set(user, forKey: "xdvpn.user")
        d.set(rememberPassword, forKey: "xdvpn.remember")
        d.set(autoConnectOnLaunch, forKey: "xdvpn.autoConnectOnLaunch")
        d.set(wifiOnDemandEnabled, forKey: "xdvpn.wifiOnDemand.enabled")
        d.set(runningMode.rawValue, forKey: "xdvpn.runningMode")
        d.set(splitPreset10, forKey: "xdvpn.split.preset10")
        d.set(splitPreset172, forKey: "xdvpn.split.preset172")
        d.set(splitPreset192, forKey: "xdvpn.split.preset192")
        d.set(splitCustom, forKey: "xdvpn.split.custom")
        d.set(splitDomains, forKey: "xdvpn.split.domains")
        saveWiFiOnDemandRules()
        persistProfiles()
    }

    private func loadPrefs() {
        isLoadingPrefs = true
        isApplyingProfile = true
        defer {
            isLoadingPrefs = false
            isApplyingProfile = false
        }

        let d = UserDefaults.standard
        protocolName = d.string(forKey: "xdvpn.protocol") ?? "anyconnect"
        server = d.string(forKey: "xdvpn.server") ?? ""
        let savedServerPort = d.integer(forKey: "xdvpn.serverPort")
        serverPort = (1...65535).contains(savedServerPort) ? savedServerPort : 443
        authGroup = d.string(forKey: "xdvpn.authGroup") ?? ""
        user = d.string(forKey: "xdvpn.user") ?? ""
        rememberPassword = d.object(forKey: "xdvpn.remember") as? Bool ?? true
        autoConnectOnLaunch = d.bool(forKey: "xdvpn.autoConnectOnLaunch")
        wifiOnDemandEnabled = d.bool(forKey: "xdvpn.wifiOnDemand.enabled")
        wifiOnDemandRules = Self.loadWiFiOnDemandRules(from: d)

        // 三态模式 —— 优先读新 key；如果没有，从旧 useProxyMode/splitEnabled 迁移
        if let raw = d.string(forKey: "xdvpn.runningMode"),
           let mode = RunningMode(rawValue: raw) {
            runningMode = mode
        } else {
            let oldProxy = d.bool(forKey: "xdvpn.useProxyMode")
            let oldSplit = (d.object(forKey: "xdvpn.split.enabled") as? Bool) ?? true
            runningMode = oldProxy ? .proxy : (oldSplit ? .split : .full)
        }

        splitPreset10 = d.object(forKey: "xdvpn.split.preset10") as? Bool ?? true
        splitPreset172 = d.object(forKey: "xdvpn.split.preset172") as? Bool ?? true
        splitPreset192 = d.object(forKey: "xdvpn.split.preset192") as? Bool ?? false
        splitCustom = d.string(forKey: "xdvpn.split.custom") ?? ""
        splitDomains = d.string(forKey: "xdvpn.split.domains") ?? ""
        showSpeedInMenuBar = d.bool(forKey: "xdvpn.showSpeedInMenuBar")
        // SOCKS5: 默认开启 + 5180 端口
        socks5Enabled = (d.object(forKey: "xdvpn.socks5.enabled") as? Bool) ?? true
        let savedPort = d.integer(forKey: "xdvpn.socks5.port")
        socks5Port = (savedPort >= 1024 && savedPort <= 65535) ? savedPort : 5180

        // 多账户：优先读账户列表；首次升级时把旧版单账号配置迁移成一个账户。
        if let data = d.data(forKey: "xdvpn.profiles"),
           let decoded = try? JSONDecoder().decode([VPNProfile].self, from: data),
           !decoded.isEmpty {
            profiles = decoded
            if let raw = d.string(forKey: "xdvpn.selectedProfile"),
               let id = UUID(uuidString: raw),
               decoded.contains(where: { $0.id == id }) {
                selectedProfileID = id
            } else {
                selectedProfileID = decoded.first?.id
            }
        } else {
            let migrated = VPNProfile(
                protocolName: protocolName,
                server: server,
                serverPort: serverPort,
                authGroup: authGroup,
                user: user,
                rememberPassword: rememberPassword,
                requiresOTP: requiresOTP
            )
            profiles = [migrated]
            selectedProfileID = migrated.id
            // 迁移结果立即落盘，之后的启动都走账户列表这条路径
            persistProfiles()
        }

        // 选中账户是配置的唯一来源；密码由 applyProfile 从 Keychain 重新读取。
        if let profile = selectedProfile {
            applyProfile(profile)
        }
        // 账户里的协议可能把模式从内核模式改回纯代理（EasyConnect 的限制），
        // 但上面按 key 读出来的 runningMode 会覆盖掉 didSet 的结果，这里再收敛一次。
        if engine == .easyconnect {
            runningMode = .proxy
        }
    }

    private static func loadWiFiOnDemandRules(from defaults: UserDefaults) -> [WiFiOnDemandRule] {
        guard let data = defaults.data(forKey: "xdvpn.wifiOnDemand.rules"),
              let decoded = try? JSONDecoder().decode([WiFiOnDemandRule].self, from: data) else {
            return []
        }
        return decoded.filter { !WiFiOnDemandRule.normalizedSSID($0.ssid).isEmpty }
    }

    private func saveWiFiOnDemandRules() {
        if let data = try? JSONEncoder().encode(wifiOnDemandRules) {
            UserDefaults.standard.set(data, forKey: "xdvpn.wifiOnDemand.rules")
        }
    }

    // MARK: - 分流

    nonisolated static let splitConfPath = "/tmp/xdvpn-split.conf"
    nonisolated static let domainConfPath = "/tmp/xdvpn-split-domains.conf"
    /// 自定义 DNS（IPv4，一行一个）。route-script 优先于服务器下发的 DNS。
    nonisolated static let dnsConfPath = "/tmp/xdvpn-dns.conf"

    /// 按当前 UI 状态收集并校验 CIDR。非法的静默丢弃。
    func collectSplitCIDRs() -> [String] {
        var out: [String] = []
        if splitPreset10 { out.append("10.0.0.0/8") }
        if splitPreset172 { out.append("172.16.0.0/12") }
        if splitPreset192 { out.append("192.168.0.0/16") }

        let extras = splitCustom
            .components(separatedBy: CharacterSet(charactersIn: ",\n"))
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
            .filter(Self.isValidCIDR)
        out.append(contentsOf: extras)

        // 去重，保持顺序
        var seen = Set<String>()
        return out.filter { seen.insert($0).inserted }
    }

    func collectDomainSuffixes() -> [String] {
        DomainRules.parseSuffixList(splitDomains)
    }

    /// 账户里配置的 DNS 服务器。只接受 IPv4（ocproxy 的 lwIP 与 route-script 都按
    /// 点分十进制传给系统），非法项静默丢弃；最多取 3 个（DNS 状态里的常见上限）。
    func collectDNSServers() -> [String] {
        var seen = Set<String>()
        return dnsServers
            .components(separatedBy: CharacterSet(charactersIn: ", \n\t"))
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty && Self.isValidIPv4($0) }
            .filter { seen.insert($0).inserted }
            .prefix(3)
            .map { $0 }
    }

    nonisolated static func isValidIPv4(_ s: String) -> Bool {
        var addr = in_addr()
        return s.withCString { inet_pton(AF_INET, $0, &addr) == 1 }
    }

    /// 供 detached task 调用（非 MainActor）。空列表 → 删除旧文件，避免沿用上次账户的 DNS。
    nonisolated static func writeDNSConfFile(_ servers: [String]) {
        let path = dnsConfPath
        if servers.isEmpty {
            try? FileManager.default.removeItem(atPath: path)
        } else {
            let content = servers.joined(separator: "\n") + "\n"
            try? content.write(toFile: path, atomically: true, encoding: .utf8)
        }
    }

    /// 基础 CIDR 语法校验：X.X.X.X/N，N∈[0,32]，四段 0–255。
    private static func isValidCIDR(_ s: String) -> Bool {
        let parts = s.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false)
        guard parts.count == 2,
              let maskLen = Int(parts[1]),
              (0...32).contains(maskLen) else { return false }
        let octets = parts[0].split(separator: ".", omittingEmptySubsequences: false)
        guard octets.count == 4 else { return false }
        return octets.allSatisfy { seg in
            if let n = Int(seg), (0...255).contains(n) { return true }
            return false
        }
    }

    /// 供 detached task 调用（非 MainActor）。enabled=false 或 cidrs 为空 → 删除旧文件。
    nonisolated static func writeSplitConfFile(enabled: Bool, cidrs: [String]) {
        let path = splitConfPath
        if enabled, !cidrs.isEmpty {
            let content = cidrs.joined(separator: "\n") + "\n"
            try? content.write(toFile: path, atomically: true, encoding: .utf8)
        } else {
            try? FileManager.default.removeItem(atPath: path)
        }
    }

    // MARK: - SOCKS5 调度
    //
    // 历史遗留：早期标准模式下也跑过 Swift 写的 Socks5Proxy，
    // 但这是设计错误 —— 让用户以为三种模式可叠加，实际它们应该互斥：
    //   - 代理模式：SOCKS5 由 ocproxy 提供（openconnect 的 child）
    //   - 分流/全局模式：kernel 自动路由，不需要 SOCKS5
    // 现在这个函数永远只是 stop（防御性），不再启动 Swift Socks5Proxy。
    func applySocks5State() {
        socks5.stop()
        socks5Active = false
        socks5Error = nil
    }

    nonisolated static func writeDomainConfFile(enabled: Bool, domains: [String]) {
        let path = domainConfPath
        if enabled, !domains.isEmpty {
            let content = domains.joined(separator: "\n") + "\n"
            try? content.write(toFile: path, atomically: true, encoding: .utf8)
        } else {
            try? FileManager.default.removeItem(atPath: path)
        }
    }

    var canConnect: Bool {
        // 纯代理模式和 EasyConnect 都不需要 sudo
        let sudoOK = useProxyMode || sudoConfigured || engine == .easyconnect
        return sudoOK && !server.isEmpty && !user.isEmpty && !password.isEmpty
            && !isBusy && !isConnected
    }

    // MARK: - Wi-Fi 按需连接

    func refreshWiFiSSID(requestPermissionIfNeeded: Bool = false) {
        updateWiFiSSIDLocationPermissionState()
        let changed = refreshCurrentWiFiSSID()
        if requestPermissionIfNeeded, currentWiFiSSID == nil {
            wifiSSIDReader.requestLocationPermissionIfNeeded()
            updateWiFiSSIDLocationPermissionState()
            wifiOnDemandStatusText = missingWiFiSSIDStatusText(
                pendingText: "正在读取当前 Wi-Fi…"
            )
            scheduleWiFiSSIDFallback(trigger: "手动刷新 Wi-Fi", minInterval: 0)
        } else if currentWiFiSSID == nil {
            scheduleWiFiSSIDFallback(trigger: "刷新 Wi-Fi", minInterval: 5)
        }
        if changed, wifiOnDemandEnabled {
            _ = applyWiFiOnDemandPolicy(trigger: "刷新 Wi-Fi")
        }
    }

    func openWiFiLocationSettings() {
        guard let url = URL(
            string: "x-apple.systempreferences:com.apple.preference.security?Privacy_LocationServices"
        ) else {
            return
        }
        NSWorkspace.shared.open(url)
    }

    func evaluateWiFiOnDemandNow() {
        _ = refreshCurrentWiFiSSID()
        _ = applyWiFiOnDemandPolicy(trigger: "手动检查 Wi-Fi 规则")
    }

    func addCurrentWiFiRule(action: WiFiOnDemandAction) {
        _ = refreshCurrentWiFiSSID()
        guard let ssid = currentWiFiSSID else {
            wifiSSIDReader.requestLocationPermissionIfNeeded()
            scheduleWiFiSSIDFallback(trigger: "添加当前 Wi-Fi", minInterval: 0)
            wifiOnDemandStatusText = "正在读取当前 Wi-Fi…"
            statusText = "正在读取当前 Wi-Fi，请稍后再添加"
            return
        }
        addWiFiRule(ssid: ssid, action: action)
    }

    func addWiFiRule(ssid: String, action: WiFiOnDemandAction) {
        let normalized = WiFiOnDemandRule.normalizedSSID(ssid)
        guard !normalized.isEmpty else { return }
        wifiOnDemandRules = WiFiOnDemandPolicy.replacingOrAppending(
            wifiOnDemandRules,
            ssid: normalized,
            action: action
        )
        wifiOnDemandStatusText = "已保存 Wi-Fi 规则：\(normalized)"
        if wifiOnDemandEnabled {
            _ = applyWiFiOnDemandPolicy(trigger: "保存 Wi-Fi 规则")
        }
    }

    func updateWiFiRule(id: UUID, action: WiFiOnDemandAction) {
        guard let idx = wifiOnDemandRules.firstIndex(where: { $0.id == id }) else { return }
        wifiOnDemandRules[idx].action = action
        if wifiOnDemandEnabled {
            _ = applyWiFiOnDemandPolicy(trigger: "更新 Wi-Fi 规则")
        }
    }

    func removeWiFiRule(id: UUID) {
        wifiOnDemandRules.removeAll { $0.id == id }
        if wifiOnDemandEnabled {
            _ = applyWiFiOnDemandPolicy(trigger: "删除 Wi-Fi 规则")
        }
    }

    @discardableResult
    private func refreshCurrentWiFiSSID(fallbackMinInterval: TimeInterval = 8) -> Bool {
        guard let ssid = wifiSSIDReader.currentSSID() else {
            let changed = setObservedWiFiSSID(nil)
            scheduleWiFiSSIDFallback(trigger: "读取 Wi-Fi", minInterval: fallbackMinInterval)
            return changed
        }
        return setObservedWiFiSSID(ssid)
    }

    @discardableResult
    private func setObservedWiFiSSID(_ ssid: String?) -> Bool {
        let normalized = ObservedWiFiSSID.normalized(ssid)
        currentWiFiSSID = normalized
        let previous = lastObservedSSID
        lastObservedSSID = normalized
        if !hasObservedSSID {
            hasObservedSSID = true
            return normalized != nil
        }
        return previous != normalized
    }

    private func scheduleWiFiSSIDFallback(trigger: String, minInterval: TimeInterval) {
        guard !wifiSSIDFallbackInFlight else { return }
        let now = Date()
        if let last = lastWiFiSSIDFallbackStartedAt,
           now.timeIntervalSince(last) < minInterval {
            return
        }

        wifiSSIDFallbackInFlight = true
        lastWiFiSSIDFallbackStartedAt = now

        Task.detached {
            let ssid = WiFiSSIDReader.currentSSIDFromSystemProfiler()
            await MainActor.run { [weak self] in
                guard let self else { return }
                self.wifiSSIDFallbackInFlight = false
                self.setObservedWiFiSSID(ssid)

                if self.wifiOnDemandEnabled {
                    if ssid != nil {
                        _ = self.applyWiFiOnDemandPolicy(trigger: "\(trigger)（系统信息）")
                    } else {
                        self.wifiOnDemandStatusText = self.missingWiFiSSIDStatusText()
                    }
                } else if ssid != nil {
                    self.wifiOnDemandStatusText = "已读取当前 Wi-Fi"
                } else {
                    self.wifiOnDemandStatusText = self.missingWiFiSSIDStatusText()
                }
            }
        }
    }

    private func updateWiFiSSIDLocationPermissionState() {
        wifiSSIDLocationPermissionRequired = wifiSSIDReader.isLocationPermissionRequired
    }

    private func missingWiFiSSIDStatusText(
        pendingText: String = "未读取到当前 Wi-Fi"
    ) -> String {
        if wifiSSIDLocationPermissionRequired {
            return "请在系统设置中允许 XDVPN 使用定位服务"
        }
        return pendingText
    }

    private var currentWiFiPolicyDecision: WiFiOnDemandDecision {
        WiFiOnDemandPolicy(isEnabled: wifiOnDemandEnabled, rules: wifiOnDemandRules)
            .decision(for: currentWiFiSSID)
    }

    @discardableResult
    private func applyWiFiOnDemandPolicy(trigger: String) -> Bool {
        guard wifiOnDemandEnabled else {
            pausedByWiFiPolicy = false
            wifiOnDemandStatusText = "未启用"
            return false
        }

        switch currentWiFiPolicyDecision {
        case .disconnect:
            let ssid = currentWiFiSSID ?? "未知 Wi-Fi"
            pausedByWiFiPolicy = true
            shouldReconnectAfterWake = false
            cancelAutoReconnect()
            wifiOnDemandStatusText = "当前 Wi-Fi「\(ssid)」规则：断开 VPN"
            appLog(.info, "\(trigger)：SSID \(ssid) 命中断开规则")

            if isConnecting {
                cancelPendingConnection(
                    status: "当前 Wi-Fi「\(ssid)」配置为断开 VPN",
                    resetReconnect: true,
                    reconnectAfterCleanup: false
                )
                return true
            }
            guard !isBusy else { return true }
            if isConnected {
                disconnectDueToWiFiPolicy(ssid: ssid)
            } else {
                statusText = "当前 Wi-Fi「\(ssid)」配置为断开 VPN"
            }
            return true

        case .connect:
            let ssid = currentWiFiSSID ?? "未知 Wi-Fi"
            pausedByWiFiPolicy = false
            wifiOnDemandStatusText = "当前 Wi-Fi「\(ssid)」规则：连接 VPN"

            guard !isConnected else { return false }
            guard !isBusy else { return true }
            guard hasCredentials else {
                statusText = "当前 Wi-Fi「\(ssid)」需要连接 VPN，但凭据不完整"
                appLog(.warn, "\(trigger)：SSID \(ssid) 命中连接规则，但凭据不完整")
                return true
            }
            guard runningMode == .proxy || sudoConfigured else {
                statusText = "当前 Wi-Fi「\(ssid)」需要连接 VPN，请先完成首次配置"
                appLog(.warn, "\(trigger)：SSID \(ssid) 命中连接规则，但 sudo 组件未配置")
                return true
            }

            appLog(.info, "\(trigger)：SSID \(ssid) 命中连接规则")
            connect(silent: true)
            return true

        case .noMatch:
            if pausedByWiFiPolicy {
                if let ssid = currentWiFiSSID {
                    pausedByWiFiPolicy = false
                    wifiOnDemandStatusText = "当前 Wi-Fi「\(ssid)」未配置规则"
                    appLog(.info, "\(trigger)：已离开断开规则 Wi-Fi，解除暂停")
                    return false
                }
                wifiOnDemandStatusText = "无法读取当前 Wi-Fi，保持 VPN 暂停"
                statusText = "无法读取当前 Wi-Fi，VPN 自动连接已暂停"
                return true
            }

            if let ssid = currentWiFiSSID {
                wifiOnDemandStatusText = "当前 Wi-Fi「\(ssid)」未配置规则"
            } else {
                wifiOnDemandStatusText = missingWiFiSSIDStatusText()
            }
            return false
        }
    }

    private func disconnectDueToWiFiPolicy(ssid: String) {
        isBusy = true
        statusText = "当前 Wi-Fi「\(ssid)」配置为断开，正在断开 VPN…"

        let disconnectMode = activeMode ?? runningMode
        Task.detached { [weak self] in
            let errMsg: String?
            do {
                try Self.cleanup(mode: disconnectMode)
                errMsg = nil
            } catch {
                errMsg = error.localizedDescription
            }
            await MainActor.run { [weak self] in
                guard let self else { return }
                self.isBusy = false
                self.isConnected = false
                self.activeMode = nil
                self.clearDiagnostics()
                if let errMsg {
                    self.statusText = "Wi-Fi 规则断开失败：\(errMsg)"
                    appLog(.error, "Wi-Fi 规则断开失败：\(errMsg)")
                } else {
                    self.statusText = "已因 Wi-Fi「\(ssid)」断开 VPN"
                    appLog(.info, "已因 Wi-Fi「\(ssid)」断开 VPN")
                }
            }
        }
    }

    private func isWiFiPolicyBlockingAutomaticConnect(trigger: String) -> Bool {
        guard wifiOnDemandEnabled else { return false }
        _ = refreshCurrentWiFiSSID()

        switch currentWiFiPolicyDecision {
        case .disconnect:
            let ssid = currentWiFiSSID ?? "未知 Wi-Fi"
            pausedByWiFiPolicy = true
            cancelAutoReconnect()
            wifiOnDemandStatusText = "当前 Wi-Fi「\(ssid)」规则：断开 VPN"
            statusText = "当前 Wi-Fi「\(ssid)」配置为断开 VPN"
            appLog(.info, "\(trigger)：SSID \(ssid) 命中断开规则，停止自动连接")
            return true
        case .noMatch where pausedByWiFiPolicy && currentWiFiSSID == nil:
            wifiOnDemandStatusText = "无法读取当前 Wi-Fi，保持 VPN 暂停"
            statusText = "无法读取当前 Wi-Fi，VPN 自动连接已暂停"
            appLog(.warn, "\(trigger)：无法读取 SSID，保持 Wi-Fi 策略暂停")
            return true
        case .connect, .noMatch:
            return false
        }
    }

    // MARK: - 用户动作

    func selectMode(_ mode: RunningMode, presentingWindow: NSWindow? = nil) {
        guard mode != runningMode, !isBusy else { return }
        guard isConnected else {
            runningMode = mode
            savePrefs()
            return
        }
        confirmModeSwitch(to: mode, presentingWindow: presentingWindow)
    }

    private func confirmModeSwitch(to targetMode: RunningMode, presentingWindow: NSWindow?) {
        let currentMode = activeMode ?? runningMode
        guard targetMode != currentMode else { return }

        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = "切换到\(targetMode.label)？"
        alert.informativeText = "这会先断开当前的\(currentMode.label)，然后用\(targetMode.label)重新连接。"
        alert.addButton(withTitle: "切换并重连")
        alert.addButton(withTitle: "取消")

        if let window = sheetParentWindow(preferred: presentingWindow) {
            alert.beginSheetModal(for: window) { [weak self] response in
                guard response == .alertFirstButtonReturn else { return }
                Task { @MainActor [weak self] in
                    self?.switchModeAndReconnect(to: targetMode)
                }
            }
        } else {
            guard alert.runModal() == .alertFirstButtonReturn else { return }
            switchModeAndReconnect(to: targetMode)
        }
    }

    private func sheetParentWindow(preferred: NSWindow?) -> NSWindow? {
        let candidates = [preferred, NSApp.keyWindow, NSApp.mainWindow] + NSApp.windows
        return candidates.compactMap { $0 }.first {
            $0.isVisible && !$0.isSheet && $0.canBecomeKey
        }
    }

    private func switchModeAndReconnect(to targetMode: RunningMode) {
        guard !isBusy else { return }
        let currentMode = activeMode ?? runningMode
        guard targetMode != currentMode else { return }

        guard isConnected else {
            switchToModeAndConnectIfPossible(targetMode)
            return
        }

        cancelAutoReconnect()
        isBusy = true
        statusText = "正在切换到\(targetMode.label)…"
        appLog(.info, "切换运行模式：\(currentMode.label) → \(targetMode.label)")

        Task.detached { [weak self] in
            let errMsg: String?
            do {
                try Self.cleanup(mode: currentMode)
                errMsg = nil
            } catch {
                errMsg = error.localizedDescription
            }

            await MainActor.run { [weak self] in
                guard let self else { return }
                self.isBusy = false
                if let errMsg {
                    self.statusText = "切换失败：\(errMsg)"
                    appLog(.error, "切换模式清理失败：\(errMsg)")
                    return
                }

                self.isConnected = false
                self.activeMode = nil
                self.clearDiagnostics()
                self.switchToModeAndConnectIfPossible(targetMode)
            }
        }
    }

    private func switchToModeAndConnectIfPossible(_ targetMode: RunningMode) {
        runningMode = targetMode
        savePrefs()

        if targetMode != .proxy && !sudoConfigured {
            installSudoers(thenConnect: true)
        } else if canConnect {
            connect()
        } else {
            statusText = "已切换到\(targetMode.label)，请补全配置后连接"
        }
    }

    /// 深信服官方客户端是否在运行。服务端按账号只保留一个会话，同时在线的后果是互踢，
    /// 所以 EasyConnect 引擎连接前必须检查，但不去结束别人的进程。
    private func isOfficialEasyConnectRunning() -> Bool {
        let bundleIDs: Set<String> = ["com.sangfor.Easyconnect", "com.sangfor.EasyConnect"]
        return NSWorkspace.shared.runningApplications.contains { app in
            guard let id = app.bundleIdentifier else { return false }
            return bundleIDs.contains(id)
        }
    }

    /// 启动后调用：如果用户开了"启动时自动连接"且凭据齐全，就发起一次连接。
    /// 给 init 里的 self-heal cleanup 一点时间跑完，再走正常 connect 流程
    /// （connect 内部会再做一次 cleanup，所以即便 cleanup 还没跑完也安全）。
    func autoConnectIfNeeded() {
        guard autoConnectOnLaunch || wifiOnDemandEnabled else { return }
        Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: 500_000_000)
            guard let self else { return }
            // Wi-Fi 规则和传统“启动时自动连接”是两套独立开关。即使后者关闭，
            // 启动时也必须执行已启用的当前 SSID 规则。
            if self.wifiOnDemandEnabled,
               self.applyWiFiOnDemandPolicy(trigger: "启动 Wi-Fi 按需连接") {
                return
            }
            guard self.autoConnectOnLaunch else { return }
            // canConnect 已经覆盖了：sudo 状态、凭据齐全、未在连接中
            // 启动自动连接是无人值守场景（远程维护机）→ 静默，不卡 Touch ID
            if self.isWiFiPolicyBlockingAutomaticConnect(trigger: "启动自动连接") { return }
            if self.canConnect { self.connect(silent: true) }
        }
    }

    /// silent=true 为自动重连：跳过 BiometricGate（无人值守/远程无 Touch ID 不卡），
    /// 只复用内存里的密码；失败会沿退避链推进。silent=false 为用户手动连接。
    func connect(silent: Bool = false) {
        if silent, isWiFiPolicyBlockingAutomaticConnect(trigger: "自动连接") { return }
        guard canConnect else { return }

        // 深信服服务端按账号只保留一个会话：官方客户端在线时再连会把用户顶下线，
        // 所以这里直接拒绝，不去动别人的进程。
        if engine == .easyconnect, isOfficialEasyConnectRunning() {
            cancelAutoReconnect()
            statusText = "官方 EasyConnect 客户端正在运行，请先退出后再连接"
            appLog(.warn, "检测到官方 EasyConnect 客户端，已阻止发起连接（同账号会互踢）")
            return
        }

        // 需要二次验证码的账户：手动连接先收码；自动连接（启动 / Wi-Fi 按需 / 掉线重连）
        // 无人值守，无法输入验证码 → 直接跳过并提示用户手动连接。
        var pendingOTP: String?
        if requiresOTP {
            guard !silent else {
                cancelAutoReconnect()
                statusText = "账户需要二次验证码，已跳过自动连接，请手动连接"
                appLog(.warn, "账户「\(selectedProfile?.displayName ?? user)」需要二次验证码，跳过自动连接")
                return
            }
            guard let code = promptForOTP() else {
                statusText = "已取消连接（未输入二次验证码）"
                appLog(.info, "用户取消输入二次验证码")
                return
            }
            pendingOTP = code
        }

        isBusy = true
        isConnecting = true
        statusText = silent ? "正在自动重连…" : "正在连接…"
        let mode: RunningMode = engine == .easyconnect ? .proxy : runningMode
        appLog(.info, silent ? "开始自动重连（\(mode.label)）" : "用户发起连接（\(mode.label)）")

        let p = protocolName, s = server, g = authGroup, u = user, pw = password
        let port = serverPort
        let currentEngine = engine
        let otp = pendingOTP
        let remember = rememberPassword
        let trustCert = trustServerCertificate
        let knownCertPin = selectedProfile?.serverCertPin
        let account = keychainAccount
        let proxyMode = mode == .proxy
        let socksPort = UInt16(socks5Port)
        let splitOn = mode == .split
        let splitCIDRs = collectSplitCIDRs()
        let domainSuffixes = collectDomainSuffixes()
        let dns = collectDNSServers()
        let attemptID = UUID()
        connectionAttemptID = attemptID

        let rootCleanupRequired = !proxyMode || sudoConfigured
        let startupCleanupTask = self.startupCleanupTask
        let task = Task.detached { [weak self] in
            // 先清两种模式的所有残留 —— 用户可能从对方模式切过来，旧进程还在
            OpenConnectRunner.disconnectProxyMode()

            // 连接
            let result: Result<String?, Error>
            do {
                // init 的 self-heal 是唯一会在没有状态机 completion 的情况下先行 cleanup
                // 的路径。显式等待它，不能依赖 NSLock 的非 FIFO 唤醒顺序。
                if let startupCleanupTask,
                   let cleanupErrorMessage = await startupCleanupTask.value {
                    throw VPNError.cleanupFailed(cleanupErrorMessage)
                }
                if !silent { try await BiometricGate.ensure() }
                let learnedPin: String?
                if currentEngine == .easyconnect {
                    // EasyConnect 不需要 root helper：用户态进程直接暴露 SOCKS5。
                    _ = try EasyConnectRunner.connect(
                        server: s, port: port, user: u, password: pw,
                        otp: otp, socksPort: socksPort
                    )
                    learnedPin = nil
                } else if proxyMode {
                    if rootCleanupRequired { try OpenConnectRunner.cleanup() }
                    guard !Task.isCancelled else { return }
                    learnedPin = try OpenConnectRunner.connectProxyMode(
                        protocolName: p, server: s, authGroup: g, user: u, password: pw,
                        otp: otp,
                        trustServerCert: trustCert, serverCertPin: knownCertPin,
                        dnsServers: dns,
                        socksPort: socksPort
                    )
                } else {
                    learnedPin = try OpenConnectRunner.replaceConnection(
                        protocolName: p,
                        server: s,
                        authGroup: g,
                        user: u,
                        password: pw,
                        otp: otp,
                        trustServerCert: trustCert,
                        serverCertPin: knownCertPin
                    ) {
                        guard !Task.isCancelled else { throw CancellationError() }
                        Self.writeSplitConfFile(enabled: splitOn, cidrs: splitCIDRs)
                        Self.writeDomainConfFile(enabled: splitOn, domains: domainSuffixes)
                        Self.writeDNSConfFile(dns)
                    }
                }
                result = .success(learnedPin)
            } catch {
                result = .failure(error)
            }

            await MainActor.run { [weak self] in
                guard let self, self.connectionAttemptID == attemptID else { return }
                self.connectionAttemptID = nil
                self.connectionTask = nil
                self.isConnecting = false
                self.isBusy = false
                switch result {
                case .success(let learnedPin):
                    if let learnedPin {
                        self.recordServerCertPin(learnedPin)
                    }
                    if remember {
                        KeychainStore.save(password: pw, account: account)
                    } else {
                        KeychainStore.delete(account: account)
                    }
                    self.savePrefs()
                    if !silent { BiometricGate.markActivity() }
                    // 重连成功：手动 → 整体清零；自动 → 不清零，由「稳定存活 60s」才清（修抖动无限重连）
                    let now = Date()
                    if silent {
                        self.policy.onConnectSucceeded(now: now)
                    } else {
                        self.policy.reset()
                    }
                    self.isAutoReconnecting = false
                    self.resetBlackholeTracking()
                    self.activeMode = mode
                    self.isConnected = true
                    self.connectedAt = now
                    if proxyMode {
                        // 纯代理模式：ocproxy / zju-connect 已在 socksPort 暴露 SOCKS5
                        let label = currentEngine == .easyconnect ? "EasyConnect" : "纯代理"
                        self.statusText = "已连接（\(label) · SOCKS5 127.0.0.1:\(socksPort)）"
                        self.socks5Active = true
                        appLog(.info, self.statusText)
                    } else {
                        // 分流 / 全局模式：kernel 路由自动接管，不再启 Swift Socks5Proxy
                        self.parseSessionFile()
                        self.updateTrafficStats()
                        self.statusText = "已连接"
                        appLog(.info, "已连接（\(mode.label)）")
                    }
                case .failure(let err):
                    if case VPNError.sudoNotConfigured = err {
                        self.sudoConfigured = false
                    }
                    self.isConnected = false
                    self.activeMode = nil
                    if case VPNError.cleanupFailed = err {
                        self.cancelAutoReconnect()
                        self.statusText = "网络清理失败，已停止重连：\(err.localizedDescription)"
                        appLog(.error, self.statusText)
                    } else if silent, self.isAutoReconnecting {
                        // 自动重连这次失败 → 沿退避链推进，而不是停在未连接（修硬失败单次放弃）
                        appLog(.error, "自动重连尝试失败：\(err.localizedDescription)")
                        self.applyReconnectCommand(self.policy.onReconnectAttemptFailed(now: Date()))
                    } else {
                        self.statusText = err.localizedDescription
                        appLog(.error, "连接失败：\(err.localizedDescription)")
                    }
                }
            }
        }
        connectionTask = task
    }

    /// 二次验证码输入。返回 nil 表示取消（空输入也按取消处理，避免把密码当成验证码回答）。
    /// 用 NSAlert 而不是 sheet：从菜单栏发起连接时主窗口可能是关闭的。
    private func promptForOTP() -> String? {
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.messageText = "输入二次验证码"
        alert.informativeText =
            "账户「\(selectedProfile?.displayName ?? keychainAccount)」需要二次验证码。"
        alert.addButton(withTitle: "连接")
        alert.addButton(withTitle: "取消")
        let field = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 260, height: 24))
        field.placeholderString = "验证码"
        alert.accessoryView = field
        alert.window.initialFirstResponder = field
        guard alert.runModal() == .alertFirstButtonReturn else { return nil }
        let code = field.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        return code.isEmpty ? nil : code
    }

    func disconnect() {
        if isConnecting {
            cancelConnection()
            return
        }
        guard isConnected, !isBusy else { return }
        // 用户主动断开 → 取消任何待执行的自动重连
        cancelAutoReconnect()
        isBusy = true
        statusText = "正在断开…"
        appLog(.info, "用户手动断开")

        let disconnectMode = activeMode ?? runningMode

        Task.detached { [weak self] in
            let errMsg: String?
            do {
                try Self.cleanup(mode: disconnectMode)
                errMsg = nil
            } catch {
                errMsg = error.localizedDescription
            }
            await MainActor.run { [weak self] in
                guard let self else { return }
                self.isBusy = false
                self.isConnected = false
                self.activeMode = nil
                self.clearDiagnostics()
                self.statusText = errMsg ?? "未连接"
            }
        }
    }

    func cancelConnection() {
        guard isConnecting else { return }
        appLog(.info, "用户取消连接")
        cancelPendingConnection(
            status: "已取消连接",
            resetReconnect: true,
            reconnectAfterCleanup: false
        )
    }

    private func cancelPendingConnection(
        status: String,
        resetReconnect: Bool,
        reconnectAfterCleanup: Bool
    ) {
        let mode = runningMode
        connectionAttemptID = nil
        connectionTask?.cancel()
        connectionTask = nil
        isConnecting = false
        isBusy = true
        isConnected = false
        activeMode = nil
        statusText = "正在取消连接…"
        if resetReconnect { cancelAutoReconnect() }

        Task.detached { [weak self] in
            OpenConnectRunner.cancelPendingConnection()
            let cleanupSucceeded: Bool
            let cleanupErrorMessage: String?
            if mode == .proxy {
                OpenConnectRunner.disconnectProxyMode()
                cleanupSucceeded = true
                cleanupErrorMessage = nil
            } else {
                do {
                    try OpenConnectRunner.cleanup()
                    cleanupSucceeded = true
                    cleanupErrorMessage = nil
                } catch {
                    cleanupSucceeded = false
                    cleanupErrorMessage = error.localizedDescription
                }
            }
            await MainActor.run { [weak self] in
                guard let self, self.connectionAttemptID == nil else { return }
                self.isBusy = false
                guard cleanupSucceeded else {
                    self.cancelAutoReconnect()
                    self.statusText = "网络清理失败，已停止重连：\(cleanupErrorMessage ?? "未知错误")"
                    appLog(.error, "取消连接：\(self.statusText)")
                    return
                }
                self.statusText = status
                if reconnectAfterCleanup { self.onTunnelLost() }
            }
        }
    }

    // MARK: - Sudo helpers

    func installSudoers(thenConnect: Bool = false) {
        isBusy = true
        statusText = "正在安装组件…"
        Task.detached { [weak self] in
            let errMsg: String? = {
                do {
                    try SudoersInstaller.install()
                    // 装完之后同步跑一次 cleanup，顺手把 v0.2 残余（如果有）也清了。
                    // 完成后才允许自动连接，避免后台 cleanup 删掉新连接的 split/domain conf。
                    try OpenConnectRunner.cleanup()
                    return nil
                }
                catch { return error.localizedDescription }
            }()
            await MainActor.run { [weak self] in
                guard let self else { return }
                self.isBusy = false
                self.sudoConfigured = SudoersInstaller.isInstalled
                if let errMsg { self.statusText = errMsg }
                else if !self.isConnected { self.statusText = "未连接" }
                // 配置成功 + 凭据齐全 → 自动连接
                if errMsg == nil, thenConnect, self.canConnect {
                    self.connect()
                }
            }
        }
    }

    func uninstallSudoers() {
        isBusy = true
        Task.detached { [weak self] in
            try? SudoersInstaller.uninstall()
            await MainActor.run { [weak self] in
                guard let self else { return }
                self.isBusy = false
                self.sudoConfigured = SudoersInstaller.isInstalled
            }
        }
    }

    // MARK: - Polling

    private func startPolling() {
        pollTimer?.invalidate()
        // 1s 心跳：实时速率（菜单栏外显）需要每秒刷新一次才有"动"的感觉
        let timer = Timer(timeInterval: 1.0, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.pollTick()
            }
        }
        // .common 模式 → 菜单展开/拖窗等期间也继续 fire
        RunLoop.main.add(timer, forMode: .common)
        pollTimer = timer
    }

    private func pollTick() {
        guard isConnected else { return }

        // 按当前模式检查对应的 VPN 进程是否还活着
        let mode = activeMode ?? runningMode
        let running: Bool
        if mode == .proxy {
            running = engine == .easyconnect
                ? EasyConnectRunner.isRunning
                : OpenConnectRunner.isProxyModeRunning
        } else {
            running = OpenConnectRunner.isRunning
        }
        if isConnected, running, mode != .proxy {
            // 标准模式才采流量/解析 session；纯代理模式拿不到这些数据。
            // openconnect 长时间运行中可能内部重连并换一个 utun，session 文件是最新来源。
            parseSessionFile()
            updateTrafficStats()
            trackInbound()
        }
        guard !isBusy else { return }

        // 健康判定（纯逻辑、已单测）：进程死 / 黑洞 → 重连；健康 → 喂稳定窗口
        let facts = TunnelFacts(
            declaredConnected: isConnected,
            processAlive: running,
            mode: coreMode,
            secsSinceConnect: connectedAt.map { Date().timeIntervalSince($0) } ?? 9999,
            graceSeconds: 15,
            defaultRouteOnUtun: nil,        // 路由主动探测留作后续，先不在主线程跑 route
            inboundStalledSeconds: inboundStalledSeconds(),
            stallThreshold: 30,
            hadInboundEverSinceConnect: hadInboundEverSinceConnect,
            outboundActive: trafficOutRate > 0,
            socksReachable: nil             // proxy 主动探测留作后续
        )
        switch diagnoseTunnel(facts) {
        case .healthy:
            policy.onHealthyTick(now: Date())
        case .notConnected:
            break
        case .processDead:
            appLog(.warn, "检测到掉线（进程已退）")
            beginAutoCleanupAndReconnect()
        case .blackholeSuspect:
            appLog(.warn, "检测到掉线（疑似黑洞，无回流）")
            beginAutoCleanupAndReconnect()
        }
    }

    /// 意外掉线 → 先清理（按模式），完成后交给 policy 排重连。
    private func beginAutoCleanupAndReconnect() {
        isBusy = true
        statusText = "连接已丢失，正在清理…"
        let mode = activeMode ?? runningMode
        if mode == .proxy {
            Task.detached { [weak self] in
                OpenConnectRunner.disconnectProxyMode()
                await MainActor.run { [weak self] in
                    guard let self else { return }
                    self.isConnected = false
                    self.activeMode = nil
                    self.isBusy = false
                    self.onTunnelLost()
                }
            }
        } else {
            runCleanupDetached(reason: "意外断开自动清理") { [weak self] in
                guard let self else { return }
                self.isConnected = false
                self.activeMode = nil
                self.isBusy = false
                self.onTunnelLost()
            }
        }
    }

    // MARK: - 黑洞检测：入站字节停滞跟踪

    private func trackInbound() {
        if trafficIn != lastInboundBytes {
            lastInboundBytes = trafficIn
            lastInboundChangeAt = Date()
            if trafficIn > 0 { hadInboundEverSinceConnect = true }
        }
    }

    private func inboundStalledSeconds() -> TimeInterval {
        let ref = lastInboundChangeAt ?? connectedAt ?? Date()
        return Date().timeIntervalSince(ref)
    }

    private func resetBlackholeTracking() {
        lastInboundBytes = 0
        lastInboundChangeAt = nil
        hadInboundEverSinceConnect = false
    }

    // MARK: - 自动重连（策略驱动，纯逻辑在 XDVPNCore.ReconnectPolicy，已单测）
    //
    // 触发来源统一三处：pollTick 健康判定掉线、换网、休眠唤醒。
    // 退避节奏 / 计数清零 / 放弃由 ReconnectPolicy 决定；这里只负责计时器、等网门控与副作用。

    /// 检测到非用户意图掉线 → 交给 policy 决定退避并落地命令。
    private func onTunnelLost() {
        if isWiFiPolicyBlockingAutomaticConnect(trigger: "掉线自动重连") { return }
        guard hasCredentials else {
            statusText = "未连接（凭据不全，请手动连接）"
            appLog(.warn, "掉线但凭据不全，不自动重连")
            return
        }
        applyReconnectCommand(policy.onTunnelLost(now: Date()))
    }

    /// 把 policy 的命令落地为「计时器 + 状态文案」。
    private func applyReconnectCommand(_ cmd: ReconnectCommand) {
        autoReconnectTimer?.invalidate()
        autoReconnectTimer = nil
        switch cmd {
        case .giveUp:
            isAutoReconnecting = false
            statusText = "自动重连失败 \(policy.maxAttempts) 次，请手动重连"
            appLog(.error, "自动重连放弃（已失败 \(policy.maxAttempts) 次）")
        case .scheduleReconnect(let delay, let attempt):
            isAutoReconnecting = true
            statusText = "连接已丢失，\(Int(delay))s 后自动重连（第 \(attempt)/\(policy.maxAttempts) 次）"
            appLog(.info, "第 \(attempt)/\(policy.maxAttempts) 次自动重连，\(Int(delay))s 后")
            autoReconnectTimer = Timer.scheduledTimer(withTimeInterval: delay, repeats: false) { [weak self] _ in
                Task { @MainActor [weak self] in
                    guard let self else { return }
                    self.autoReconnectTimer = nil
                    await self.fireAutoReconnect()
                }
            }
        }
    }

    /// 计时器到点：先等网络真就绪（修唤醒/重连抢在 WiFi 握手前必失败），再静默重连。
    /// 全程用 isAutoReconnecting 守卫：用户在等网期间手动断开 → cancelAutoReconnect 置 false → 此处提前退出，
    /// 不会出现「断开后又被重连拉起」。
    private func fireAutoReconnect() async {
        guard isAutoReconnecting, !isConnected, !isBusy else { return }
        if !networkSatisfied { appLog(.info, "等待网络就绪…") }
        await awaitNetworkReady(timeout: 8)
        guard isAutoReconnecting, !isConnected, !isBusy else { return }
        if isWiFiPolicyBlockingAutomaticConnect(trigger: "自动重连") { return }
        guard hasCredentials else {
            statusText = "未连接（缺少凭据，请手动连接）"
            appLog(.warn, "缺少凭据，停止自动重连")
            isAutoReconnecting = false
            return
        }
        connect(silent: true)
    }

    /// 等到 networkSatisfied 或超时。有界等待，绝不无限阻塞。
    private func awaitNetworkReady(timeout: TimeInterval) async {
        let deadline = Date().addingTimeInterval(timeout)
        while !networkSatisfied, Date() < deadline {
            try? await Task.sleep(nanoseconds: 300_000_000)
        }
    }

    /// 用户主动连/断、或休眠前 → 取消待执行重连并清零计数。
    private func cancelAutoReconnect() {
        autoReconnectTimer?.invalidate()
        autoReconnectTimer = nil
        isAutoReconnecting = false
        policy.reset()
    }

    // MARK: - Sleep hook

    private func registerSleepHook() {
        let nc = NSWorkspace.shared.notificationCenter
        sleepObserver = nc.addObserver(
            forName: NSWorkspace.willSleepNotification,
            object: nil, queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated {
                self?.handleWillSleep()
            }
        }
        wakeObserver = nc.addObserver(
            forName: NSWorkspace.didWakeNotification,
            object: nil, queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated {
                self?.handleDidWake()
            }
        }
    }

    private func handleWillSleep() {
        // willSleep 通知给应用 ~20s 窗口。cleanup 本身最多 12s，但它要先拿 root 串行门；
        // 若此刻有连接事务在跑（cleanup 12s + connect 超时 30s），这里会在主线程上多等一轮。
        // 所以先掐掉在途连接：pending 进程一死，事务立刻解开，门随即释放。
        // 睡眠场景由 shouldReconnectAfterWake 走另一条 reconnect 路径，
        // 取消掉这里 pollTick 触发的自动重连，避免两套机制打架
        cancelAutoReconnect()
        shouldReconnectAfterWake = isConnected
        if isConnected { appLog(.warn, "休眠，断开连接") }
        let mode = activeMode ?? runningMode
        if mode == .proxy {
            guard isConnected || OpenConnectRunner.isProxyModeRunning else { return }
            OpenConnectRunner.disconnectProxyMode()
        } else {
            // 只在 sudo 已配 的情况下清；其他情况 noop 就行
            guard sudoConfigured, isConnected || OpenConnectRunner.isRunning else { return }
            OpenConnectRunner.cancelPendingConnection()
            do {
                try OpenConnectRunner.cleanup()
            } catch {
                shouldReconnectAfterWake = false
                cancelAutoReconnect()
                isConnected = false
                activeMode = nil
                clearDiagnostics()
                statusText = "网络清理失败，唤醒后不会重连：\(error.localizedDescription)"
                appLog(.error, statusText)
                return
            }
        }
        isConnected = false
        activeMode = nil
        clearDiagnostics()
        statusText = "未连接"
    }

    private func handleDidWake() {
        // 唤醒后 openconnect 进程可能还活着，但 VPN 服务端 session 已超时、
        // TLS/DTLS 连接已断，隧道实际是黑洞。进程活着 ≠ 隧道通。
        let shouldReconnect = shouldReconnectAfterWake
        shouldReconnectAfterWake = false

        let mode = activeMode ?? runningMode
        if mode == .proxy {
            if isConnected || OpenConnectRunner.isProxyModeRunning {
                isBusy = true
                statusText = "休眠唤醒，正在清理…"
                Task.detached { [weak self] in
                    OpenConnectRunner.disconnectProxyMode()
                    await MainActor.run { [weak self] in
                        guard let self else { return }
                        self.isConnected = false
                        self.activeMode = nil
                        self.isBusy = false
                        self.statusText = "未连接"
                        if shouldReconnect { self.reconnectAfterWake() }
                    }
                }
            } else if shouldReconnect {
                reconnectAfterWake()
            }
            return
        }

        // 标准模式：走 sudo cleanup
        guard sudoConfigured else { return }
        if isConnected || OpenConnectRunner.isRunning {
            isBusy = true
            statusText = "休眠唤醒，正在清理…"
            runCleanupDetached(reason: "唤醒后清理残留隧道") { [weak self] in
                guard let self else { return }
                self.isConnected = false
                self.activeMode = nil
                self.isBusy = false
                self.statusText = "未连接"
                if shouldReconnect { self.reconnectAfterWake() }
            }
        } else if shouldReconnect {
            reconnectAfterWake()
        }
    }

    /// 唤醒后自动重连。不再立即 connect()（会抢在 WiFi 握手前必失败）；
    /// 改为等网络就绪再静默重连，失败沿退避链推进。凭据不全则静默跳过。
    private func reconnectAfterWake() {
        if isWiFiPolicyBlockingAutomaticConnect(trigger: "唤醒自动重连") { return }
        guard hasCredentials else {
            statusText = "未连接（缺少凭据，请手动连接）"
            appLog(.warn, "唤醒后缺少凭据，不自动重连")
            return
        }
        statusText = "正在自动重连（等待网络就绪…）"
        appLog(.info, "唤醒，准备重连")
        isAutoReconnecting = true
        Task { @MainActor [weak self] in
            await self?.fireAutoReconnect()
        }
    }

    // MARK: - 诊断数据采集

    private func parseSessionFile() {
        guard let content = try? String(contentsOfFile: "/tmp/xdvpn.session", encoding: .utf8),
              let session = RouteScriptSession.parse(content) else {
            return
        }

        if let oldInterface = tunnelInterface, oldInterface != session.tunnelInterface {
            appLog(.info, "检测到隧道接口切换：\(oldInterface) -> \(session.tunnelInterface)")
            resetTrafficBaselines()
        }

        if tunnelInterface != session.tunnelInterface {
            tunnelInterface = session.tunnelInterface
        }
        if vpnGateway != session.vpnGateway {
            vpnGateway = session.vpnGateway
        }
        if activeRoutes != session.routes {
            activeRoutes = session.routes
        }
        if dnsProxyActive != session.dnsProxyActive {
            dnsProxyActive = session.dnsProxyActive
        }
    }

    private func updateTrafficStats() {
        guard let iface = tunnelInterface else { return }
        let info = Self.queryTunnel(iface)
        if tunnelIP != info.ip {
            tunnelIP = info.ip
        }

        var next = trafficMonitor.snapshot

        // 估算实时速率：当前样本 vs 上次样本
        let now = Date()
        if let last = lastTrafficSample {
            let dt = now.timeIntervalSince(last.at)
            if dt > 0.1 {
                let dIn = info.bytesIn >= last.inBytes ? info.bytesIn - last.inBytes : 0
                let dOut = info.bytesOut >= last.outBytes ? info.bytesOut - last.outBytes : 0
                let newInRate = UInt64(Double(dIn) / dt)
                let newOutRate = UInt64(Double(dOut) / dt)
                next.bytesInRate = newInRate
                next.bytesOutRate = newOutRate
            }
        }
        lastTrafficSample = (info.bytesIn, info.bytesOut, now)
        next.bytesIn = info.bytesIn
        next.bytesOut = info.bytesOut
        trafficMonitor.update(next)
    }

    private func clearDiagnostics() {
        connectedAt = nil
        tunnelInterface = nil
        tunnelIP = nil
        vpnGateway = nil
        activeRoutes = []
        dnsProxyActive = false
        trafficMonitor.reset()
        lastTrafficSample = nil
        // VPN 没了 socks 也必须停（出站绑的接口已无效）
        socks5.stop()
        socks5Active = false
        socks5Error = nil
    }

    private func resetTrafficBaselines() {
        trafficMonitor.resetRates()
        lastTrafficSample = nil
        resetBlackholeTracking()
    }

    struct TunnelInfo {
        var ip: String?
        var bytesIn: UInt64 = 0
        var bytesOut: UInt64 = 0
    }

    nonisolated static func queryTunnel(_ name: String) -> TunnelInfo {
        var ifap: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifap) == 0, let first = ifap else { return TunnelInfo() }
        defer { freeifaddrs(first) }

        var info = TunnelInfo()
        var cur: UnsafeMutablePointer<ifaddrs>? = first
        while let ifa = cur {
            defer { cur = ifa.pointee.ifa_next }
            guard String(cString: ifa.pointee.ifa_name) == name,
                  let addr = ifa.pointee.ifa_addr else { continue }

            let family = Int32(addr.pointee.sa_family)
            if family == AF_INET {
                var buf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                getnameinfo(addr, socklen_t(addr.pointee.sa_len),
                            &buf, socklen_t(buf.count), nil, 0, NI_NUMERICHOST)
                info.ip = String(cString: buf)
            }
            if family == AF_LINK, let data = ifa.pointee.ifa_data {
                let d = data.assumingMemoryBound(to: if_data.self).pointee
                info.bytesIn = UInt64(d.ifi_ibytes)
                info.bytesOut = UInt64(d.ifi_obytes)
            }
        }
        return info
    }

    var diagnosticsSummary: String {
        var lines: [String] = []
        lines.append("XDVPN 连接诊断")
        lines.append("协议\t\(protocolName)")
        lines.append("服务器\t\(server)")
        if engine == .easyconnect { lines.append("端口\t\(serverPort)") }
        if let gw = vpnGateway { lines.append("网关\t\(gw)") }
        if let iface = tunnelInterface { lines.append("接口\t\(iface)") }
        if let ip = tunnelIP { lines.append("地址\t\(ip)") }
        if let t = connectedAt {
            let dur = Int(Date().timeIntervalSince(t))
            lines.append("时长\t\(Self.formatDuration(dur))")
        }
        lines.append("流量\t↑ \(Self.formatBytes(trafficOut))  ↓ \(Self.formatBytes(trafficIn))")
        if !activeRoutes.isEmpty { lines.append("路由\t\(activeRoutes.joined(separator: ", "))") }
        lines.append("分流\t\(splitEnabled ? "启用" : "关闭")")
        if dnsProxyActive { lines.append("DNS 代理\t活跃") }
        return lines.joined(separator: "\n")
    }

    nonisolated static func formatDuration(_ seconds: Int) -> String {
        let h = seconds / 3600
        let m = (seconds % 3600) / 60
        let s = seconds % 60
        return String(format: "%02d:%02d:%02d", h, m, s)
    }

    nonisolated static func formatBytes(_ bytes: UInt64) -> String {
        let units = ["B", "KB", "MB", "GB", "TB"]
        var value = Double(bytes)
        var idx = 0
        while value >= 1024 && idx < units.count - 1 { value /= 1024; idx += 1 }
        return idx == 0 ? "\(bytes) B" : String(format: "%.1f %@", value, units[idx])
    }

    /// 固定 8 字符宽的速率格式（菜单栏标题用）—— 永远不抖
    /// KB 为最小单位：
    ///   "  0 KB/s"  < 1 KB
    ///   " 12 KB/s"  / "999 KB/s"
    ///   "1.5 MB/s"  / "9.9 MB/s"  (< 10 MB，一位小数)
    ///   " 12 MB/s"  / "999 MB/s"  (≥ 10 MB，整数)
    ///   "1.5 GB/s"  / "9.9 GB/s"
    nonisolated static func formatRate(_ bps: UInt64) -> String {
        let kb = Double(bps) / 1024.0

        if kb < 1024 {
            return String(format: "%3d KB/s", Int(kb))
        }
        let mb = kb / 1024.0
        if mb < 1024 {
            if mb < 10 { return String(format: "%.1f MB/s", mb) }
            return String(format: "%3d MB/s", Int(mb))
        }
        let gb = mb / 1024.0
        if gb < 10 { return String(format: "%.1f GB/s", gb) }
        return String(format: "%3d GB/s", Int(gb))
    }

    // MARK: - Internal helpers

    nonisolated private static func cleanup(mode: RunningMode) throws {
        switch mode {
        case .proxy:
            OpenConnectRunner.disconnectProxyMode()
        case .split, .full:
            try OpenConnectRunner.cleanup()
        }
    }

    /// 在后台跑 cleanup。只有成功才执行 completion；失败会停止自动重连并显式报错。
    @discardableResult
    private func runCleanupDetached(
        reason: String,
        completion: (@MainActor () -> Void)? = nil
    ) -> Task<String?, Never> {
        Task.detached { [weak self] in
            let cleanupError: Error?
            do {
                try OpenConnectRunner.cleanup()
                cleanupError = nil
            } catch {
                cleanupError = error
            }
            // split/domain 配置由 cleanup helper 在 root operation gate 内删除。
            // 这里不能再删：新的 replaceConnection 可能已写入下一次连接的配置。
            await MainActor.run { [weak self] in
                guard let self else { return }
                let cleanupSucceeded = cleanupError == nil
                guard cleanupSucceeded else {
                    self.cancelAutoReconnect()
                    self.isConnected = false
                    self.activeMode = nil
                    self.isBusy = false
                    self.statusText = "网络清理失败，已停止重连：\(cleanupError?.localizedDescription ?? "未知错误")"
                    appLog(.error, "\(reason)：\(self.statusText)")
                    return
                }
                // 不改 isBusy —— 启动期间的 cleanup 是静默的，不应该锁 UI
                if let completion { completion() }
                else {
                    // 没 completion → 静默 cleanup，不改 statusText
                    // 只在真的已经不跑了的情况下确认 isConnected
                    if !OpenConnectRunner.isRunning, self.isConnected {
                        self.isConnected = false
                        self.activeMode = nil
                        self.statusText = "未连接"
                    }
                }
                _ = reason  // 目前不输出日志，保留参数便于后续加 os_log
            }
            return cleanupError?.localizedDescription
        }
    }
}

#if DEBUG
// 调试注入：让 DebugServer 能 curl 驱动重连状态机、读内部量（仅 DEBUG 编进去）。
// 放在同文件内才能访问 private 成员。
extension VPNController {
    var debugReconnectState: [String: Any] {
        [
            "isConnected": isConnected,
            "isBusy": isBusy,
            "isAutoReconnecting": isAutoReconnecting,
            "policyAttempt": policy.attempt,
            "policyMaxAttempts": policy.maxAttempts,
            "networkSatisfied": networkSatisfied,
            "runningMode": runningMode.rawValue,
            "statusText": statusText,
            "shouldReconnectAfterWake": shouldReconnectAfterWake,
            "hadInboundEver": hadInboundEverSinceConnect,
            "inboundStalledSec": Int(inboundStalledSeconds()),
        ]
    }

    func debugSimulateWillSleep() { handleWillSleep() }
    func debugSimulateDidWake() { handleDidWake() }
    func debugSimulateTunnelLost() { beginAutoCleanupAndReconnect() }
    func debugSimulateNetworkChange() { handleNetworkChanged() }
    func debugSetNetworkSatisfied(_ v: Bool) { networkSatisfied = v }
}
#endif
