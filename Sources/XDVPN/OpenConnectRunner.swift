import Foundation
import XDVPNCore

private final class PendingConnectionProcess: @unchecked Sendable {
    private let lock = NSLock()
    private var pid: pid_t?

    func register(_ pid: pid_t) {
        lock.lock()
        self.pid = pid
        lock.unlock()
    }

    func clear(_ pid: pid_t) {
        lock.lock()
        if self.pid == pid { self.pid = nil }
        lock.unlock()
    }

    func cancel() {
        lock.lock()
        let pid = self.pid
        lock.unlock()
        if let pid { kill(pid, SIGTERM) }
    }
}

enum VPNError: LocalizedError {
    case openconnectNotFound
    case invalidProtocol
    case connectFailed(String)
    case sudoNotConfigured
    case cleanupFailed(String)
    /// 服务器证书未通过校验。pin 是 openconnect 给出的建议指纹，
    /// mismatch=true 表示与账户里已记录的指纹不一致。
    case certificateNotTrusted(pin: String, mismatch: Bool)

    var errorDescription: String? {
        switch self {
        case .openconnectNotFound: return "安装包缺少内置 openconnect，请重新下载 XDVPN"
        case .invalidProtocol: return "不支持的协议"
        case .connectFailed(let s): return "连接失败：\(s)"
        case .sudoNotConfigured: return "sudo 免密未配置或规则不完整，请重新点击\"一键配置\""
        case .cleanupFailed(let s): return "清理失败：\(s)"
        case .certificateNotTrusted(_, let mismatch):
            if mismatch {
                return "服务器证书与账户里记录的指纹不一致。若服务器确实更换了证书，请先清除已记录指纹再重连。"
            }
            return "服务器证书校验失败。可在账户设置里勾选「信任服务器证书」后重连。"
        }
    }
}

/// 封装 openconnect 进程的生命周期。
/// v0.3 相比 v0.2 的关键变化：
/// 1) 用 `--script=xdvpn-route-script` 替代默认 vpnc-script
///    → 路由改用 def1 技巧，系统原有 default route 永远不被碰
/// 2) 不再 save/restore 原网关；cleanup 只删我们自己加过的东西
/// 3) disconnect == cleanup，完全同一段代码（跑 xdvpn-cleanup helper）
///    → 没有"修复路由"的概念，也没有分叉路径
enum OpenConnectRunner {
    /// Homebrew 构建的 GnuTLS 会写死构建机上的 CA 路径；运行时显式使用 macOS 系统 CA。
    static let caFilePath = "/etc/ssl/cert.pem"
    /// openconnect 写的 pid 文件（/tmp，reboot 持久但 3 天无访问会被 periodic 清）
    static let pidPath = "/tmp/xdvpn.pid"
    /// 纯代理模式独立 pid 文件（无 sudo，user-owned）
    static let proxyModePidPath = "/tmp/xdvpn-proxy.pid"
    private static let pendingConnection = PendingConnectionProcess()
    private static let rootTunnelOperationGate = ExclusiveOperationGate()
    private static let connectionTimeout: TimeInterval = 30

    static let protocols = ["anyconnect", "nc", "gp", "pulse", "f5", "fortinet", "array"]

    /// UI 可选协议：上面这些标准协议 + EasyConnect 引擎。
    /// `protocols` 本身仍是 openconnect 的白名单，EasyConnect 不能混进去。
    static var selectableProtocols: [String] { protocols + [EasyConnectRunner.protocolName] }

    // MARK: - Connect

    /// 清掉旧隧道后启动 openconnect。--background 让它在建好隧道、跑完 route-script 之后再 fork。
    /// 所以本函数返回 = 连接已建立 + session.state 已写好。
    /// 调用线程：**不要**在 MainActor 上跑（会阻塞 UI）。
    static func connect(
        protocolName: String,
        server: String,
        authGroup: String = "",
        user: String,
        password: String,
        otp: String? = nil,
        trustServerCert: Bool = false,
        serverCertPin: String? = nil
    ) throws {
        _ = try replaceConnection(
            protocolName: protocolName,
            server: server,
            authGroup: authGroup,
            user: user,
            password: password,
            otp: otp,
            trustServerCert: trustServerCert,
            serverCertPin: serverCertPin
        ) {
            // Callers without split/domain configuration still get the same atomic
            // cleanup -> connect transaction and cannot bypass the operation gate.
        }
    }

    /// Atomically replaces a privileged tunnel. `prepare` writes the split/domain files
    /// after stale state is gone and before openconnect's route script reads them.
    ///
    /// 返回本次新学到的服务器证书指纹；已有指纹或未启用信任时返回 nil。
    @discardableResult
    static func replaceConnection(
        protocolName: String,
        server: String,
        authGroup: String = "",
        user: String,
        password: String,
        otp: String? = nil,
        trustServerCert: Bool = false,
        serverCertPin: String? = nil,
        prepare: () throws -> Void
    ) throws -> String? {
        try rootTunnelOperationGate.perform {
            try connectTransaction(
                protocolName: protocolName,
                server: server,
                authGroup: authGroup,
                user: user,
                password: password,
                otp: otp,
                trustServerCert: trustServerCert,
                serverCertPin: serverCertPin,
                prepare: prepare
            )
        }
    }

    /// 首次开启「信任服务器证书」时还不知道指纹：openconnect 会先因证书校验失败退出，
    /// 从输出里取回它建议的 pin-sha256 后，重新做一遍完整事务再连。
    private static func connectTransaction(
        protocolName: String,
        server: String,
        authGroup: String,
        user: String,
        password: String,
        otp: String?,
        trustServerCert: Bool,
        serverCertPin: String?,
        prepare: () throws -> Void
    ) throws -> String? {
        try cleanupUnlocked()
        try prepare()
        do {
            try connectUnlocked(
                protocolName: protocolName,
                server: server,
                authGroup: authGroup,
                user: user,
                password: password,
                otp: otp,
                serverCert: serverCertPin
            )
            return nil
        } catch VPNError.certificateNotTrusted(let pin, false)
            where trustServerCert && normalizedPin(serverCertPin) == nil
        {
            try cleanupUnlocked()
            try prepare()
            try connectUnlocked(
                protocolName: protocolName,
                server: server,
                authGroup: authGroup,
                user: user,
                password: password,
                otp: otp,
                serverCert: pin
            )
            return pin
        }
    }

    private static func connectUnlocked(
        protocolName: String,
        server: String,
        authGroup: String,
        user: String,
        password: String,
        otp: String?,
        serverCert: String?
    ) throws {
        guard protocols.contains(protocolName) else { throw VPNError.invalidProtocol }
        // 清掉可能残留的旧 pid 文件（openconnect 会创建新的，但防御一下）
        try? FileManager.default.removeItem(atPath: pidPath)

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/sudo")
        // 所有参数由 arguments 传入，不经 shell，密码不会被日志捕获。
        // sudoers 只放行 xdvpn-openconnect wrapper，wrapper 固定 openconnect 参数。
        proc.arguments = [
            "-n", // 非交互；sudoers 没配会立刻失败
            SudoersInstaller.openconnectWrapperPath,
            "--protocol", protocolName,
            "--user", user,
        ] + authGroupArguments(authGroup, separate: true)
            + otpArguments(otp)
            + serverCertArguments(serverCert)
            + [
                "--server",
                server,
            ]

        let stdin = Pipe()
        let stderr = Pipe()
        proc.standardInput = stdin
        proc.standardError = stderr
        // 不接 stdout —— openconnect 自己写 syslog，我们不需要另一份 log 文件

        do {
            try proc.run()
        } catch {
            throw VPNError.connectFailed(error.localizedDescription)
        }
        pendingConnection.register(proc.processIdentifier)
        defer { pendingConnection.clear(proc.processIdentifier) }

        // --passwd-on-stdin 下第一行是密码；需要二次验证码时第二行是验证码。
        stdin.fileHandleForWriting.write(Data(stdinPayload(password: password, otp: otp).utf8))
        try? stdin.fileHandleForWriting.close()

        let failure = try waitForConnectionProcess(proc, stderr: stderr)
        if failure.contains("a password is required")
            || failure.contains("sudo:")
            || failure.contains("no tty present")
        {
            throw VPNError.sudoNotConfigured
        }
        if !failure.isEmpty {
            if let pin = ServerCertPin.extract(from: failure) {
                throw VPNError.certificateNotTrusted(
                    pin: pin,
                    mismatch: normalizedPin(serverCert) != nil
                )
            }
            throw VPNError.connectFailed(describeFailure(failure))
        }
    }

    // MARK: - Cleanup（== Disconnect）

    /// 调 xdvpn-cleanup：停我们的 openconnect、清我们 session 里记下的一切。
    /// 幂等、安全、可在任何时机反复调（启动时 / 用户点断开 / 合盖前）。
    /// 调用线程：不要在 MainActor（阻塞最多 ~12s 等 vpnc-script 回收）。
    static func cleanup() throws {
        try rootTunnelOperationGate.perform {
            try cleanupUnlocked()
        }
    }

    private static func cleanupUnlocked() throws {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/sudo")
        proc.arguments = ["-n", SudoersInstaller.cleanupPath]
        let errPipe = Pipe()
        proc.standardError = errPipe
        do {
            try proc.run()
            proc.waitUntilExit()
        } catch {
            throw VPNError.cleanupFailed(error.localizedDescription)
        }
        if proc.terminationStatus != 0 {
            let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
            let msg =
                String(data: errData, encoding: .utf8)?
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                ?? "exit \(proc.terminationStatus)"
            throw VPNError.cleanupFailed(msg.isEmpty ? "exit \(proc.terminationStatus)" : msg)
        }
    }

    /// disconnect 和 cleanup 是完全同义的。提供别名让调用方代码更易读。
    static func disconnect() throws { try cleanup() }

    // MARK: - 纯代理模式 (userspace, no sudo)
    //
    // openconnect --script-tun --script "ocproxy -D <port>" ...
    //   - 不创建 utun → 不需要 sudo
    //   - openconnect 把 IP 包通过 pipe 喂给 ocproxy
    //   - ocproxy 用 lwIP 在用户态实现 TCP/IP 栈，暴露 SOCKS5
    //   - 完全不动 macOS 路由表 / DNS resolver / 任何系统状态

    /// 在 app bundle 里找 ocproxy，或回退到 brew 安装
    static func locateOcproxy() -> String? {
        if let resourcePath = Bundle.main.resourcePath {
            let bundled = resourcePath + "/openconnect/bin/ocproxy"
            if FileManager.default.isExecutableFile(atPath: bundled) {
                return bundled
            }
        }
        for path in ["/opt/homebrew/bin/ocproxy", "/usr/local/bin/ocproxy"] {
            if FileManager.default.isExecutableFile(atPath: path) {
                return path
            }
        }
        return nil
    }

    /// 在 app bundle 里找 openconnect
    static func locateBundledOpenconnect() -> String? {
        guard let resourcePath = Bundle.main.resourcePath else { return nil }
        let path = resourcePath + "/openconnect/bin/openconnect"
        return FileManager.default.isExecutableFile(atPath: path) ? path : nil
    }

    /// 启动纯代理模式：openconnect + ocproxy，user 身份，无 sudo。
    /// 返回本次新学到的服务器证书指纹；已有指纹或未启用信任时返回 nil。
    /// 调用线程：**不要** MainActor（同步阻塞等到 connect 完成）
    @discardableResult
    static func connectProxyMode(
        protocolName: String,
        server: String,
        authGroup: String = "",
        user: String,
        password: String,
        otp: String? = nil,
        trustServerCert: Bool = false,
        serverCertPin: String? = nil,
        dnsServers: [String] = [],
        socksPort: UInt16
    ) throws -> String? {
        do {
            try launchProxyMode(
                protocolName: protocolName,
                server: server,
                authGroup: authGroup,
                user: user,
                password: password,
                otp: otp,
                serverCert: serverCertPin,
                dnsServers: dnsServers,
                socksPort: socksPort
            )
            return nil
        } catch VPNError.certificateNotTrusted(let pin, false)
            where trustServerCert && normalizedPin(serverCertPin) == nil
        {
            try launchProxyMode(
                protocolName: protocolName,
                server: server,
                authGroup: authGroup,
                user: user,
                password: password,
                otp: otp,
                serverCert: pin,
                dnsServers: dnsServers,
                socksPort: socksPort
            )
            return pin
        }
    }

    private static func launchProxyMode(
        protocolName: String,
        server: String,
        authGroup: String,
        user: String,
        password: String,
        otp: String?,
        serverCert: String?,
        dnsServers: [String],
        socksPort: UInt16
    ) throws {
        guard protocols.contains(protocolName) else { throw VPNError.invalidProtocol }

        guard let openconnectBin = locateBundledOpenconnect() else {
            throw VPNError.connectFailed("找不到 bundled openconnect")
        }
        guard FileManager.default.isReadableFile(atPath: caFilePath) else {
            throw VPNError.connectFailed("系统 CA 证书不可读：\(caFilePath)")
        }
        guard let ocproxyBin = locateOcproxy() else {
            throw VPNError.connectFailed("找不到 ocproxy。请 brew install ocproxy，或重新打包 app")
        }

        // 清掉旧 pid 文件（防御性）
        try? FileManager.default.removeItem(atPath: proxyModePidPath)

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: openconnectBin)
        // 和 wrapper 一致：stdin 上那一行只当密码用，其余提问一律不回答。否则登录页多出
        // 一个下拉框（如认证组）时，openconnect 会把密码读成那一项的答案，再原样印进报错。
        // 有二次验证码时必须去掉 --non-inter，openconnect 才会从 stdin 读第二行。
        var arguments = [
            "--background",
            "--cafile=" + caFilePath,
            // 客户端每 5s 主动 DPD 探死链：服务端 idle 踢会话 / DTLS 假死后秒级被发现，
            // openconnect 自愈失败即退出，pollTick 的进程探活随即接管重连。零 sudo 代价（user 态）。
            "--force-dpd=5",
            "--pid-file=" + proxyModePidPath,
            "--script-tun",
            // openconnect 通过 sh -c 执行 script string，所以 ocproxy 路径要 quote
            "--script", proxyScriptCommand(
                ocproxyBin: ocproxyBin,
                socksPort: socksPort,
                dnsServers: dnsServers
            ),
            "--protocol", protocolName,
            "--passwd-on-stdin",
        ]
        if normalizedOTP(otp) == nil {
            arguments.append("--non-inter")
        }
        arguments += ["--user", user]
        arguments += authGroupArguments(authGroup, separate: false)
        arguments += serverCertArguments(serverCert, separate: false)
        arguments.append(server)
        proc.arguments = arguments

        let stdin = Pipe()
        let stderr = Pipe()
        proc.standardInput = stdin
        proc.standardError = stderr

        do {
            try proc.run()
        } catch {
            throw VPNError.connectFailed(error.localizedDescription)
        }
        pendingConnection.register(proc.processIdentifier)
        defer { pendingConnection.clear(proc.processIdentifier) }

        // --passwd-on-stdin 下第一行是密码；需要二次验证码时第二行是验证码。
        stdin.fileHandleForWriting.write(Data(stdinPayload(password: password, otp: otp).utf8))
        try? stdin.fileHandleForWriting.close()

        let failure = try waitForConnectionProcess(proc, stderr: stderr)
        if !failure.isEmpty {
            if let pin = ServerCertPin.extract(from: failure) {
                throw VPNError.certificateNotTrusted(
                    pin: pin,
                    mismatch: normalizedPin(serverCert) != nil
                )
            }
            throw VPNError.connectFailed(describeFailure(failure))
        }
    }

    /// 缺认证组或认证组填错时，换成一句列出可选项的话；其他失败原样返回。
    private static func describeFailure(_ failure: String) -> String {
        authGroupHint(fromOpenConnectOutput: failure) ?? failure
    }

    /// 认证组（AnyConnect 的 group、Juniper 的 realm、GlobalProtect 的 gateway）。
    /// 留空就不传，openconnect 的行为与没有这个字段时一致。
    /// wrapper 只认分开的两个参数；直接调 openconnect 时用 `=` 形式，
    /// 这样以 `-` 开头的组名不会被当成另一个选项。
    private static func authGroupArguments(_ authGroup: String, separate: Bool) -> [String] {
        let group = authGroup.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !group.isEmpty else { return [] }
        return separate ? ["--authgroup", group] : ["--authgroup=" + group]
    }

    /// 服务器证书指纹。只接受 ServerCertPin 认可的 pin-sha256 格式；
    /// 未启用信任或还没学到指纹时不追加任何参数，行为与旧版一致。
    private static func serverCertArguments(_ pin: String?, separate: Bool = true) -> [String] {
        guard let pin = normalizedPin(pin), ServerCertPin.isValid(pin) else { return [] }
        return separate ? ["--servercert", pin] : ["--servercert=" + pin]
    }

    private static func normalizedPin(_ pin: String?) -> String? {
        let value = pin?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return value.isEmpty ? nil : value
    }

    /// 二次验证码会作为 stdin 的一行喂给 openconnect。去掉空白和控制字符，
    /// 避免粘贴时带进来的换行变成额外的回答。不记录、不落盘。
    private static func normalizedOTP(_ otp: String?) -> String? {
        guard let otp else { return nil }
        let scalars = otp.unicodeScalars.filter {
            !CharacterSet.whitespacesAndNewlines.contains($0)
                && !CharacterSet.controlCharacters.contains($0)
        }
        let value = String(String.UnicodeScalarView(scalars))
        return value.isEmpty ? nil : value
    }

    /// wrapper 只认这个开关；它负责在给 openconnect 传参时去掉 `--non-inter`。
    private static func otpArguments(_ otp: String?) -> [String] {
        normalizedOTP(otp) == nil ? [] : ["--otp-on-stdin"]
    }

    /// 密码在第一行；有验证码时第二行是验证码。
    private static func stdinPayload(password: String, otp: String?) -> String {
        guard let code = normalizedOTP(otp) else { return password + "\n" }
        return password + "\n" + code + "\n"
    }

    /// ocproxy 只从 `INTERNAL_IP4_DNS` 环境变量读取 DNS；服务器没下发 DNS 时
    /// openconnect 会显式 unset 它，所以在 shell 里给 ocproxy 进程重新赋值。
    /// 只拼接再次校验过的 IPv4，避免 `--script` 字符串被注入。
    private static func proxyScriptCommand(
        ocproxyBin: String,
        socksPort: UInt16,
        dnsServers: [String]
    ) -> String {
        let base = "'\(ocproxyBin)' -D \(socksPort)"
        let dns = dnsServers.filter(isValidIPv4).prefix(3).joined(separator: " ")
        guard !dns.isEmpty else { return base }
        return "INTERNAL_IP4_DNS='\(dns)' exec \(base)"
    }

    private static func isValidIPv4(_ s: String) -> Bool {
        var addr = in_addr()
        return s.withCString { inet_pton(AF_INET, $0, &addr) == 1 }
    }

    static func cancelPendingConnection() {
        pendingConnection.cancel()
    }

    /// `--background` returns only after authentication and tunnel setup. Bound
    /// that foreground phase so a stale HTTPS socket cannot keep the UI busy forever.
    private static func waitForConnectionProcess(
        _ proc: Process,
        stderr: Pipe,
        timeout: TimeInterval = connectionTimeout
    ) throws -> String {
        let deadline = Date().addingTimeInterval(timeout)
        while proc.isRunning, Date() < deadline {
            Thread.sleep(forTimeInterval: 0.1)
        }

        if proc.isRunning {
            killAndWait(proc.processIdentifier)
            proc.waitUntilExit()
            throw VPNError.connectFailed("连接服务器超时（\(Int(timeout)) 秒）")
        }

        guard proc.terminationStatus != 0 else { return "" }
        let errData = stderr.fileHandleForReading.readDataToEndOfFile()
        let message = String(data: errData, encoding: .utf8)?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return message.isEmpty ? "exit \(proc.terminationStatus)" : message
    }

    /// 断开纯代理模式：kill openconnect + ocproxy
    /// 现实里 openconnect 死了 ocproxy 不一定跟着死（pipe 闭了 ocproxy 也可能继续 listen），
    /// 所以两个都得显式清掉
    static func disconnectProxyMode() {
        // 纯代理模式有两个实现（ocproxy / zju-connect），调用方把它们当成同一类残留清理，
        // 这样网络切换、休眠、取消连接等路径不会漏掉 EasyConnect 的子进程。
        EasyConnectRunner.disconnect()

        // 1) 拿 openconnect 的 pid 从 pid-file 中
        let ocPid: pid_t? = {
            guard let s = try? String(contentsOfFile: proxyModePidPath, encoding: .utf8) else { return nil }
            return pid_t(s.trimmingCharacters(in: .whitespacesAndNewlines))
        }()
        if let pid = ocPid {
            killAndWait(pid)
        }

        // 2) 兜底：找孤儿 ocproxy 和 openconnect。**只匹配 bundle 里的绝对路径**，
        //    避免误杀用户在别处装的 ocproxy / openconnect。
        //    Bundle 路径形如 `XDVPN.app/Contents/Resources/openconnect/bin/<bin>`，
        //    用 pgrep 的全路径匹配既能精确锁定我们启的进程，又能跨多份 .app 安装（如 dev + 生产）。
        if let resourcePath = Bundle.main.resourcePath {
            let ocproxyPath = resourcePath + "/openconnect/bin/ocproxy"
            let openconnectPath = resourcePath + "/openconnect/bin/openconnect"
            for pid in pidsMatching(command: ocproxyPath) { killAndWait(pid) }
            for pid in pidsMatching(command: openconnectPath) { killAndWait(pid) }
        }

        try? FileManager.default.removeItem(atPath: proxyModePidPath)
    }

    private static func killAndWait(_ pid: pid_t) {
        kill(pid, SIGTERM)
        for _ in 0..<20 {  // 最多 2s
            if kill(pid, 0) != 0 { break }
            usleep(100_000)
        }
        if kill(pid, 0) == 0 { kill(pid, SIGKILL) }
    }

    /// 用 `pgrep -f <pattern>` 找匹配命令行的 pid
    private static func pidsMatching(command: String) -> [pid_t] {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/pgrep")
        proc.arguments = ["-f", command]
        let out = Pipe()
        proc.standardOutput = out
        proc.standardError = FileHandle.nullDevice
        do {
            try proc.run()
            proc.waitUntilExit()
        } catch { return [] }

        let data = out.fileHandleForReading.readDataToEndOfFile()
        return (String(data: data, encoding: .utf8) ?? "")
            .split(separator: "\n")
            .compactMap { pid_t($0.trimmingCharacters(in: .whitespaces)) }
            .filter { $0 != ProcessInfo.processInfo.processIdentifier }  // 不杀自己
    }

    static var proxyModePid: pid_t? {
        guard let s = try? String(contentsOfFile: proxyModePidPath, encoding: .utf8) else { return nil }
        return pid_t(s.trimmingCharacters(in: .whitespacesAndNewlines))
    }

    static var isProxyModeRunning: Bool {
        guard let pid = proxyModePid else { return false }
        return isAlive(pid)
    }

    // MARK: - Status query

    static func currentPid() -> pid_t? {
        guard let s = try? String(contentsOfFile: pidPath, encoding: .utf8) else { return nil }
        return pid_t(s.trimmingCharacters(in: .whitespacesAndNewlines))
    }

    static func isAlive(_ pid: pid_t) -> Bool {
        // kill 0 不发信号，只校验是否有权（EPERM 也算活着，只是非本用户）
        return kill(pid, 0) == 0 || errno == EPERM
    }

    static var isRunning: Bool {
        guard let pid = currentPid() else { return false }
        return isAlive(pid)
    }
}
