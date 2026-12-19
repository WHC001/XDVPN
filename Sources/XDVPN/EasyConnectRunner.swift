import Foundation
import XDVPNCore

/// zju-connect 的 stderr/stdout 收集器。
/// readabilityHandler 在后台队列写，连接线程读，所以必须自己加锁。
private final class EasyConnectOutput: @unchecked Sendable {
    private let lock = NSLock()
    private var lines: [String] = []
    private let limit = 200

    func append(_ text: String) {
        lock.lock()
        for line in text.split(whereSeparator: \.isNewline) {
            lines.append(String(line))
            if lines.count > limit { lines.removeFirst(lines.count - limit) }
        }
        lock.unlock()
    }

    func snapshot() -> [String] {
        lock.lock()
        defer { lock.unlock() }
        return lines
    }

    func contains(_ marker: String) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return lines.contains { $0.contains(marker) }
    }
}

/// 持有运行中的 Process。Process 一旦被释放，terminationHandler 就不会再触发，
/// 所以连接成功后必须留一个强引用，直到断开。
private final class EasyConnectProcess: @unchecked Sendable {
    private let lock = NSLock()
    private var process: Process?

    func store(_ process: Process?) {
        lock.lock()
        self.process = process
        lock.unlock()
    }

    var current: Process? {
        lock.lock()
        defer { lock.unlock() }
        return process
    }
}

/// 封装 zju-connect 子进程（深信服 EasyConnect 私有协议）。
///
/// 和 OpenConnectRunner 的纯代理模式同构：用户态运行、不创建 utun、
/// 不改系统路由和 DNS，只在本地暴露 SOCKS5 供上层客户端使用。
///
/// 二进制不随 App 分发（zju-connect 是 AGPL-3.0），由用户自行安装。
enum EasyConnectRunner {
    static let protocolName = VPNEngine.easyConnectProtocolName
    static let pidPath = "/tmp/xdvpn-easyconnect.pid"
    /// zju-connect 登录并建立隧道后打印这一行。
    static let readyMarker = "VPN client started"
    static let connectionTimeout: TimeInterval = 40
    /// zju-connect 只支持环境变量传密码，不支持 stdin。
    static let passwordEnvironmentKey = "ZJU_CONNECT_PASSWORD"
    static let binaryEnvironmentKey = "XDVPN_EASYCONNECT_BIN"
    static let executableName = "zju-connect"

    private static let output = EasyConnectOutput()
    private static let running = EasyConnectProcess()

    // MARK: - 二进制定位

    /// 允许用户通过环境变量覆盖路径（开发联调用），否则依次找 bundle、Homebrew 路径。
    static func locateBinary() -> String? {
        var candidates: [String] = []
        if let override = ProcessInfo.processInfo.environment[binaryEnvironmentKey],
           !override.isEmpty {
            candidates.append(override)
        }
        // 预留给以后可能的内置分发方式；当前 build.sh 不打包这个二进制。
        if let resourcePath = Bundle.main.resourcePath {
            candidates.append(resourcePath + "/easyconnect/" + executableName)
        }
        candidates.append("/opt/homebrew/bin/" + executableName)
        candidates.append("/usr/local/bin/" + executableName)
        return candidates.first { FileManager.default.isExecutableFile(atPath: $0) }
    }

    static var installHint: String {
        "未找到 zju-connect。请从 github.com/Mythologyli/zju-connect/releases 下载后放到 "
            + "/usr/local/bin/zju-connect 或 /opt/homebrew/bin/zju-connect"
    }

    // MARK: - Connect

    /// 启动 zju-connect 并等到它完成登录。返回子进程 pid。
    /// 调用线程：**不要**在 MainActor 上跑（阻塞等待就绪）。
    static func connect(
        server: String,
        port: Int,
        user: String,
        password: String,
        otp: String?,
        socksPort: UInt16
    ) throws -> pid_t {
        guard (1...65535).contains(port) else {
            throw VPNError.connectFailed("端口不合法：\(port)")
        }
        guard !server.isEmpty, !user.isEmpty else {
            throw VPNError.connectFailed("服务器地址或用户名为空")
        }
        guard let binary = locateBinary() else {
            throw VPNError.connectFailed(installHint)
        }

        disconnect()

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: binary)
        proc.arguments = [
            "-protocol", protocolName,
            "-server", server,
            "-port", String(port),
            "-username", user,
            // 非 ZJU 部署：不套用浙大专属服务器和规则。
            "-disable-zju-config",
            "-disable-multi-line",
            "-remote-dns-server", "auto",
            "-socks-bind", "127.0.0.1:\(socksPort)",
            "-http-bind", "",
        ]
        // 密码不进 argv（ps 对同机其他用户可见），改走环境变量。
        var environment = ProcessInfo.processInfo.environment
        environment[passwordEnvironmentKey] = password
        proc.environment = environment

        let stdin = Pipe()
        let stdoutPipe = Pipe()
        let stderrPipe = Pipe()
        proc.standardInput = stdin
        proc.standardOutput = stdoutPipe
        proc.standardError = stderrPipe

        // 子进程退出时清掉自己的 pid 文件，避免 stale pid 让探活误判。
        proc.terminationHandler = { finished in
            EasyConnectRunner.handleTermination(pid: finished.processIdentifier)
        }

        for pipe in [stdoutPipe, stderrPipe] {
            pipe.fileHandleForReading.readabilityHandler = { handle in
                let data = handle.availableData
                guard !data.isEmpty, let text = String(data: data, encoding: .utf8) else { return }
                output.append(text)
            }
        }

        do {
            try proc.run()
        } catch {
            throw VPNError.connectFailed(error.localizedDescription)
        }

        // 需要二次验证码时预写一行；zju-connect 在服务端返回 NextAuth=2 时从 stdin 读。
        // pipe 必须保持打开，否则后续读取直接 EOF。
        if let code = normalizedOTP(otp) {
            stdin.fileHandleForWriting.write(Data((code + "\n").utf8))
        } else {
            try? stdin.fileHandleForWriting.close()
        }
        running.store(proc)

        let deadline = Date().addingTimeInterval(connectionTimeout)
        while Date() < deadline {
            if output.contains(readyMarker) { break }
            if !proc.isRunning { break }
            Thread.sleep(forTimeInterval: 0.1)
        }

        stdoutPipe.fileHandleForReading.readabilityHandler = nil
        stderrPipe.fileHandleForReading.readabilityHandler = nil
        defer { try? stdin.fileHandleForWriting.close() }

        let ready = output.contains(readyMarker) && proc.isRunning
        guard ready else {
            let wasRunning = proc.isRunning
            let status: Int32? = wasRunning ? nil : proc.terminationStatus
            killAndWait(proc.processIdentifier)
            running.store(nil)
            try? FileManager.default.removeItem(atPath: pidPath)
            if wasRunning {
                throw VPNError.connectFailed(
                    "EasyConnect 登录超时（\(Int(connectionTimeout)) 秒）。"
                        + describeFailure(lines: output.snapshot(), exitStatus: nil)
                )
            }
            throw VPNError.connectFailed(
                describeFailure(lines: output.snapshot(), exitStatus: status)
            )
        }

        try? String(proc.processIdentifier).write(toFile: pidPath, atomically: true, encoding: .utf8)
        return proc.processIdentifier
    }

    // MARK: - 状态与清理

    static var pid: pid_t? {
        guard let raw = try? String(contentsOfFile: pidPath, encoding: .utf8) else { return nil }
        return pid_t(raw.trimmingCharacters(in: .whitespacesAndNewlines))
    }

    static var isRunning: Bool {
        guard let pid, pid > 0 else { return false }
        return OpenConnectRunner.isAlive(pid)
    }

    static func disconnect() {
        if let pid, pid > 0 {
            killAndWait(pid)
        }
        if let process = running.current, process.isRunning {
            killAndWait(process.processIdentifier)
        }
        running.store(nil)
        try? FileManager.default.removeItem(atPath: pidPath)
    }

    private static func handleTermination(pid: pid_t) {
        // 只清自己的 pid 文件：重连时旧进程晚到的退出通知不能删掉新实例的记录。
        guard let current = EasyConnectRunner.pid, current == pid else { return }
        try? FileManager.default.removeItem(atPath: pidPath)
    }

    // MARK: - 诊断信息

    private static func normalizedOTP(_ otp: String?) -> String? {
        guard let otp else { return nil }
        let scalars = otp.unicodeScalars.filter {
            !CharacterSet.whitespacesAndNewlines.contains($0)
                && !CharacterSet.controlCharacters.contains($0)
        }
        let value = String(String.UnicodeScalarView(scalars))
        return value.isEmpty ? nil : value
    }

    /// 把 zju-connect 的输出收敛成一句能给用户看的原因。
    /// 日志里有 TWFID、CSRF、RSA 公钥和资源列表，一律不带进 UI / LogStore。
    private static func describeFailure(lines: [String], exitStatus: Int32?) -> String {
        let joined = lines.joined(separator: "\n")
        if joined.contains("TOTP required") {
            return "该服务器要求 TOTP 密钥认证，当前版本只支持用户名/密码与一次性验证码"
        }
        if joined.contains("SMS code required") || joined.contains("SMS code is sent") {
            return "该服务器要求短信验证码，请勾选「需要二次验证码」后重连"
        }
        if joined.contains("authentication code is empty") {
            return "该服务器要求二次验证码，请勾选「需要二次验证码」后重连"
        }
        if joined.contains("GraphCode") || joined.contains("graph code") || joined.contains("captcha") {
            return "该服务器要求图形验证码，当前版本不支持，请改用官方客户端"
        }
        if joined.contains("Invalid username or password") {
            return "用户名或密码错误"
        }
        if let note = firstMatch(in: joined, pattern: "<ErrorMsg>(.*?)</ErrorMsg>")
            ?? firstMatch(in: joined, pattern: "<Note><!\\[CDATA\\[(.*?)\\]\\]></Note>") {
            return note.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        if let line = lines.last(where: { !$0.trimmingCharacters(in: .whitespaces).isEmpty }) {
            return redact(line)
        }
        return exitStatus.map { "zju-connect 退出（code \($0)）" } ?? "zju-connect 未能完成登录"
    }

    private static func firstMatch(in text: String, pattern: String) -> String? {
        guard let regex = try? NSRegularExpression(pattern: pattern, options: [.dotMatchesLineSeparators]) else {
            return nil
        }
        let range = NSRange(text.startIndex..., in: text)
        guard let match = regex.firstMatch(in: text, range: range),
              match.numberOfRanges > 1,
              let captured = Range(match.range(at: 1), in: text) else { return nil }
        return String(text[captured])
    }

    /// 兜底脱敏：任何可能带出会话标识的行都只保留前缀。
    private static func redact(_ line: String) -> String {
        let markers = ["TWFID", "RSA key", "CSRF", "RSA exp"]
        guard markers.contains(where: { line.contains($0) }) else { return line }
        return "（已省略 zju-connect 的会话调试输出）"
    }

    private static func killAndWait(_ pid: pid_t) {
        kill(pid, SIGTERM)
        for _ in 0..<20 {
            if kill(pid, 0) != 0 { return }
            usleep(100_000)
        }
        kill(pid, SIGKILL)
    }
}
