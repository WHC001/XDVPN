import Foundation

/// 一个可切换的 VPN 账户配置。
/// 只放非敏感字段；密码按 `user@server` 存 Keychain，不进入这里。
public struct VPNProfile: Codable, Identifiable, Equatable, Sendable {
    public var id: UUID
    /// 用户起的显示名；为空时回退到 user@server
    public var name: String
    public var protocolName: String
    public var server: String
    /// 服务端端口。仅 EasyConnect 引擎使用（openconnect 直接写在 server 里）。
    public var serverPort: Int
    /// 认证组，可选。服务器登录页有「组」下拉框时才需要填。
    public var authGroup: String
    public var user: String
    public var rememberPassword: Bool
    /// 信任服务器证书：首次连接时自动记录证书指纹，之后只接受同一张证书。
    public var trustServerCert: Bool
    /// 已记录的服务器证书指纹（openconnect --servercert 值）。nil 表示尚未记录。
    public var serverCertPin: String?
    /// 认证需要二次验证码（OTP）：连接前弹窗输入，预输入到 openconnect 的 stdin。
    /// 自动连接（启动 / Wi-Fi 按需 / 掉线重连）无法输入验证码，会跳过这类账户。
    public var requiresOTP: Bool
    /// 自定义 DNS 服务器（IPv4，逗号/空格分隔）。空表示不指定：
    /// 内核模式沿用服务器下发的 DNS，代理模式不覆盖 ocproxy 的默认解析。
    public var dnsServers: String

    public init(
        id: UUID = UUID(),
        name: String = "",
        protocolName: String = "anyconnect",
        server: String = "",
        serverPort: Int = 443,
        authGroup: String = "",
        user: String = "",
        rememberPassword: Bool = true,
        trustServerCert: Bool = false,
        serverCertPin: String? = nil,
        requiresOTP: Bool = false,
        dnsServers: String = ""
    ) {
        self.id = id
        self.name = name
        self.protocolName = protocolName
        self.server = server
        self.serverPort = serverPort
        self.authGroup = authGroup
        self.user = user
        self.rememberPassword = rememberPassword
        self.trustServerCert = trustServerCert
        self.serverCertPin = serverCertPin
        self.requiresOTP = requiresOTP
        self.dnsServers = dnsServers
    }

    private enum CodingKeys: String, CodingKey {
        case id, name, protocolName, server, serverPort, authGroup, user, rememberPassword
        case trustServerCert, serverCertPin, requiresOTP, dnsServers
    }

    /// 旧版本没有证书/OTP/DNS/端口字段；缺失时按「不信任、未记录指纹、不需要验证码、
    /// 不指定 DNS、443 端口」处理，避免账户列表整体解码失败。
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(UUID.self, forKey: .id)
        name = try c.decode(String.self, forKey: .name)
        protocolName = try c.decode(String.self, forKey: .protocolName)
        server = try c.decode(String.self, forKey: .server)
        let port = try c.decodeIfPresent(Int.self, forKey: .serverPort) ?? 443
        serverPort = (1...65535).contains(port) ? port : 443
        authGroup = try c.decode(String.self, forKey: .authGroup)
        user = try c.decode(String.self, forKey: .user)
        rememberPassword = try c.decode(Bool.self, forKey: .rememberPassword)
        trustServerCert = try c.decodeIfPresent(Bool.self, forKey: .trustServerCert) ?? false
        serverCertPin = try c.decodeIfPresent(String.self, forKey: .serverCertPin)
        requiresOTP = try c.decodeIfPresent(Bool.self, forKey: .requiresOTP) ?? false
        dnsServers = try c.decodeIfPresent(String.self, forKey: .dnsServers) ?? ""
    }

    /// 菜单和列表里展示的名字：优先用户命名，其次 user@server。
    public var displayName: String {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmed.isEmpty { return trimmed }
        if !user.isEmpty && !server.isEmpty { return "\(user)@\(server)" }
        if !server.isEmpty { return server }
        return "未命名账户"
    }
}
