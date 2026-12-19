import Foundation

/// VPN 协议引擎。目前有两条完全不同的实现路径：
///
/// - `openconnect`：走内置 openconnect + ocproxy / route-script，覆盖 AnyConnect、
///   GlobalProtect、Pulse 等标准 SSL VPN。
/// - `easyconnect`：走外部的 zju-connect 进程（用户自行安装），实现深信服
///   EasyConnect 私有协议，只暴露本地 SOCKS5。
///
/// 引擎由 `protocolName` 派生而不是单独的 profile 字段：老账户无需迁移，
/// 且 `"easyconnect"` 一旦误传给 OpenConnectRunner 会被它的协议白名单拦住。
public enum VPNEngine: String, Sendable, CaseIterable {
    case openconnect
    case easyconnect

    /// 该值同时是 profile 里 `protocolName` 的取值。
    public static let easyConnectProtocolName = "easyconnect"

    public init(protocolName: String) {
        self = protocolName == Self.easyConnectProtocolName ? .easyconnect : .openconnect
    }

    public var displayName: String {
        switch self {
        case .openconnect: return "OpenConnect"
        case .easyconnect: return "EasyConnect"
        }
    }

    /// EasyConnect 的分流规则由服务端下发，无法接入 XDVPN 的 route-script / DNS proxy，
    /// 因此只支持纯代理模式。
    public var supportsSplitMode: Bool { self == .openconnect }

    /// openconnect 通过 `--servercert` 固定指纹校验服务端证书；
    /// zju-connect 固定使用 `InsecureSkipVerify`，忽略证书是它的内置行为，没有开关。
    public var validatesServerCertificate: Bool { self == .openconnect }

    /// 是否需要配合特权 helper（sudo）才能建立隧道。两条引擎的用户态代理模式都不需要。
    public var requiresPrivilegedHelper: Bool { self == .openconnect }
}
