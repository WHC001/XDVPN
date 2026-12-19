import Foundation

/// openconnect 9.x 移除了 `--no-cert-check`，替代方案是用 `--servercert` 固定服务器证书指纹。
/// 证书校验失败时它会直接在输出里给出建议参数：
///
///     要在将来信任此服务器，可以添加这个到你的命令行：
///         --servercert pin-sha256:kwZfgPVNRjimpPZuVIWDkH35RQCy5PJIlFh6S0tqR8w=
///
/// 首次连接由这里把指纹取回来，之后固定使用同一个值。
public enum ServerCertPin {
    private static let prefix = "pin-sha256:"

    /// 只接受 `pin-sha256:<44 位 base64>`。指纹会原样交给特权 wrapper，
    /// 严格校验同时挡住把其他 openconnect 选项塞进这个参数的可能。
    public static func isValid(_ pin: String) -> Bool {
        guard pin.hasPrefix(prefix) else { return false }
        let encoded = pin.dropFirst(prefix.count)
        guard encoded.count == 44, encoded.hasSuffix("=") else { return false }
        return encoded.dropLast().allSatisfy { ch in
            ch.isASCII && (ch.isLetter || ch.isNumber || ch == "+" || ch == "/")
        }
    }

    /// 从 openconnect 的输出里提取它建议的 `--servercert` 值。
    /// 输出里可能有多段证书信息，只取第一处格式合法的建议。
    public static func extract(from output: String) -> String? {
        for line in output.split(whereSeparator: \.isNewline) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            guard trimmed.hasPrefix("--servercert ") else { continue }
            let value = trimmed.dropFirst("--servercert ".count)
            let pin = String(value.prefix(while: { !$0.isWhitespace }))
            if isValid(pin) { return pin }
        }
        return nil
    }
}
