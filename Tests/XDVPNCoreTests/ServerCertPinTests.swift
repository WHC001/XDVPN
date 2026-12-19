import XCTest
@testable import XDVPNCore

/// 样本是 OpenConnect v9.21 + GnuTLS 对自签名 Fortinet 网关的真实输出。
final class ServerCertPinTests: XCTestCase {
    private let output = """
    SSL 与 52.131.224.145 协商
    服务器证书验证失败：未找到签署者

    来自 VPN 服务器 "52.131.224.145" 的证书验证失败。
    原因：未找到签署者
    要在将来信任此服务器，可以添加这个到你的命令行：
        --servercert pin-sha256:kwZfgPVNRjimpPZuVIWDkH35RQCy5PJIlFh6S0tqR8w=
    SSL 连接失败：Error in the certificate.
    """

    func test_extractsPinFromOpenConnectOutput() {
        XCTAssertEqual(
            ServerCertPin.extract(from: output),
            "pin-sha256:kwZfgPVNRjimpPZuVIWDkH35RQCy5PJIlFh6S0tqR8w="
        )
    }

    func test_ignoresOutputWithoutSuggestedPin() {
        XCTAssertNil(ServerCertPin.extract(from: "Failed to complete authentication"))
        XCTAssertNil(ServerCertPin.extract(from: "--servercert pin-sha256:short="))
        XCTAssertNil(ServerCertPin.extract(from: "--servercert"))
    }

    func test_acceptsOnlyPinSha256Fingerprints() {
        XCTAssertTrue(ServerCertPin.isValid("pin-sha256:kwZfgPVNRjimpPZuVIWDkH35RQCy5PJIlFh6S0tqR8w="))
        XCTAssertFalse(ServerCertPin.isValid("pin-sha256:kwZfgPVNRjimpPZuVIWDkH35RQCy5PJIlFh6S0tqR8w"))
        XCTAssertFalse(ServerCertPin.isValid("sha256:abcdef"))
        XCTAssertFalse(ServerCertPin.isValid("pin-sha256:kwZf --script=/usr/bin/true"))
        XCTAssertFalse(ServerCertPin.isValid(""))
    }
}
