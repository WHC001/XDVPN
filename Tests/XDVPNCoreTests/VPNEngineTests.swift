import XCTest
@testable import XDVPNCore

final class VPNEngineTests: XCTestCase {
    func test_easyConnectProtocolNameMapsToEasyConnectEngine() {
        XCTAssertEqual(VPNEngine(protocolName: VPNEngine.easyConnectProtocolName), .easyconnect)
    }

    func test_openConnectProtocolsMapToOpenConnectEngine() {
        for name in ["anyconnect", "gp", "pulse", "fortinet", ""] {
            XCTAssertEqual(VPNEngine(protocolName: name), .openconnect, "协议 \(name) 应走 openconnect")
        }
    }

    func test_onlyEasyConnectLocksProxyMode() {
        XCTAssertFalse(VPNEngine.easyconnect.supportsSplitMode)
        XCTAssertTrue(VPNEngine.openconnect.supportsSplitMode)
    }

    func test_easyConnectNeverValidatesServerCertificate() {
        // zju-connect 固定使用 InsecureSkipVerify，UI 必须如实说明。
        XCTAssertFalse(VPNEngine.easyconnect.validatesServerCertificate)
        XCTAssertTrue(VPNEngine.openconnect.validatesServerCertificate)
    }
}
