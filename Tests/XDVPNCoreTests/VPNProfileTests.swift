import XCTest
@testable import XDVPNCore

final class VPNProfileTests: XCTestCase {
    func test_decodesProfilesSavedBeforeCertificateSupport() throws {
        let json = """
        [{"id":"6F9619FF-8B86-D011-B42D-00C04FC964FF","name":"work","protocolName":"fortinet",
          "server":"vpn.example.com","authGroup":"","user":"alice","rememberPassword":true}]
        """
        let profiles = try JSONDecoder().decode([VPNProfile].self, from: Data(json.utf8))
        XCTAssertEqual(profiles.count, 1)
        XCTAssertFalse(profiles[0].trustServerCert)
        XCTAssertNil(profiles[0].serverCertPin)
        XCTAssertFalse(profiles[0].requiresOTP)
        XCTAssertEqual(profiles[0].serverPort, 443)
    }

    func test_roundTripsEasyConnectPort() throws {
        let profile = VPNProfile(
            protocolName: "easyconnect",
            server: "101.231.62.71",
            serverPort: 44300,
            user: "alice"
        )
        let data = try JSONEncoder().encode(profile)
        let decoded = try JSONDecoder().decode(VPNProfile.self, from: data)
        XCTAssertEqual(decoded, profile)
        XCTAssertEqual(decoded.serverPort, 44300)
    }

    func test_invalidPortFallsBackTo443() throws {
        let json = """
        [{"id":"6F9619FF-8B86-D011-B42D-00C04FC964FF","name":"work","protocolName":"easyconnect",
          "server":"vpn.example.com","serverPort":70000,"authGroup":"","user":"alice","rememberPassword":true}]
        """
        let profiles = try JSONDecoder().decode([VPNProfile].self, from: Data(json.utf8))
        XCTAssertEqual(profiles[0].serverPort, 443)
    }

    func test_roundTripsCertificatePin() throws {
        let profile = VPNProfile(
            server: "vpn.example.com",
            user: "alice",
            trustServerCert: true,
            serverCertPin: "pin-sha256:kwZfgPVNRjimpPZuVIWDkH35RQCy5PJIlFh6S0tqR8w=",
            requiresOTP: true,
            dnsServers: "10.40.179.5, 10.40.179.4"
        )
        let data = try JSONEncoder().encode(profile)
        XCTAssertEqual(try JSONDecoder().decode(VPNProfile.self, from: data), profile)
    }
}
