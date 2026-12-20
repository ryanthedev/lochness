import LochnessShared
import XCTest

final class ExitPortalURLTests: XCTestCase {
    func testDefaultAndValidURLs() {
        XCTAssertNil(ExitPortalURL.parse(ExitPortalURL.defaultURL))
        XCTAssertEqual(ExitPortalURL.parse("http://100.64.0.1:8090")?.absoluteString, "http://100.64.0.1:8090")
        XCTAssertEqual(ExitPortalURL.parse("  https://exit.example.com:8090/  ")?.absoluteString, "https://exit.example.com:8090/")
    }

    func testBlankAndInvalidURLsReturnNil() {
        for bad in ["", "   ", "ftp://100.64.0.1:8090", "100.64.0.1:8090", "http://", "javascript:alert(1)"] {
            XCTAssertNil(ExitPortalURL.parse(bad), "expected nil for \(bad)")
        }
    }
}
