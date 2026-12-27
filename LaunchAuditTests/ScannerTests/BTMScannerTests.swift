import XCTest
@testable import LaunchAudit

final class BTMScannerTests: XCTestCase {

    /// Shaped like `sfltool dumpbtm`: the UID heading sits between two rules, and
    /// embedded identifiers are numbered just like items.
    private let dump = """
    ========================
     Records for UID -2 : FFFFEEEE-DDDD-CCCC-BBBB-AAAAFFFFFFFE
    ========================

     ServiceManagement migrated: true
     LaunchServices registered: true

     Items:

     #1:
                     UUID: 00000000-0000-0000-0000-000000000001
                     Name: updaterd
           Developer Name: Example Corp
                     Type: legacy daemon (0x10010)
                    Flags: [ legacy ] (0x1)
              Disposition: [enabled, allowed, visible, notified] (0xb)
               Identifier: 16.com.example.updaterd
                      URL: file:///Library/LaunchDaemons/com.example.updaterd.plist
          Executable Path: /Library/Example/updaterd
               Generation: 1

    ========================
     Records for UID 501 : 11111111-2222-3333-4444-555555555501
    ========================

     Items:

     #1:
                     UUID: 00000000-0000-0000-0000-000000000002
                     Name: Foo
           Developer Name: Foo Inc.
          Team Identifier: ABCDE12345
                     Type: app (0x2)
              Disposition: [disabled, allowed, not visible, not notified] (0x2)
               Identifier: 2.com.foo.app
                      URL: file:///Applications/My%20Foo.app/
               Generation: 3
        Bundle Identifier: com.foo.app
      Embedded Item Identifiers:
        #1: 4.com.foo.helper
        #2: 8.com.foo.agent

     #2:
                     UUID: 00000000-0000-0000-0000-000000000003
                     Name: Foo Helper
                     Type: login item (0x4)
              Disposition: [enabled, disallowed, visible, notified] (0x9)
               Identifier: 4.com.foo.helper
                      URL: Contents/Library/LoginItems/Foo%20Helper.app
        Assoc. Bundle IDs: [com.foo.app, com.foo.other ]
        Parent Identifier: 2.com.foo.app

    ========================
     Records for UID 502 : 11111111-2222-3333-4444-555555555502
    ========================

     Items:

     #1:
                     UUID: 00000000-0000-0000-0000-000000000004
                     Name: Bar
                     Type: login item (0x4)
              Disposition: [enabled, allowed, visible, notified] (0xb)
               Identifier: 4.com.bar.helper
                      URL: Contents/Library/LoginItems/Bar.app
        Parent Identifier: 2.com.missing

    """

    private func parse(_ text: String) -> [PersistenceItem] {
        BTMScanner().parseBTMOutput(text) { [501: "alice", 502: "bob"][$0] }
    }

    func testEmbeddedIdentifiersAreNotItems() {
        let items = parse(dump)
        XCTAssertEqual(items.map(\.name), ["updaterd", "Foo", "Foo Helper", "Bar"])
        XCTAssertEqual(
            items[1].rawMetadata["EmbeddedItems"],
            .array([.string("4.com.foo.helper"), .string("8.com.foo.agent")])
        )
    }

    func testOwnerFollowsTheSectionUID() {
        XCTAssertEqual(
            parse(dump).map(\.owner), [.system, .user("alice"), .user("alice"), .user("bob")]
        )
    }

    func testUnknownAccountKeepsItsUID() {
        let items = BTMScanner().parseBTMOutput(dump) { _ in nil }
        XCTAssertEqual(items.last?.owner, .user("uid 502"))
    }

    func testDisallowedItemsAreNotEnabled() {
        let items = parse(dump)
        XCTAssertEqual(items.map(\.isEnabled), [true, false, false, true])
        XCTAssertEqual(items[2].rawMetadata["Disallowed"]?.boolValue, true)
        XCTAssertNil(items[3].rawMetadata["Disallowed"])
    }

    func testRelativeLocationsResolveThroughTheParent() {
        let items = parse(dump)
        XCTAssertEqual(items[1].configPath, "/Applications/My Foo.app")
        XCTAssertEqual(
            items[2].configPath,
            "/Applications/My Foo.app/Contents/Library/LoginItems/Foo%20Helper.app"
        )
        XCTAssertEqual(
            items[2].rawMetadata["AssocBundleIDs"],
            .array([.string("com.foo.app"), .string("com.foo.other")])
        )
    }

    func testUnresolvableLocationStaysVisible() {
        let item = parse(dump)[3]
        XCTAssertNil(item.configPath)
        XCTAssertEqual(
            item.rawMetadata["UnresolvedURL"]?.stringValue, "Contents/Library/LoginItems/Bar.app"
        )
    }

    func testEmbeddedLoginItemGetsAnExecutableToVerify() throws {
        let fixture = try ScannerFixture()
        let helper = "Foo.app/Contents/Library/LoginItems/Helper.app/Contents"
        try fixture.plist("\(helper)/Info.plist", ["CFBundleExecutable": "Helper"])
        let binary = try fixture.file("\(helper)/MacOS/Helper")
        let items = parse("""
        ========================
         Records for UID 501 : X
        ========================
         Items:
         #1:
                 Type: app (0x2)
           Identifier: 2.foo
                  URL: file://\(fixture.root)/Foo.app/
         #2:
                 Type: login item (0x4)
           Identifier: 4.foo.helper
                  URL: Contents/Library/LoginItems/Helper.app
         Parent Identifier: 2.foo
        """)
        XCTAssertEqual(items.last?.executablePath, binary)
    }

    func testParentCycleTerminates() {
        let items = parse("""
         #1:
                  URL: Contents/a
           Identifier: a
         Parent Identifier: a
        """)
        XCTAssertEqual(items.count, 1)
        XCTAssertNil(items[0].configPath)
    }
}
