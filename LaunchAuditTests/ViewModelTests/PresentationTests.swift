import AppKit
import XCTest
@testable import LaunchAudit

final class PresentationTests: ViewModelTestCase {

    func testSigningStates() {
        func state(_ status: SignatureStatus, _ notarization: NotarizationStatus = .notApplicable) -> SigningState {
            SigningState(SigningInfo(isSigned: status == .valid, status: status, notarization: notarization))
        }
        XCTAssertEqual(SigningState(nil), .unverified)
        XCTAssertEqual(state(.timedOut), .unverified)
        XCTAssertEqual(state(.invalid), .modified)
        XCTAssertEqual(state(.revoked), .revoked)
        XCTAssertEqual(state(.untrusted), .untrusted)
        XCTAssertEqual(state(.unsigned), .unsigned)
        XCTAssertEqual(state(.valid, .notarized), .notarized)
        XCTAssertEqual(state(.valid, .appStore), .appStore)
        XCTAssertEqual(state(.valid, .notNotarized), .notNotarized)
        XCTAssertEqual(state(.valid, .unknownOffline), .notarizationUnconfirmed)
        XCTAssertEqual(SigningState(SigningInfo(isSigned: true, isAppleSigned: true)), .apple)
        XCTAssertFalse(SigningFilter.notNotarized.matches(.notarizationUnconfirmed))
        XCTAssertFalse(SigningState.notarizationUnconfirmed.explanation.contains("not notarized"))
    }

    /// A symbol that does not exist draws nothing.
    func testEverySymbolExists() {
        var names = SigningState.allCases.map(\.sfSymbol) + RiskLevel.allCases.map(\.sfSymbol)
        names += [CategoryCoverage.complete, .blocked, .failed, .notScanned].map(\.sfSymbol)
        names += PersistenceCategory.allCases.map(\.sfSymbol)
        names += ["square.stack", "person.2", "person.crop.circle.badge.questionmark",
                  "exclamationmark.shield", "eye.slash", "lock.shield.fill", "folder",
                  "doc.on.doc", "square.and.arrow.up", "arrow.up.right.square", "stop.circle"]
        for name in Set(names) {
            XCTAssertNotNil(NSImage(systemSymbolName: name, accessibilityDescription: nil), name)
        }
    }

    /// Glyph colors carry text as well, so hold them to the text minimum on the
    /// extremes of what they are drawn on: windows, cards and sidebars.
    func testRiskGlyphContrast() {
        for level in RiskLevel.allCases {
            for highContrast in [false, true] {
                let minimum = highContrast ? 7.0 : 4.5
                let light = luminance(level.glyphRGB(dark: false, highContrast: highContrast))
                let dark = luminance(level.glyphRGB(dark: true, highContrast: highContrast))
                for gray in [1.0, 0.93] {
                    XCTAssertGreaterThanOrEqual(
                        ratio(light, luminance((gray, gray, gray))), minimum, "\(level) on \(gray)")
                }
                for gray in [0.12, 0.22] {
                    XCTAssertGreaterThanOrEqual(
                        ratio(dark, luminance((gray, gray, gray))), minimum, "\(level) on \(gray)")
                }
            }
        }
    }

    private func luminance(_ rgb: (red: Double, green: Double, blue: Double)) -> Double {
        func linear(_ c: Double) -> Double {
            c <= 0.04045 ? c / 12.92 : pow((c + 0.055) / 1.055, 2.4)
        }
        return 0.2126 * linear(rgb.red) + 0.7152 * linear(rgb.green) + 0.0722 * linear(rgb.blue)
    }

    private func ratio(_ a: Double, _ b: Double) -> Double {
        (max(a, b) + 0.05) / (min(a, b) + 0.05)
    }

    // MARK: - Metadata

    func testCollectionsAreExpanded() {
        let value = PlistValue.dictionary([
            "Hour": .int(3),
            "Paths": .array([.string("/a"), .string("/b")]),
            "Slots": .array([.dictionary(["Day": .int(1), "Hour": .int(2)]), .dictionary(["Day": .int(3)])]),
            "Empty": .array([]),
        ])
        XCTAssertEqual(value.expandedLines, [
            "Empty:", "  (empty)",
            "Hour: 3",
            "Paths:", "  /a", "  /b",
            "Slots:", "  - Day: 1", "    Hour: 2", "  - Day: 3",
        ])
        XCTAssertEqual(PlistValue.array((0..<5).map { .int($0) }).expandedText(maxLines: 2),
                       "0\n1\n… 3 more lines")
    }

    func testMetadataSections() {
        let job = item("a", metadata: ["WatchPaths": .array([.string("/x")]), "Custom": .int(1)])
        let sections = MetadataSection.sections(for: job)
        XCTAssertEqual(sections.map(\.title), ["Service Configuration"])
        XCTAssertEqual(sections.first?.rows.map(\.label), ["WatchPaths"])

        let ext = item("b", category: .browserExtensions,
                       metadata: ["Permissions": .string("tabs, storage")])
        XCTAssertEqual(MetadataSection.sections(for: ext).first?.rows.first?.value,
                       .array([.string("tabs"), .string("storage")]))
        XCTAssertTrue(MetadataSection.sections(for: item("c")).isEmpty)
    }

    func testFilePreview() throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        func preview(_ data: Data) throws -> FilePreview {
            let file = directory.appendingPathComponent("file")
            try data.write(to: file)
            return FilePreview.load(path: file.path)
        }

        XCTAssertEqual(try preview(Data("echo hi".utf8)), FilePreview(text: "echo hi"))
        let long = try preview(Data(String(repeating: "x\n", count: 500).utf8))
        XCTAssertEqual(long.text?.components(separatedBy: "\n").count, FilePreview.maxLines)
        XCTAssertNotNil(long.note)
        XCTAssertNil(try preview(Data([1, 0, 2])).text)
        XCTAssertNil(try preview(Data(count: FilePreview.maxBytes + 1)).text)
        XCTAssertNotNil(FilePreview.load(path: directory.path + "/missing").note)
    }

    func testRunContextNames() {
        XCTAssertEqual(RunContext.onDemand.displayName, "On demand")
    }

    /// The consent text has to name everything the helper can read.
    func testHelperWordingCoversTheHelper() {
        XCTAssertEqual(HelperWording.reads.count, 4)
        for word in ["Background Task Management", "onfiguration profiles", "login-hook", "crontabs"] {
            XCTAssertTrue(HelperWording.reads.contains { $0.contains(word) }, word)
            XCTAssertTrue(HelperWording.readsSentence.contains(word), word)
        }
        XCTAssertFalse(HelperWording.behavior.contains("only runs while"))
    }
}
