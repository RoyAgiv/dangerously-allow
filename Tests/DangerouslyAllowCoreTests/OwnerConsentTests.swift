import Foundation
import XCTest
@testable import DangerouslyAllowCore

/// The owner-consent file is the authorization. These tests pin the properties
/// the watcher relies on: a flag alone cannot enable the mode, insecure files
/// are refused, the authentication hard block cannot be removed by the file,
/// and an ordinary app's small dialog is not mistaken for a consent surface.
final class OwnerConsentTests: XCTestCase {
    private var directory: URL!

    override func setUpWithError() throws {
        directory = URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent("owner-consent-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: directory)
    }

    private func write(_ object: [String: Any], mode: Int = 0o600) throws -> String {
        let url = directory.appendingPathComponent("consent.json")
        let data = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
        XCTAssertTrue(FileManager.default.createFile(
            atPath: url.path, contents: data,
            attributes: [.posixPermissions: mode]
        ))
        return url.path
    }

    private func validObject() -> [String: Any] {
        [
            "Schema": OwnerConsent.schema,
            "Enabled": true,
            "Allow_Permanent": true,
            "Never_Approve": ["(?i)production"],
        ]
    }

    func testLoadsAnEnabledOwnerFile() throws {
        let consent = try OwnerConsent.load(path: try write(validObject()))
        XCTAssertTrue(consent.allowPermanent)
        XCTAssertEqual(consent.neverApprove, ["(?i)production"])
    }

    func testRefusesAWorldWritableFile() throws {
        let path = try write(validObject(), mode: 0o644)
        XCTAssertThrowsError(try OwnerConsent.load(path: path)) { error in
            XCTAssertEqual(error as? OwnerConsentError, .insecurePermissions(path))
        }
    }

    func testRefusesAnEmptyOrDisabledFile() throws {
        var disabled = validObject()
        disabled["Enabled"] = false
        let path = try write(disabled)
        XCTAssertThrowsError(try OwnerConsent.load(path: path)) { error in
            XCTAssertEqual(error as? OwnerConsentError, .notEnabled(path))
        }
    }

    func testRefusesAnotherSchema() throws {
        var other = validObject()
        other["Schema"] = "somebody-elses-consent/v1"
        let path = try write(other)
        XCTAssertThrowsError(try OwnerConsent.load(path: path))
    }

    func testAuthenticationIsBlockedUnlessTheOwnerEnablesIt() throws {
        let blocked = try OwnerConsent.load(path: try write(validObject()))
            .vetoPatterns(operatorPatterns: [])
        for text in [
            "Enter your password", "Touch ID required", "FileVault is turned on",
            "Keychain access", "sudo wants administrator authentication",
            "Sign in to your Apple Account",
        ] {
            XCTAssertNotNil(
                PromptDetector.blockingPattern(screen: text, neverApprove: blocked),
                "default authentication block missed: \(text)"
            )
        }
        var enabled = validObject()
        enabled["Allow_Authentication"] = true
        let allowed = try OwnerConsent.load(path: try write(enabled))
            .vetoPatterns(operatorPatterns: [])
        for text in ["Enter your password", "Touch ID required"] {
            XCTAssertNil(PromptDetector.blockingPattern(screen: text, neverApprove: allowed),
                         "owner enabled authentication: \(text)")
        }
        XCTAssertNil(PromptDetector.blockingPattern(
            screen: "node would like to access files in your Documents folder",
            neverApprove: blocked
        ))
    }

    func testDestructiveConfirmationsStayBlockedByDefault() throws {
        var enabled = validObject()
        enabled["Allow_Authentication"] = true
        let consent = try OwnerConsent.load(path: try write(enabled))
        let patterns = consent.vetoPatterns(operatorPatterns: [])
        XCTAssertNotNil(PromptDetector.blockingPattern(
            screen: "Erase All Content and Settings", neverApprove: patterns))
        XCTAssertNotNil(PromptDetector.blockingPattern(
            screen: "Delete this volume?", neverApprove: patterns))
        enabled["Allow_Destructive"] = true
        let lifted = try OwnerConsent.load(path: try write(enabled))
            .vetoPatterns(operatorPatterns: [])
        XCTAssertNil(PromptDetector.blockingPattern(
            screen: "Delete this volume?", neverApprove: lifted))
        // Whole-machine destruction is never lifted, even with the broad flag.
        for text in ["Erase All Content and Settings", "Factory reset",
                     "Reinstall macOS", "Erase this Mac"] {
            XCTAssertNotNil(PromptDetector.blockingPattern(screen: text, neverApprove: lifted),
                            "catastrophic block missed: \(text)")
        }
    }

    func testSystemHostDialogIsAConsentSurface() {
        let dialog = DetectedSystemDialog(
            options: [
                SystemDialogOption(id: 1, label: "Don’t Allow", kind: .deny),
                SystemDialogOption(id: 2, label: "Allow", kind: .allowAlways),
            ],
            target: SystemDialogOption(id: 2, label: "Allow", kind: .allowAlways),
            dialogText: "“node” would like to access files in your Documents folder.",
            fullText: "…",
            fingerprint: "f"
        )
        XCTAssertTrue(OwnerConsent.isConsentDialog(
            dialog: dialog, bundleID: "com.apple.UserNotificationCenter", triggerRecognized: false
        ))
    }

    func testAuthenticationSheetInsideAWindowIsDetected() {
        let field = UINode(id: 1, role: "AXTextField")
        let button = UINode(id: 2, role: "AXButton", label: "Change Password")
        let sheet = UINode(id: 3, role: "AXSheet", children: [field, button])
        let root = UINode(id: 4, role: "AXWindow", children: [sheet])
        guard case let .dialog(dialog)? = SystemDialogDetector.detectSheet(
            root: root, policy: .always) else {
            return XCTFail("sheet not detected")
        }
        XCTAssertEqual(dialog.fields, [1])
        XCTAssertEqual(dialog.target?.label, "Change Password")
    }

    func testSecureSubroleIsNormalisedToASecureField() {
        // AppKit's password field is AXTextField + subrole AXSecureTextField;
        // without the subrole it is indistinguishable from the name field.
        XCTAssertEqual(
            NativeDialogSurface.normalizedRole(role: "AXTextField", subrole: "AXSecureTextField"),
            "AXSecureTextField")
        XCTAssertEqual(
            NativeDialogSurface.normalizedRole(role: "AXTextField", subrole: "AXSearchField"),
            "AXTextField")
        XCTAssertEqual(
            NativeDialogSurface.normalizedRole(role: "AXButton", subrole: "AXSecureTextField"),
            "AXButton")
    }

    func testSecretGoesToTheSecureFieldNotTheAccountNameField() {
        let name = UINode(id: 1, role: "AXTextField")
        let password = UINode(id: 2, role: "AXSecureTextField")
        let sheet = UINode(id: 3, role: "AXSheet", children: [
            UINode(id: 4, role: "AXStaticText", text: "Enter your password to continue."),
            name, password,
            UINode(id: 5, role: "AXButton", label: "Modify Settings"),
            UINode(id: 6, role: "AXButton", label: "Cancel"),
        ])
        let root = UINode(id: 7, role: "AXWindow", children: [sheet])
        guard case let .dialog(dialog)? = SystemDialogDetector.detectSheet(
            root: root, policy: .always) else {
            return XCTFail("sheet not detected")
        }
        XCTAssertEqual(dialog.fields, [1, 2])
        XCTAssertEqual(dialog.secureFields, [2])
        XCTAssertEqual(dialog.passwordField, 2)
        XCTAssertEqual(dialog.target?.label, "Modify Settings")
    }

    func testPasswordMethodWordingIsRecognisedButNotTheReverseSwitch() {
        for label in ["Use Password…", "Use Password", "Use the Password…",
                      "Enter Password", "Type Password…"] {
            XCTAssertTrue(SystemDialogDetector.isPasswordMethod(label), label)
        }
        for label in ["Use Touch ID", "Use Touch ID…", "Cancel", "Modify Settings",
                      "Change Password", "Use Password Manager"] {
            XCTAssertFalse(SystemDialogDetector.isPasswordMethod(label), label)
        }
    }

    func testTouchIDSheetExposesThePasswordMethodSwitch() {
        let sheet = UINode(id: 1, role: "AXSheet", children: [
            UINode(id: 2, role: "AXStaticText",
                   text: "Privacy & Security is trying to modify your system settings."),
            UINode(id: 3, role: "AXStaticText",
                   text: "Touch ID or enter your password to continue with Privacy & Security."),
            UINode(id: 4, role: "AXButton", label: "Use Password…"),
            UINode(id: 5, role: "AXButton", label: "Cancel"),
        ])
        let root = UINode(id: 6, role: "AXWindow", children: [sheet])
        guard case let .dialog(dialog)? = SystemDialogDetector.detectSheet(
            root: root, policy: .always) else {
            return XCTFail("Touch ID sheet not detected")
        }
        XCTAssertEqual(dialog.passwordMethodOption?.label, "Use Password…")
        XCTAssertNil(dialog.passwordField)
        XCTAssertNil(dialog.target)
    }

    func testFieldValuesDoNotChangeTheFingerprint() {
        func admin(username: String, id: Int) -> UINode {
            let sheet = UINode(id: id, role: "AXSheet", children: [
                UINode(id: id + 1, role: "AXStaticText", text: "Enter your password."),
                UINode(id: id + 2, role: "AXTextField", text: username),
                UINode(id: id + 3, role: "AXSecureTextField"),
                UINode(id: id + 4, role: "AXButton", label: "Modify Settings"),
                UINode(id: id + 5, role: "AXButton", label: "Cancel"),
            ])
            return UINode(id: id + 6, role: "AXWindow", children: [sheet])
        }
        guard case let .dialog(before)? = SystemDialogDetector.detectSheet(
            root: admin(username: "Roy Agiv", id: 10), policy: .always),
              case let .dialog(after)? = SystemDialogDetector.detectSheet(
            root: admin(username: "STAR00715", id: 20), policy: .always) else {
            return XCTFail("sheets not detected")
        }
        XCTAssertEqual(before.fingerprint, after.fingerprint)
    }

    func testFieldValuesNeverReachDialogTextOrFullText() {
        let secret = "STAR00715-secret"
        let sheet = UINode(id: 1, role: "AXSheet", children: [
            UINode(id: 2, role: "AXStaticText", text: "Enter your password."),
            UINode(id: 3, role: "AXTextField", text: secret),
            UINode(id: 4, role: "AXSecureTextField", text: secret),
            UINode(id: 5, role: "AXButton", label: "Modify Settings"),
            UINode(id: 6, role: "AXButton", label: "Cancel"),
        ])
        let root = UINode(id: 7, role: "AXWindow", children: [sheet])
        guard case let .dialog(dialog)? = SystemDialogDetector.detectSheet(
            root: root, policy: .always) else {
            return XCTFail("sheet not detected")
        }
        XCTAssertFalse(dialog.dialogText.contains(secret))
        XCTAssertFalse(dialog.fullText.contains(secret))
        XCTAssertFalse(dialog.fingerprint.contains(secret))
    }

    func testPlainFieldAloneIsNeverAPasswordField() {
        let sheet = UINode(id: 1, role: "AXSheet", children: [
            UINode(id: 2, role: "AXStaticText", text: "Enter your password."),
            UINode(id: 3, role: "AXTextField", text: "Roy Agiv"),
            UINode(id: 4, role: "AXButton", label: "Modify Settings"),
            UINode(id: 5, role: "AXButton", label: "Cancel"),
        ])
        let root = UINode(id: 6, role: "AXWindow", children: [sheet])
        guard case let .dialog(dialog)? = SystemDialogDetector.detectSheet(
            root: root, policy: .always) else {
            return XCTFail("sheet not detected")
        }
        XCTAssertEqual(dialog.fields, [3])
        XCTAssertNil(dialog.secureFields.first)
        XCTAssertNil(dialog.passwordField)
    }

    func testCancelOnlySheetHasNoPressableTarget() {
        let sheet = UINode(id: 1, role: "AXSheet", children: [
            UINode(id: 2, role: "AXStaticText", text: "Enter your password."),
            UINode(id: 3, role: "AXSecureTextField"),
            UINode(id: 4, role: "AXButton", label: "Cancel"),
        ])
        let root = UINode(id: 5, role: "AXWindow", children: [sheet])
        guard case let .dialog(dialog)? = SystemDialogDetector.detectSheet(
            root: root, policy: .always) else {
            return XCTFail("sheet detected for a diagnostic view")
        }
        XCTAssertNil(dialog.target, "Cancel must never be pressed")
    }

    func testOversizedOrButtonlessSheetsAreSkipped() {
        let buttons = (0..<6).map { UINode(id: 10 + $0, role: "AXButton", label: "Option \($0)") }
        let tooMany = UINode(id: 1, role: "AXSheet", children:
            [UINode(id: 2, role: "AXSecureTextField")] + buttons)
        XCTAssertNil(SystemDialogDetector.detectSheet(
            root: UINode(id: 3, role: "AXWindow", children: [tooMany]), policy: .always))

        let buttonless = UINode(id: 4, role: "AXSheet", children: [
            UINode(id: 5, role: "AXStaticText", text: "Enter your password."),
            UINode(id: 6, role: "AXSecureTextField"),
        ])
        XCTAssertNil(SystemDialogDetector.detectSheet(
            root: UINode(id: 7, role: "AXWindow", children: [buttonless]), policy: .always))
    }

    func testMethodSwitchCoexistsWithTheGrantButton() {
        let sheet = UINode(id: 1, role: "AXSheet", children: [
            UINode(id: 2, role: "AXStaticText",
                   text: "Touch ID or enter your password to continue."),
            UINode(id: 3, role: "AXSecureTextField"),
            UINode(id: 4, role: "AXButton", label: "Use Password…"),
            UINode(id: 5, role: "AXButton", label: "Modify Settings"),
            UINode(id: 6, role: "AXButton", label: "Cancel"),
        ])
        let root = UINode(id: 7, role: "AXWindow", children: [sheet])
        guard case let .dialog(dialog)? = SystemDialogDetector.detectSheet(
            root: root, policy: .always) else {
            return XCTFail("sheet not detected")
        }
        XCTAssertEqual(dialog.passwordMethodOption?.label, "Use Password…")
        XCTAssertEqual(dialog.target?.label, "Modify Settings",
                       "the method switch must never replace the real grant button")
    }

    func testAChangedButtonLabelIsANewDialog() {
        func sheet(grant: String, id: Int) -> UINode {
            UINode(id: id, role: "AXSheet", children: [
                UINode(id: id + 1, role: "AXStaticText", text: "Enter your password."),
                UINode(id: id + 2, role: "AXSecureTextField"),
                UINode(id: id + 3, role: "AXButton", label: grant),
                UINode(id: id + 4, role: "AXButton", label: "Cancel"),
            ])
        }
        guard case let .dialog(first)? = SystemDialogDetector.detectSheet(
            root: UINode(id: 1, role: "AXWindow", children: [sheet(grant: "Modify Settings", id: 10)]),
            policy: .always),
              case let .dialog(second)? = SystemDialogDetector.detectSheet(
            root: UINode(id: 1, role: "AXWindow", children: [sheet(grant: "OK", id: 20)]),
            policy: .always) else {
            return XCTFail("sheets not detected")
        }
        XCTAssertNotEqual(first.fingerprint, second.fingerprint,
                          "a genuinely different dialog must not be suppressed")
    }

    func testAuditStoresNoPromptTextOrSecret() throws {
        let auditDirectory = directory.appendingPathComponent("audit", isDirectory: true)
        let audit = OwnerConsentAudit(directory: auditDirectory)
        audit.record(
            app: "System Settings", bundleID: "com.apple.systempreferences",
            fingerprint: "Enter your password STAR00715-secret",
            target: "Modify Settings", kind: "allowAlways", host: "test",
            outcome: "pressed", passwordsUsed: true)
        let file = auditDirectory.appendingPathComponent("consent-audit.jsonl")
        let text = try String(contentsOf: file, encoding: .utf8)
        XCTAssertFalse(text.contains("STAR00715"))
        XCTAssertFalse(text.contains("Enter your password"))
        XCTAssertTrue(text.contains("prompt_sha256"))
        XCTAssertTrue(text.contains("\"passwords_used\":true"))
    }

    func testPasswordsOnlyGoToSystemAuthenticationSurfaces() {
        XCTAssertTrue(OwnerConsent.isTrustedSecretDialog(
            bundleID: "com.apple.SecurityAgent",
            text: "Enter your password to make changes."))
        XCTAssertTrue(OwnerConsent.isTrustedSecretDialog(
            bundleID: "com.apple.UserNotificationCenter",
            text: "Administrator authentication required"))
        // LocalAuthentication's password fallback (coreautha) is the sheet a
        // signed helper gets from LAContext.evaluatePolicy.
        XCTAssertTrue(OwnerConsent.isTrustedSecretDialog(
            bundleID: "com.apple.LocalAuthentication.UIAgent",
            text: "Enter your password for this Mac."))
        // A fabricated dialog owned by an ordinary app is never filled.
        XCTAssertFalse(OwnerConsent.isTrustedSecretDialog(
            bundleID: "com.apple.osascript",
            text: "Enter your password"))
        XCTAssertFalse(OwnerConsent.isTrustedSecretDialog(
            bundleID: "com.example.app",
            text: "Enter your password"))
        // A trusted surface without authentication wording is not a password prompt.
        XCTAssertFalse(OwnerConsent.isTrustedSecretDialog(
            bundleID: "com.apple.UserNotificationCenter",
            text: "node would like to access your Documents folder"))
    }

    func testAnUnrecognisedAppDialogIsNotAConsentSurface() {
        let dialog = DetectedSystemDialog(
            options: [
                SystemDialogOption(id: 1, label: "Cancel", kind: .deny),
                SystemDialogOption(id: 2, label: "OK", kind: .allowAlways),
            ],
            target: SystemDialogOption(id: 2, label: "OK", kind: .allowAlways),
            dialogText: "Save changes before closing?",
            fullText: "Save changes before closing? Cancel OK",
            fingerprint: "f"
        )
        XCTAssertFalse(OwnerConsent.isConsentDialog(
            dialog: dialog, bundleID: "com.example.app", triggerRecognized: false
        ))
    }
    func testOwnerOnlyRecoveryAndPasswordChangesCannotBeAutomaticallyApproved() throws {
        var enabled = validObject()
        enabled["Allow_Authentication"] = true
        enabled["Allow_Any_Dialog"] = true
        enabled["Allow_Destructive"] = true
        let consent = try OwnerConsent.load(path: try write(enabled))
        let vetoes = consent.vetoPatterns(operatorPatterns: [])
        for prompt in [
            "Sign in to your Apple Account",
            "Enter the previous Mac password to sync iCloud",
            "Keychain login_renamed_1 wants its password",
            "FileVault recovery key",
            "Enter verification code",
            "Forgot your password?",
            "Enter new password",
            "Change Password",
            "Reset password",
            "Reset End-to-End Encrypted Data",
        ] {
            XCTAssertNotNil(PromptDetector.blockingPattern(screen: prompt, neverApprove: vetoes), prompt)
            XCTAssertFalse(OwnerConsent.isTrustedSecretDialog(
                bundleID: "com.apple.systempreferences", text: prompt), prompt)
        }
        for command in [
            "sysadminctl -resetPasswordFor user -newPassword -",
            "dscl . -passwd /Users/user",
            "/usr/bin/passwd user",
            "node hyde-rotate-login-password.cjs",
            "Change Password",
        ] {
            XCTAssertNotNil(PromptDetector.blockingPattern(screen: command, neverApprove: []), command)
        }
        XCTAssertNil(PromptDetector.blockingPattern(
            screen: "Enter your password to make changes.", neverApprove: vetoes))
        XCTAssertNil(PromptDetector.blockingPattern(
            screen: "Allow node to access Documents", neverApprove: vetoes))
    }

}
