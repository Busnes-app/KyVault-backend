import XCTest

/// Drives the stock Bitwarden iOS app (spec test 8(b)). Inputs come from TEST_RUNNER_GATE_* and
/// results go to stdout as `GATE key=value` lines, which the Go side asserts on.
final class GateUITests: XCTestCase {
    private let env = ProcessInfo.processInfo.environment
    private let app = XCUIApplication(bundleIdentifier: "com.8bit.bitwarden")
    private let springboard = XCUIApplication(bundleIdentifier: "com.apple.springboard")

    private func report(_ key: String, _ value: String) {
        print("GATE \(key)=\(value.replacingOccurrences(of: "\n", with: " "))")
    }

    /// Fails with the whole screen in the log, so a changed stock UI is easy to read.
    private func need(_ element: XCUIElement, _ what: String, timeout: TimeInterval = 30) -> XCUIElement {
        if !element.waitForExistence(timeout: timeout) {
            print(app.debugDescription)
            XCTFail("not shown: \(what)")
        }
        return element
    }

    private func type(_ element: XCUIElement, _ text: String) {
        element.tap()
        element.typeText(text)
    }

    /// A system alert (consent to sign in, notifications) is answered from SpringBoard.
    private func acceptSystemAlert(_ labels: [String], timeout: TimeInterval) {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            for label in labels where springboard.buttons[label].exists {
                springboard.buttons[label].tap()
                return
            }
            Thread.sleep(forTimeInterval: 0.5)
        }
    }

    /// The text of the app alert on screen, if any.
    private func alertText() -> String? {
        let alert = app.alerts.firstMatch
        guard alert.waitForExistence(timeout: 20) else { return nil }
        let text = alert.staticTexts.allElementsBoundByIndex.map(\.label).joined(separator: " / ")
        alert.buttons.firstMatch.tap()
        return text
    }

    private var vaultShown: Bool {
        app.tabBars.firstMatch.waitForExistence(timeout: 10)
    }

    func testCase() throws {
        let gateCase = try XCTUnwrap(env["GATE_CASE"])
        let server = try XCTUnwrap(env["GATE_SERVER"])
        let email = try XCTUnwrap(env["GATE_EMAIL"])
        let password = env["GATE_PASSWORD"] ?? ""
        let item = env["GATE_ITEM"] ?? ""
        continueAfterFailure = false

        app.launch()
        acceptSystemAlert(["Allow", "Don’t Allow"], timeout: 3)
        if app.buttons["Log in"].waitForExistence(timeout: 5) { app.buttons["Log in"].tap() }

        // Self-hosted server.
        need(app.buttons.matching(NSPredicate(format: "label CONTAINS 'Logging in on'")).firstMatch, "region selector").tap()
        need(app.buttons["Self-hosted"], "Self-hosted").tap()
        type(need(app.textFields["ServerUrlEntry"], "server URL"), server)
        need(app.buttons["Save"], "Save").tap()

        type(need(app.textFields["LoginEmailAddressEntry"], "email"), email)
        need(app.buttons["ContinueButton"], "Continue").tap()
        need(app.buttons["LogInWithSsoButton"], "Enterprise single sign-on").tap()
        let org = need(app.textFields["SSOOrgIdField"], "SSO identifier")
        if (org.value as? String ?? "").isEmpty || org.value as? String == org.placeholderValue {
            type(org, "krotri")
        }
        need(app.buttons["SSOLoginButton"], "Log in (SSO)").tap()
        // ASWebAuthenticationSession asks before it opens localhost; KyIdentity then redirects back.
        acceptSystemAlert(["Continue"], timeout: 20)

        switch gateCase {
        case "master-password":
            type(need(app.secureTextFields["MasterPasswordEntry"], "master password unlock", timeout: 60), password)
            need(app.buttons["UnlockVaultButton"], "Unlock").tap()
            if !vaultShown {
                report("vault", "locked")
                report("message", alertText() ?? "")
                print(app.debugDescription)
                XCTFail("master password did not unlock the vault")
                return
            }
            report("vault", "unlocked")
            let shown = app.staticTexts[item].waitForExistence(timeout: 30)
            report("item", shown ? item : "")
            if !shown { print(app.debugDescription) }
        default:
            // Uninitialised and keyring-only accounts: the stock app asks for a master password.
            let field = app.secureTextFields["NewPasswordField"]
            if field.waitForExistence(timeout: 60) {
                report("screen", "set-master-password")
                type(field, password)
                type(need(app.secureTextFields["RetypePasswordField"], "retype"), password)
                app.swipeUp()
                need(app.buttons["SubmitButton"], "Submit").tap()
                report("message", alertText() ?? "")
            } else {
                report("screen", "other")
                report("message", alertText() ?? "")
                print(app.debugDescription)
            }
            report("vault", vaultShown ? "unlocked" : "locked")
        }
    }
}
