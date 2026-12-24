// Shows a page in a web view that nobody can see, for compare-with-browsers.py.
//
// It reads one command from each line of the standard input, as JSON, and answers it with one line:
//   {"open": "http://…"}      {"result": null}, when the page has loaded
//   {"evaluate": "1 + 1"}     {"result": 2}
//   {"click": [20, 30]}       {"result": null}. The point is measured from the top left of the page
//   {"key": "a", "code": 0}   {"result": null}
// If something goes wrong, the answer is {"error": "…"}.

import AppKit
import WebKit

/// It never appears on the screen. The page only takes keys if it believes that it is in front.
final class HiddenWindow: NSWindow {
    override var isKeyWindow: Bool { true }
    override var isMainWindow: Bool { true }

    /// Without this, a key that the page does not use plays the alert sound of the Mac.
    override func noResponder(for eventSelector: Selector) {}
}

@MainActor
final class Driver: NSObject, WKNavigationDelegate {
    private let window = HiddenWindow(
        contentRect: NSRect(x: 0, y: 0, width: 800, height: 600),
        styleMask: .borderless,
        backing: .buffered,
        defer: false
    )
    private let webView: WKWebView

    override init() {
        let configuration = WKWebViewConfiguration()
        configuration.websiteDataStore = .nonPersistent()
        // A page that nobody sees would only run its timers once a second.
        configuration.preferences.inactiveSchedulingPolicy = .none
        webView = WKWebView(frame: NSRect(x: 0, y: 0, width: 800, height: 600), configuration: configuration)
        super.init()
        webView.navigationDelegate = self
        window.contentView = webView
        window.makeFirstResponder(webView)
    }

    func run(_ command: [String: Any]) {
        if let address = command["open"] as? String, let url = URL(string: address) {
            isOpening = true
            webView.load(URLRequest(url: url))
        } else if let script = command["evaluate"] as? String {
            webView.evaluateJavaScript(script) { result, error in
                if let error { answer(error: "\(error)") } else { answer(result ?? NSNull()) }
            }
        } else if let point = command["click"] as? [Double] {
            click(at: webView.convert(NSPoint(x: point[0], y: point[1]), to: nil))
            answer(NSNull())
        } else if let key = command["key"] as? String, let code = command["code"] as? Int {
            press(key, code: UInt16(code))
            answer(NSNull())
        } else {
            answer(error: "unknown command: \(command)")
        }
    }

    // MARK: Pages

    /// Only a page that the script has opened gets an answer, and not the one that a form leads to.
    private var isOpening = false

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        guard isOpening else { return }
        isOpening = false
        answer(NSNull())
    }

    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: any Error) {
        guard isOpening else { return }
        isOpening = false
        answer(error: "\(error)")
    }

    // MARK: Input

    private func click(at point: NSPoint) {
        for type in [NSEvent.EventType.leftMouseDown, .leftMouseUp] {
            guard let event = NSEvent.mouseEvent(
                with: type, location: point, modifierFlags: [], timestamp: ProcessInfo.processInfo.systemUptime,
                windowNumber: window.windowNumber, context: nil, eventNumber: 0, clickCount: 1, pressure: 1
            ) else { continue }
            if type == .leftMouseDown { webView.mouseDown(with: event) } else { webView.mouseUp(with: event) }
        }
    }

    private func press(_ characters: String, code: UInt16) {
        for type in [NSEvent.EventType.keyDown, .keyUp] {
            guard let event = NSEvent.keyEvent(
                with: type, location: .zero, modifierFlags: [], timestamp: ProcessInfo.processInfo.systemUptime,
                windowNumber: window.windowNumber, context: nil, characters: characters,
                charactersIgnoringModifiers: characters, isARepeat: false, keyCode: code
            ) else { continue }
            if type == .keyDown { webView.keyDown(with: event) } else { webView.keyUp(with: event) }
        }
    }
}

func answer(_ result: Any) {
    write(["result": result])
}

func answer(error: String) {
    write(["error": error])
}

func write(_ object: [String: Any]) {
    let line = (try? JSONSerialization.data(withJSONObject: object)) ?? Data(#"{"error": "the result is no JSON"}"#.utf8)
    FileHandle.standardOutput.write(line + Data("\n".utf8))
}

let application = NSApplication.shared
application.setActivationPolicy(.prohibited)
let driver = Driver()
Thread.detachNewThread {
    while let line = readLine() {
        DispatchQueue.main.async {
            let command = try? JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any]
            MainActor.assumeIsolated { driver.run(command ?? [:]) }
        }
    }
    exit(0) // The script has ended.
}
application.run()
