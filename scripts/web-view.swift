// Shows a page in a web view that nobody can see, for compare-with-browsers.py.
//
// It reads one command from each line of the standard input, as JSON, and answers it with one line:
//   {"open": "http://…"}      {"result": null}, when the page has loaded
//   {"begin_to_open": "…"}    {"result": null}, at once
//   {"evaluate": "1 + 1"}     {"result": 2}
//   {"click": [20, 30]}       {"result": null}. The point is measured from the top left of the page
//   {"key": "a", "code": 0}   {"result": null}
//   {"do": "back"}            {"result": null}. Also "new" for an empty view with a history of its own, "reload" and "close"
//   {"answer": true}          {"result": null}. The user wants to leave the page, or not
//   {"news": true}            {"result": [["asks", ""], ["saves", "a.pdf"]]}: what the view has asked or saved since the last time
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
final class Driver: NSObject, WKNavigationDelegate, WKUIDelegate, WKDownloadDelegate {
    private let window = HiddenWindow(
        contentRect: NSRect(x: 0, y: 0, width: 800, height: 600),
        styleMask: .borderless,
        backing: .buffered,
        defer: false
    )
    private var webView = WKWebView()

    override init() {
        super.init()
        window.alphaValue = 0
        openView()
    }

    private func openView() {
        let configuration = WKWebViewConfiguration()
        configuration.websiteDataStore = .nonPersistent()
        // A page that nobody sees would only run its timers once a second.
        configuration.preferences.inactiveSchedulingPolicy = .none
        webView = WKWebView(frame: NSRect(x: 0, y: 0, width: 800, height: 600), configuration: configuration)
        webView.navigationDelegate = self
        webView.uiDelegate = self
        window.contentView = webView
        window.makeFirstResponder(webView)
    }

    func run(_ command: [String: Any]) {
        if let address = command["open"] as? String, let url = URL(string: address) {
            isOpening = true
            webView.load(URLRequest(url: url))
        } else if let address = command["begin_to_open"] as? String, let url = URL(string: address) {
            webView.load(URLRequest(url: url))
            answer(NSNull())
        } else if let script = command["evaluate"] as? String {
            evaluate(script)
        } else if let point = command["click"] as? [Double] {
            click(at: webView.convert(NSPoint(x: point[0], y: point[1]), to: nil))
            answer(NSNull())
        } else if let key = command["key"] as? String, let code = command["code"] as? Int {
            press(key, code: UInt16(code))
            answer(NSNull())
        } else if let action = command["do"] as? String {
            act(action)
            answer(NSNull())
        } else if let leaves = command["answer"] as? Bool {
            question?(leaves)
            question = nil
            answer(NSNull())
        } else if command["news"] != nil {
            answer(news)
            news = []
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

    /// The public method makes the page believe that the user has just tapped. If the page goes away right then, WebKit sometimes never
    /// answers.
    private func evaluate(_ script: String) {
        let once = Once()
        let completion: @convention(block) (Any?, (any Error)?) -> Void = { result, error in
            guard once.isFirst() else { return }
            if let error { answer(error: "\(error)") } else { answer(result ?? NSNull()) }
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 5) {
            if once.isFirst() { answer(error: "the page does not answer") }
        }
        let method = Selector(("_evaluateJavaScriptWithoutUserGesture:completionHandler:"))
        webView.perform(method, with: script, with: unsafeBitCast(completion, to: AnyObject.self))
    }

    private func act(_ action: String) {
        switch action {
        case "new": openView()
        case "back": webView.goBack()
        case "reload": webView.reload()
        // Unlike `close`, this one asks the page first. It is not public.
        default: webView.perform(Selector(("_tryClose")))
        }
    }

    // MARK: Questions and files

    private var news: [[String]] = []
    private var question: (@MainActor (Bool) -> Void)?

    /// Whether to leave the page. This method of the delegate is not public.
    @objc(_webView:runBeforeUnloadConfirmPanelWithMessage:initiatedByFrame:completionHandler:)
    func ask(_ webView: WKWebView, message: String, frame: WKFrameInfo, completion: @escaping @MainActor (Bool) -> Void) {
        news.append(["asks", ""])
        question = completion
    }

    func webView(
        _ webView: WKWebView, decidePolicyFor response: WKNavigationResponse,
        decisionHandler: @escaping @MainActor (WKNavigationResponsePolicy) -> Void
    ) {
        // As in Safari. A web view leaves it to its app what to do with this header.
        let disposition = (response.response as? HTTPURLResponse)?.value(forHTTPHeaderField: "Content-Disposition") ?? ""
        let isAttachment = disposition.lowercased().hasPrefix("attachment")
        decisionHandler(response.canShowMIMEType && !isAttachment ? .allow : .download)
    }

    func webView(_ webView: WKWebView, navigationResponse: WKNavigationResponse, didBecome download: WKDownload) {
        download.delegate = self
    }

    /// Nothing is saved.
    func download(
        _ download: WKDownload, decideDestinationUsing response: URLResponse, suggestedFilename: String,
        completionHandler: @escaping @MainActor (URL?) -> Void
    ) {
        news.append(["saves", suggestedFilename])
        completionHandler(nil)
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

/// Everything here happens on the main thread.
final class Once: @unchecked Sendable {
    private var isDone = false

    func isFirst() -> Bool {
        defer { isDone = true }
        return !isDone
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
