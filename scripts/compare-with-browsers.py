#!/usr/bin/env python3
"""Runs the cases for forms in Chrome, Firefox and WebKit, and says where one of them does something else.

Usage:
  scripts/compare-with-browsers.py                         # all cases, in all three browsers
  scripts/compare-with-browsers.py --browser firefox       # only one browser
  scripts/compare-with-browsers.py --case TEXT             # only the cases with this text in their name

It needs macOS, Google Chrome and Firefox in /Applications, and Xcode for the small program that shows a page in a
WKWebView (web-view.swift). Zero external dependencies (Python 3 stdlib only). No window appears, and nothing makes a
sound. Each browser gets a new profile in a temporary folder, which is removed at the end.

The exit code is 0 if every browser does what the cases say, apart from the differences that they name.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

FORMS = Path(__file__).resolve().parent.parent / "fixtures" / "forms"
CHROME = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
FIREFOX = "/Applications/Firefox.app/Contents/MacOS/firefox"
APP = "https://app.example"  # The site of every page in the cases. Here, the server below takes its place.
PATIENCE = 90  # Seconds for one answer. A busy Mac can be very slow.


# ---------------------------------------------------------------------------
# What runs in the page
# ---------------------------------------------------------------------------

# Notes which events the page hears, and does what the scripts of a case do.
RECORDER = """
window.kit = {
  events: [], invalid: [], dismiss: null, inputs: 0, isLeft: false, isSettled: false,
  // The first one counts, as in the table of client-spec 4.5.
  mistakes: ["customError", "badInput", "valueMissing", "typeMismatch", "patternMismatch", "tooLong", "tooShort",
             "rangeUnderflow", "rangeOverflow", "stepMismatch"],
  element: id => document.getElementById(id),
  act(step, event) {
    const element = kit.element(step.id);
    try {
      switch (step.script) {
        case "preventDefault": return {returns: event.preventDefault()};
        case "submit": return {returns: element.submit()};
        case "requestSubmit":
          return {returns: step.submitter ? element.requestSubmit(kit.element(step.submitter)) : element.requestSubmit()};
        case "reset": return {returns: element.reset()};
        case "click": return {returns: element.click()};
        case "checkValidity": {
          const answer = element.checkValidity();
          kit.invalid = []; // It tells nobody.
          return {returns: answer};
        }
        case "reportValidity": return {returns: element.reportValidity()};
        case "setCustomValidity": return {returns: element.setCustomValidity(step.value)};
        case "setValue": element.value = step.value; return {};
        case "setAttribute": return {returns: element.setAttribute(step.name, step.value)};
        case "removeAttribute": return {returns: element.removeAttribute(step.name)};
        case "remove": return {returns: element.remove()};
        case "dispatchEvent": element.dispatchEvent(new Event(step.value, {bubbles: true, cancelable: true})); return {};
        case "append": return {returns: event.formData.append(step.name, step.value)};
        case "set": return {returns: event.formData.set(step.name, step.value)};
        case "delete": return {returns: event.formData.delete(step.name)};
        default: return {throws: "unknown script " + step.script};
      }
    } catch (error) {
      return {throws: error.name};
    }
  },
  listen(listeners) {
    for (const dialog of document.querySelectorAll("dialog")) dialog.returnValue = "nothing";
    for (const step of listeners) kit.element(step.on).addEventListener(step.event, event => { kit.act(step, event); });
  },
  // What the user picks in a menu, a calendar or a color wheel of the system. Nobody can press these from here.
  choose(id, values) {
    const element = kit.element(id);
    if (element.type == "select-multiple") {
      for (const option of element.options) option.selected = values.includes(option.value);
    } else {
      element.value = values.length ? values[0] : "";
    }
    element.dispatchEvent(new Event("input", {bubbles: true}));
    element.dispatchEvent(new Event("change", {bubbles: true}));
  },
  chooseFiles(id, files) {
    const chosen = new DataTransfer();
    for (const {name, type, content} of files) chosen.items.add(new File([content], name, {type}));
    kit.element(id).files = chosen.files;
  },
  // The middle of an element, and whether it hears a click there.
  target(id) {
    const element = kit.element(id);
    element.scrollIntoView({block: "center"});
    const {left, top, width, height} = element.getBoundingClientRect();
    return [left + width / 2, top + height / 2, !element.matches(":disabled")];
  },
  // Waits until nothing more can happen. A form is only sent after `formdata`, but then a browser can need a while until
  // it leaves the page. Only a few cases stop a form that late, so only they have to wait for the whole time.
  async settle() {
    const start = performance.now();
    const canBeSent = () => kit.events.some(({event}) => event == "formdata") && !kit.dismiss;
    for (let round = 0; round < 6 || (canBeSent() && performance.now() < start + 3000); round++) {
      await new Promise(done => setTimeout(done, 10));
    }
    kit.isSettled = true;
  },
  // The controls with a wrong value that the page has heard about in the last step, and the one that has the focus: a
  // browser gives it to the control that it tells the user about.
  wrong() {
    const controls = kit.invalid.filter(event => !event.defaultPrevented).map(event => event.target);
    const describe = element => ({id: element.id, mistake: kit.mistakes.find(mistake => element.validity[mistake])});
    const told = controls.find(element => element == document.activeElement);
    return {invalid_controls: controls.map(describe), told: told ? describe(told) : null};
  },
};
sessionStorage.events = "[]";
for (const name of ["click", "submit", "invalid", "formdata", "reset"]) {
  addEventListener(name, event => {
    if (name == "click" && event.target.localName != "button") return;
    kit.events.push({event: name, id: event.target.id, submitter: event.submitter ? event.submitter.id : null});
    if (name == "invalid") kit.invalid.push(event);
    sessionStorage.events = JSON.stringify(kit.events);
  }, true);
}
addEventListener("close", ({target}) => {
  const value = target.returnValue;
  kit.dismiss = {id: target.querySelector("form").id, return_value: value == "nothing" ? null : value};
}, true);
for (const name of ["keyup", "mouseup"]) addEventListener(name, () => { kit.inputs += 1; }, true);
navigation.addEventListener("navigate", () => { kit.isLeft = true; });
"""

# Null while a page is loading, or while nobody knows yet whether the form is sent.
RESULT = """
document.readyState != "complete" ? null
  : !window.kit
    ? {url: location.href, events: JSON.parse(sessionStorage.events), invalid_controls: [], told: null, dismiss: null}
  : kit.isSettled && !kit.isLeft ? {url: null, events: kit.events, ...kit.wrong(), dismiss: kit.dismiss}
  : null
"""


# ---------------------------------------------------------------------------
# The site
# ---------------------------------------------------------------------------


class Site:
    """Gives a browser the page of a case, and notes what comes after that: the request of the form."""

    def __init__(self) -> None:
        site = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:
                self.answer(None)

            def do_POST(self) -> None:
                self.answer(self.rfile.read(int(self.headers["Content-Length"])))

            def answer(self, body: bytes | None) -> None:
                html = "" if self.path == "/favicon.ico" else site.receive(self.command, self.headers["Content-Type"], body)
                page = html.encode()
                self.send_response(200)
                kind = "application/xhtml+xml" if html.startswith("<html xmlns") else "text/html"
                self.send_header("Content-Type", f"{kind}; charset=utf-8")
                self.send_header("Content-Length", str(len(page)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(page)

            def log_message(self, *_: Any) -> None:
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.origin = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.expect(None)

    def expect(self, page: str | None) -> None:
        self.page = page
        self.requests: list[dict[str, Any]] = []

    def receive(self, method: str, content_type: str | None, body: bytes | None) -> str:
        if self.page is not None:
            page, self.page = self.page, None
            return page
        self.requests.append({"method": method, "content_type": content_type, "body": body})
        return "<!doctype html><title>The answer</title>"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


# ---------------------------------------------------------------------------
# The browsers
# ---------------------------------------------------------------------------


class BrowserError(Exception):
    pass


class WebSocket:
    """As much of a WebSocket as the remote control of a browser needs (RFC 6455)."""

    def __init__(self, port: int, path: str) -> None:
        self.connection = socket.create_connection(("127.0.0.1", port), timeout=PATIENCE)
        key = base64.b64encode(os.urandom(16)).decode()
        self.connection.sendall(
            f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n".encode()
        )
        self.stream = self.connection.makefile("rb")
        status = self.stream.readline().decode()
        if " 101 " not in status:
            raise BrowserError(f"no connection: {status.strip()}")
        while self.stream.readline().strip():
            pass
        self.last_id = 0

    def write(self, opcode: int, payload: bytes) -> None:
        size, mask = len(payload), os.urandom(4)
        if size < 126:
            length = bytes([128 | size])
        elif size < 1 << 16:
            length = bytes([128 | 126]) + size.to_bytes(2, "big")
        else:
            length = bytes([128 | 127]) + size.to_bytes(8, "big")
        masked = bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload))
        self.connection.sendall(bytes([128 | opcode]) + length + mask + masked)

    def read(self) -> dict[str, Any]:
        text = b""
        while True:
            first, second = self.stream.read(2)
            size = second & 127
            if size > 125:
                size = int.from_bytes(self.stream.read(2 if size == 126 else 8), "big")
            payload = self.stream.read(size)
            if first & 15 == 8:
                raise BrowserError("the browser has closed the connection")
            if first & 15 == 9:
                self.write(10, payload)
            elif first & 15 < 2:
                text += payload
                if first & 128:
                    return json.loads(text)

    def call(self, method: str, parameters: dict[str, Any], **more: Any) -> dict[str, Any]:
        self.last_id += 1
        self.write(1, json.dumps({"id": self.last_id, "method": method, "params": parameters, **more}).encode())
        while True:
            message = self.read()  # Anything else is an event, and nothing here needs one.
            if message.get("id") == self.last_id:
                if "result" not in message:
                    raise BrowserError(f"{method}: {message.get('message') or message['error']}")
                return message["result"]


class Browser:
    """One browser with one page. The subclasses know how to talk to it."""

    name: str
    version = ""
    process: subprocess.Popen[Any] | None = None

    def __init__(self, folder: Path) -> None:
        self.folder = folder  # Its profile, and everything else that it saves.

    def start(self, command: list[str], **options: Any) -> None:
        # With another home, the program saves nothing in the library of the user.
        environment = {**os.environ, "HOME": str(self.folder), "CFFIXED_USER_HOME": str(self.folder)}
        options = {"stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL, **options}
        try:
            self.process = subprocess.Popen(command, cwd=self.folder, env=environment, **options)
        except FileNotFoundError as error:
            raise SystemExit(f"{self.name} is not there: {error.filename}") from error

    def close(self) -> None:
        if self.process is None:
            return
        self.process.terminate()
        try:
            self.process.wait(20)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()

    def launch(self) -> None:
        raise NotImplementedError

    def open(self, url: str) -> None:
        raise NotImplementedError

    def evaluate(self, expression: str) -> str:
        """The value has to be a text, or nothing."""
        raise NotImplementedError

    def insert(self, text: str) -> None:
        """Types a text into the control that has the focus."""
        raise NotImplementedError

    def press(self, key: str) -> None:
        raise NotImplementedError

    def click(self, x: float, y: float, is_heard: bool) -> None:
        raise NotImplementedError

    def ask(self, expression: str) -> Any:
        return json.loads(self.evaluate(f"JSON.stringify({expression})"))


def wait_for(what: str, check: Any) -> Any:
    end = time.monotonic() + PATIENCE
    pause = 0.002
    while time.monotonic() < end:
        if answer := check():
            return answer
        time.sleep(pause)
        pause = min(pause * 1.5, 0.1)
    raise BrowserError(f"{what}: nothing after {PATIENCE} seconds")


class Chrome(Browser):
    """The Chrome DevTools Protocol."""

    name = "Chrome"
    keys = {"Enter": (13, "\r"), "Backspace": (8, ""), "ArrowRight": (39, "")}

    def launch(self) -> None:
        flags = [
            "--headless", "--remote-debugging-port=0", f"--user-data-dir={self.folder}", "--no-first-run",
            "--no-default-browser-check", "--allow-pre-commit-input", "--disable-background-networking",
            "--disable-component-update", "--disable-default-apps", "--disable-extensions", "--disable-sync",
            "--disable-breakpad", "--mute-audio", "--password-store=basic", "--use-mock-keychain",
        ]  # fmt: skip
        self.start([CHROME, *flags, "about:blank"])
        file = self.folder / "DevToolsActivePort"
        port, path = wait_for("Chrome", lambda: file.exists() and re.findall(r"^\d+$|^/.+$", file.read_text(), re.MULTILINE))
        self.socket = WebSocket(int(port), path)
        self.version = self.socket.call("Browser.getVersion", {})["product"].split("/")[1]
        target = self.socket.call("Target.createTarget", {"url": "about:blank"})["targetId"]
        self.session = self.socket.call("Target.attachToTarget", {"targetId": target, "flatten": True})["sessionId"]
        self.call("Emulation.setFocusEmulationEnabled", enabled=True)

    def call(self, method: str, **parameters: Any) -> dict[str, Any]:
        return self.socket.call(method, parameters, sessionId=self.session)

    def open(self, url: str) -> None:
        self.call("Page.navigate", url=url)

    def evaluate(self, expression: str) -> str:
        answer = self.call("Runtime.evaluate", expression=expression, returnByValue=True)
        if "exceptionDetails" in answer:
            raise BrowserError(answer["exceptionDetails"]["exception"].get("description", "an error in the page"))
        return answer["result"].get("value", "null")

    def insert(self, text: str) -> None:
        self.call("Input.insertText", text=text)

    def press(self, key: str) -> None:
        code, text = self.keys[key]
        for kind in ("keyDown", "keyUp"):
            self.call("Input.dispatchKeyEvent", type=kind, key=key, code=key, windowsVirtualKeyCode=code, text=text)

    def click(self, x: float, y: float, is_heard: bool) -> None:
        for kind in ("mousePressed", "mouseReleased"):
            self.call("Input.dispatchMouseEvent", type=kind, x=x, y=y, button="left", clickCount=1)


class Firefox(Browser):
    """WebDriver BiDi."""

    name = "Firefox"
    keys = {"Enter": "\ue007", "Backspace": "\ue003", "ArrowRight": "\ue014"}
    settings = {
        "app.update.enabled": False,
        "browser.shell.checkDefaultBrowser": False,
        "browser.startup.page": 0,
        "browser.aboutwelcome.enabled": False,
        "datareporting.policy.dataSubmissionEnabled": False,
        "signon.rememberSignons": False,
        "toolkit.telemetry.reportingpolicy.firstRun": False,
    }

    def launch(self) -> None:
        lines = [f"user_pref({json.dumps(name)}, {json.dumps(value)});" for name, value in self.settings.items()]
        (self.folder / "user.js").write_text("\n".join(lines))
        log = self.folder / "errors.txt"
        with log.open("wb") as errors:
            profile = ["--no-remote", "--profile", str(self.folder)]
            self.start([FIREFOX, "--headless", *profile, "--remote-debugging-port", "0"], stderr=errors)
        listening = re.compile(r"WebDriver BiDi listening on ws://127\.0\.0\.1:(\d+)")
        port = wait_for("Firefox", lambda: listening.search(log.read_text(errors="replace")))[1]
        self.socket = WebSocket(int(port), "/session")
        self.version = self.call("session.new", capabilities={})["capabilities"]["browserVersion"]
        self.context = self.call("browsingContext.getTree")["contexts"][0]["context"]

    def call(self, method: str, **parameters: Any) -> dict[str, Any]:
        return self.socket.call(method, parameters)

    def open(self, url: str) -> None:
        self.call("browsingContext.navigate", context=self.context, url=url, wait="complete")

    def evaluate(self, expression: str) -> str:
        target = {"context": self.context}
        answer = self.call("script.evaluate", expression=expression, target=target, awaitPromise=False)
        if answer["type"] != "success":
            raise BrowserError(answer["exceptionDetails"]["text"])
        return answer["result"].get("value", "null")

    def perform(self, kind: str, actions: list[dict[str, Any]]) -> None:
        self.call("input.performActions", context=self.context, actions=[{"type": kind, "id": kind, "actions": actions}])

    def insert(self, text: str) -> None:
        self.perform("key", [{"type": kind, "value": letter} for letter in text for kind in ("keyDown", "keyUp")])

    def press(self, key: str) -> None:
        self.insert(self.keys[key])

    def click(self, x: float, y: float, is_heard: bool) -> None:
        move = {"type": "pointerMove", "x": int(x), "y": int(y)}
        self.perform("pointer", [move, {"type": "pointerDown", "button": 0}, {"type": "pointerUp", "button": 0}])


class WebKit(Browser):
    """The engine of Safari, in a small program of our own, because Safari itself would open a window."""

    name = "WebKit"
    keys = {"Enter": ("\r", 36), "Backspace": ("\x7f", 51), "ArrowRight": ("\uf703", 124)}
    # The program must not play the alert sound of the Mac. And without the service for trackers, macOS saves no settings
    # for it in the library of the user.
    limits = """(version 1) (allow default) (deny mach-lookup
        (global-name "com.apple.audio.SystemSoundServer-OSX") (global-name "com.apple.webprivacyd"))"""

    def launch(self) -> None:
        program = self.folder / "web-view"
        source = Path(__file__).with_name("web-view.swift")
        subprocess.run(["swiftc", "-swift-version", "6", str(source), "-o", str(program)], check=True)
        pipes = {"stdin": subprocess.PIPE, "stdout": subprocess.PIPE, "text": True, "encoding": "utf-8"}
        self.start(["sandbox-exec", "-p", self.limits, str(program)], **pipes)
        self.version = subprocess.run(["sw_vers", "-productVersion"], capture_output=True, text=True).stdout.strip()

    def call(self, command: dict[str, Any]) -> Any:
        self.process.stdin.write(json.dumps(command) + "\n")
        self.process.stdin.flush()
        line = self.process.stdout.readline()
        if not line:
            raise BrowserError("the web view has ended")
        answer = json.loads(line)
        if "error" in answer:
            raise BrowserError(answer["error"])
        return answer["result"]

    def open(self, url: str) -> None:
        self.call({"open": url})

    def evaluate(self, expression: str) -> str:
        return self.call({"evaluate": expression}) or "null"

    def insert(self, text: str) -> None:
        for letter in text:
            self.send({"key": letter, "code": 0})

    def press(self, key: str) -> None:
        letter, code = self.keys[key]
        self.send({"key": letter, "code": code})

    def send(self, input: dict[str, Any], is_heard: bool = True) -> None:
        """The page hears of a key or a click a little later. This waits for it, or for the page that it leads to."""
        count = "window.kit ? kit.inputs : -1"
        before = self.ask(count)
        self.call(input)
        if is_heard:
            wait_for("a key or a click", lambda: self.ask(count) != before)

    def click(self, x: float, y: float, is_heard: bool) -> None:
        self.send({"click": [x, y]}, is_heard)


BROWSERS: dict[str, type[Browser]] = {"chrome": Chrome, "firefox": Firefox, "webkit": WebKit}


# ---------------------------------------------------------------------------
# The cases
# ---------------------------------------------------------------------------


def page_of(case: dict[str, Any]) -> str:
    recorder, start = RECORDER, "<!doctype html><html>"
    if re.search(r"<form\b(?:(?!</form>).)*<form\b", case["html"]):
        # The HTML parser leaves out a form in a form. Only the one for XHTML keeps it, like the parser for VML.
        recorder, start = f"<![CDATA[{RECORDER}]]>", '<html xmlns="http://www.w3.org/1999/xhtml">'
    return (
        f'{start}<head><meta charset="utf-8"/><title>{case["name"]}</title>'
        f"<script>{recorder}</script></head><body>{case['html']}</body></html>"
    )


def edit(browser: Browser, control: str, state: dict[str, Any]) -> None:
    """Changes a control as the user does."""
    element = f"kit.element({json.dumps(control)})"
    if state["kind"] == "checked":
        if browser.ask(f"{element}.checked") != state["value"]:
            browser.click(*browser.ask(f"kit.target({json.dumps(control)})"))
    elif state["kind"] == "text":
        old, new = browser.ask(f"{element}.value"), state["value"]
        browser.evaluate(f"{element}.focus(), {element}.select()")
        if new and old.startswith(new):
            browser.press("ArrowRight")
            while browser.ask(f"{element}.value") != new:
                browser.press("Backspace")
        elif not new:
            browser.press("Backspace")
        for number, line in enumerate(new.split("\n") if new and not old.startswith(new) else []):
            if number:
                browser.press("Enter")
            browser.insert(line)
    else:
        values = state["values"] if "values" in state else [state["value"]]
        browser.evaluate(f"kit.choose({json.dumps(control)}, {json.dumps([str(value) for value in values])})")


def take_step(browser: Browser, step: dict[str, Any]) -> str | None:
    """Returns what the script of the page got, if that is not what the case says."""
    browser.evaluate("void (kit.invalid = [])")
    if "script" in step:
        answer = browser.ask(f"kit.act({json.dumps(step)})")
        expected = {key: step[key] for key in ("returns", "throws") if key in step}
        return None if answer == expected else f"{step['script']}() gave {answer or 'nothing'}"
    if step["user"] == "edits":
        edit(browser, step["id"], step["control_state"])
    elif step["user"] == "chooses_files":
        browser.evaluate(f"kit.chooseFiles({json.dumps(step['id'])}, {json.dumps(step['files'])})")
    elif step["user"] == "presses_return":
        browser.evaluate(f"kit.element({json.dumps(step['id'])}).focus()")
        browser.press("Enter")
    elif step["user"] == "presses":
        browser.click(*browser.ask(f"kit.target({json.dumps(step['id'])})"))
    else:
        raise ValueError(step)
    return None


def run(browser: Browser, site: Site, case: dict[str, Any]) -> dict[str, Any]:
    """What a browser does with a case, in the form of the case itself."""
    browser.open("about:blank")  # Otherwise an address that only differs in its fragment would load nothing.
    wait_for("an empty page", lambda: browser.ask("location.href") == "about:blank")
    site.expect(page_of(case))
    browser.open(case["url"].replace(APP, site.origin))
    wait_for("the page", lambda: browser.ask("document.readyState == 'complete' && window.kit != undefined"))
    browser.evaluate(f"kit.listen({json.dumps(case['listeners'])})")
    surprises = [take_step(browser, step) for step in case["steps"]]
    browser.evaluate("void (window.kit && kit.settle())")

    def result() -> Any:
        try:
            return browser.ask(RESULT)
        except BrowserError:
            return None  # The page has just gone.

    found = wait_for("the end of the case", result)
    url = found.pop("url")
    if len(site.requests) != (1 if url else 0):
        surprises.append(f"{len(site.requests)} requests, and the browser shows {url or 'the page of the case'}")
    if browser.name in ("Chrome", "WebKit"):
        found["events"] = without_habits(case, found["events"], found["dismiss"])
    request = as_in_a_case(site.requests[-1], url.replace(site.origin, APP)) if url and site.requests else None
    return {**found, "request": request, "surprises": [surprise for surprise in surprises if surprise]}


def as_in_a_case(request: dict[str, Any], url: str) -> dict[str, Any]:
    content_type, body = request["content_type"], request["body"]
    if content_type and "boundary=" in content_type:
        boundary = content_type.split("boundary=")[1]
        content_type, body = content_type.replace(boundary, "BOUNDARY"), body.replace(boundary.encode(), b"BOUNDARY")
    body = None if body is None else body.decode()
    return {"method": request["method"], "url": url, "content_type": content_type, "body": body}


def without_habits(
    case: dict[str, Any], events: list[dict[str, Any]], dismiss: dict[str, Any] | None
) -> list[dict[str, Any]]:
    """Chrome and WebKit do two things with `formdata` that the standard does not say. One case names each of them. In all
    others they are left out here, so that they do not hide another difference."""
    if case["name"] in ("formdata_comes_once", "a_dialog"):
        return events
    if dismiss:  # They send none if the form only closes a dialog.
        return [*events, {"event": "formdata", "id": dismiss["id"], "submitter": None}]
    is_post = re.search(r'<form[^>]* method="post"', case["html"], re.IGNORECASE)
    if is_post and [event["event"] for event in events[-2:]] == ["formdata", "formdata"]:
        return events[:-1]  # They send a second one for `post`, because their event `navigate` needs the data, too.
    return events


def differences(case: dict[str, Any], found: dict[str, Any]) -> list[str]:
    lines = list(found["surprises"])
    for key in ("events", "request", "invalid_controls", "told", "dismiss"):
        if found[key] != case[key]:
            lines.append(f"{key}: {json.dumps(found[key], ensure_ascii=False)}")
            lines.append(f"{' ' * len(key)}  {json.dumps(case[key], ensure_ascii=False)} in the case")
    return lines


def compare(kind: type[Browser], cases: list[dict[str, Any]]) -> bool:
    """Runs all cases in one browser and prints what it does. True if it does nothing that the cases do not say."""
    folder = Path(tempfile.mkdtemp(prefix="fyre-tck-browser-"))
    site, browser = Site(), kind(folder)
    known: list[str] = []
    problems: list[str] = []
    try:
        browser.launch()
        began = time.monotonic()
        for case in cases:
            try:
                lines = differences(case, run(browser, site, case))
            except BrowserError as error:
                lines = [str(error)]
            except OSError as error:
                raise SystemExit(f"{browser.name} no longer answers since {case['name']}: {error}") from error
            is_known = browser.name in case["differs_in"]
            if lines and is_known:
                known.append(f"  {case['name']}: {case['differs_in'][browser.name]}")
            elif lines:
                problems.append("\n".join([f"  {case['name']} ({case['standard']})", *(f"      {line}" for line in lines)]))
            elif is_known:
                problems.append(f"  {case['name']}: the case says that it is different here, but it is not")
        seconds = time.monotonic() - began
    finally:
        browser.close()
        site.close()
        remove(folder)
    same = len(cases) - len(known) - len(problems)
    print(f"{browser.name} {browser.version}: {len(cases)} cases, {same} as they say, in {seconds:.0f} seconds")
    for title, lines in (("known to be different", known), ("NOT as the case says", problems)):
        if lines:
            print(f" {len(lines)} {title}:", *lines, sep="\n")
    sys.stdout.flush()
    return not problems


def remove(folder: Path) -> None:
    # macOS forbids to remove some folders of a home, such as Downloads.
    subprocess.run(["chmod", "-RN", str(folder)], stderr=subprocess.DEVNULL)

    def is_gone() -> bool:  # The helpers of a browser can still write something for a moment.
        shutil.rmtree(folder, ignore_errors=True)
        return not folder.exists()

    wait_for(f"removing {folder}", is_gone)


def main() -> int:
    parser = argparse.ArgumentParser(description="Compares the cases for forms with real browsers")
    parser.add_argument("--browser", action="append", choices=BROWSERS, help="Only this one. Can be there several times")
    parser.add_argument("--case", default="", metavar="TEXT", help="Only the cases with this text in their name")
    args = parser.parse_args()

    documents = [json.loads(path.read_text(encoding="utf-8")) for path in sorted(FORMS.glob("*.json"))]
    cases = [case for document in documents for case in document["cases"] if args.case in case["name"]]
    for_browsers = [case for case in cases if case["html"] is not None]
    print(f"{len(cases)} cases, {len(for_browsers)} of them with a page for a browser")

    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))  # Ends the browser, too.
    os.nice(10)
    results = [compare(BROWSERS[name], for_browsers) for name in args.browser or BROWSERS]
    return 0 if all(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
