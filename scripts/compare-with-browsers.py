#!/usr/bin/env python3
"""Runs cases in Chrome, Firefox and WebKit, and says where one of them does something else: the ones for forms, for leaving a
page, for steps and jumps within a page, for pages that load, for view transitions, for files from a server, for images, fonts and
videos of a page, for the styles that a server allows, for the addresses in styles, and for the server that the DevTools of Chrome connect to.

Usage:
  scripts/compare-with-browsers.py                         # all cases, in all three browsers
  scripts/compare-with-browsers.py --suite files           # only the cases for files. The others are forms, leaving, within_a_page,
                                                           # loading, view_transitions, resources, policies, addresses and debug_server
  scripts/compare-with-browsers.py --browser firefox       # only one browser
  scripts/compare-with-browsers.py --case TEXT             # only the cases with this text in their name

It needs macOS, Google Chrome and Firefox in /Applications, and Xcode for the small program that shows a page in a
WKWebView (web-view.swift). Zero external dependencies (Python 3 stdlib only). No window appears, nothing makes a sound,
and no file is saved. Each browser gets a new profile in a temporary folder, which is removed at the end.

The exit code is 0 if every browser does what the cases say, apart from the differences that they name.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import gzip
import hashlib
import http.client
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
import unicodedata
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, NamedTuple
from urllib.parse import unquote, urljoin

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"
SUITES = ("forms", "leaving", "within_a_page", "loading", "view_transitions", "files", "resources", "policies", "addresses", "debug_server")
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
  events: [], invalid: [], dismiss: null, inputs: 0, hasStepped: false, isLeft: false, isSettled: false,
  // The first one counts, as in the table of client-spec 4.5.
  mistakes: ["customError", "badInput", "valueMissing", "typeMismatch", "patternMismatch", "tooLong", "tooShort",
             "rangeUnderflow", "rangeOverflow", "stepMismatch"],
  element: id => id == "window" ? window : document.getElementById(id),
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
        case "validity": return {returns: [...kit.mistakes, "valid"].filter(name => element.validity[name])};
        case "value": case "willValidate": case "validationMessage": return {returns: element[step.script]};
        case "setValue": element.value = step.value; return {};
        case "setAttribute": return {returns: element.setAttribute(step.name, step.value)};
        case "removeAttribute": return {returns: element.removeAttribute(step.name)};
        case "remove": return {returns: element.remove()};
        case "appendChild": element.appendChild(kit.element(step.child)); return {};
        case "matches": return {returns: element.matches(step.value)};
        case "location.assign": return {returns: location.assign(step.url)};
        case "location.replace": return {returns: location.replace(step.url)};
        case "location.reload": return {returns: location.reload()};
        case "history.pushState": return {returns: history.pushState(null, "", step.url)};
        case "history.back": return {returns: history.back()};
        case "history.forward": return {returns: history.forward()};
        case "history.go": return {returns: history.go(step.by)};
        case "dispatchEvent":
          element.dispatchEvent(new window[step.interface ?? "Event"](step.value, {bubbles: true, cancelable: true}));
          return {};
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
    const controls = kit.invalid.filter(event => !event.defaultPrevented && event.target.isConnected).map(event => event.target);
    const describe = element => ({id: element.id, mistake: kit.mistakes.find(mistake => element.validity[mistake])});
    const told = controls.find(element => element == document.activeElement);
    return {invalid_controls: controls.map(describe), told: told ? describe(told) : null};
  },
};
sessionStorage.events = "[]";
for (const name of EVENT_NAMES) {
  addEventListener(name, event => {
    // The user also clicks a checkbox to switch it. In an app, the page does not hear of this.
    if (name == "click" && event.isTrusted && event.target.localName != "button") return;
    const id = event.target == window ? "window" : event.target.id;
    kit.events.push({event: name, id, submitter: event.submitter ? event.submitter.id : null});
    if (name == "invalid") kit.invalid.push(event);
    sessionStorage.events = JSON.stringify(kit.events);
  }, true);
}
addEventListener("close", ({target}) => {
  const value = target.returnValue;
  kit.dismiss = {id: target.querySelector("form").id, return_value: value == "nothing" ? null : value};
}, true);
for (const name of ["keyup", "mouseup"]) addEventListener(name, () => { kit.inputs += 1; }, true);
addEventListener("popstate", () => { kit.hasStepped = true; }, true);
navigation.addEventListener("navigate", () => { kit.isLeft = true; });
// The server does not allow the address, so the page stays.
addEventListener("securitypolicyviolation", () => { kit.isLeft = false; });
"""

# Null while a page is loading, or while nobody knows yet whether the form is sent.
RESULT = """
document.readyState != "complete" ? null
  : !window.kit
    ? {url: location.href, events: JSON.parse(sessionStorage.events), invalid_controls: [], told: null, dismiss: null}
  : kit.isSettled && !kit.isLeft ? {url: null, events: kit.events, ...kit.wrong(), dismiss: kit.dismiss}
  : null
"""

# Where the user is, and what "back" leads to. Only the page of the case has `kit`.
PLACE = """
document.readyState != "complete" ? null : {
  events: JSON.parse(sessionStorage.events),
  history: {urls: navigation.entries().map(entry => entry.url), index: navigation.currentEntry.index},
  shows: {url: location.href, is_the_same_page: window.kit != undefined},
}
"""


# ---------------------------------------------------------------------------
# The site
# ---------------------------------------------------------------------------


class Response(NamedTuple):
    body: bytes
    headers: dict[str, str] = {"Content-Type": "text/html; charset=utf-8"}
    status: int = 200


class Site:
    """Gives a browser the pages of a case, and notes what comes after the first one: the requests that they lead to."""

    def __init__(self) -> None:
        site = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:
                self.answer(None)

            def do_POST(self) -> None:
                self.answer(self.rfile.read(int(self.headers["Content-Length"])))

            def answer(self, body: bytes | None) -> None:
                if self.path == "/favicon.ico":
                    response = Response(b"", status=404)
                else:
                    response = site.receive(self.command, self.path, self.headers, body)
                headers, content = dict(response.headers), response.body
                if headers.get("Content-Encoding") == "gzip":
                    content = gzip.compress(content)
                    headers["Content-Length"] = str(len(content))
                self.send_response(response.status)
                for name, value in headers.items():
                    self.send_header(name, value.encode().decode("latin-1"))
                if "Cache-Control" not in headers:
                    self.send_header("Cache-Control", "no-store")
                if "Content-Length" not in headers:
                    self.send_header("Connection", "close")
                self.end_headers()
                if response.status not in (204, 205):
                    self.wfile.write(content)

            def log_message(self, *_: Any) -> None:
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.handle_error = lambda *_: None  # A browser can end a connection whenever it likes.
        self.origin = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.expect(None)

    def expect(self, page: str | None, headers: dict[str, str] | None = None, answers: list[Response] | None = None) -> None:
        """The first request gets this page, with these headers. The next ones get these answers."""

        def here(headers: dict[str, str]) -> dict[str, str]:
            return {name: value.replace(APP, self.origin) for name, value in headers.items()}

        self.window_name: str | None = None
        self.page, self.headers = page, here(headers or {})
        self.answers = [answer._replace(headers=here(answer.headers)) for answer in answers or []]
        self.pages: dict[str, Response] = {}
        self.any_other = Response(b"<!doctype html><title>The answer</title>")
        self.requests: list[dict[str, Any]] = []
        self.is_answering = threading.Event()
        self.is_answering.set()
        self.slow_path: str | None = None  # Only this one waits for `is_answering`, or all if there is none.
        self.goes_on, self.has_run = threading.Event(), threading.Event()
        self.has_heard = threading.Event()
        self.is_picture_there = threading.Event()  # A page with a picture has only loaded completely after that.

    def receive(self, method: str, path: str, headers: Any, body: bytes | None) -> Response:
        if self.page is not None:
            page, self.page = self.page, None
            kind = "application/xhtml+xml" if page.startswith("<html xmlns") else "text/html"
            content = page.encode()
            own = {"Content-Type": f"{kind}; charset=utf-8", "Content-Length": str(len(content))}
            return Response(content, {**own, **self.headers})
        if path == "/picture":
            self.is_picture_there.wait(PATIENCE)
            return Response(b"", status=404)
        if path == "/heard":
            self.has_heard.set()
            return Response(b"", status=204)
        if path == "/goes_on":
            return Response(b"", status=200 if self.goes_on.is_set() else 204)
        if path == "/has_run":
            self.has_run.set()
            return Response(b"", status=204)
        if path.startswith("/window?"):
            self.window_name = unquote(path.partition("?")[2])
            return Response(b"", status=204)
        request = {"method": method, "path": path, "content_type": headers["Content-Type"], "body": body}
        self.requests.append(request | {"headers": {name: value.replace(self.origin, APP) for name, value in headers.items()}})
        if self.slow_path in (None, path):
            self.is_answering.wait(PATIENCE)
        if self.answers:
            return self.answers.pop(0)
        return self.pages.get(path, self.any_other)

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
        self.events: list[dict[str, Any]] = []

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

    def send(self, method: str, parameters: dict[str, Any], **more: Any) -> int:
        """Does not wait for the answer. It can be that nothing goes on until the user has answered a question."""
        self.last_id += 1
        self.write(1, json.dumps({"id": self.last_id, "method": method, "params": parameters, **more}).encode())
        return self.last_id

    def call(self, method: str, parameters: dict[str, Any], **more: Any) -> dict[str, Any]:
        number = self.send(method, parameters, **more)
        while True:
            message = self.read()
            if message.get("id") == number:
                if "result" not in message:
                    raise BrowserError(f"{method}: {message.get('message') or message['error']}")
                return message["result"]
            if "method" in message:
                self.events.append(message)

    def news(self, method: str) -> list[tuple[str, dict[str, Any]]]:
        """Every event that has come before the answer to `method`, a call that changes nothing"""
        self.call(method, {})
        events, self.events = self.events, []
        return [(event["method"], event["params"]) for event in events]


class Browser:
    """One browser with one page. The subclasses know how to talk to it."""

    name: str
    version = ""
    opens_windows = True
    runs_scripts_while_it_loads = False
    # It scrolls to an element with `autofocus` only after it has given it the focus: Chrome at once, and Firefox in the next frame.
    after_the_scroll_to_the_focus = "requestAnimationFrame(() => requestAnimationFrame({}))"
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

    def begin_to_open(self, url: str) -> None:
        """As if the user had typed an address into the browser. This does not wait for the page."""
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

    def new_page(self) -> None:
        """An empty page in a tab of its own, so with an empty history. The one before closes."""
        raise NotImplementedError

    def do(self, action: str) -> None:
        """`goes_back`, `reloads` or `closes_the_window`, as with the buttons of the browser"""
        raise NotImplementedError

    def answer(self, leaves: bool) -> None:
        """The user wants to leave the page, or to stay."""
        raise NotImplementedError

    def news(self) -> list[list[str]]:
        """What has happened since the last time: ["asks", ""] before leaving a page, or ["saves", NAME]"""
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
        self.port = int(port)
        self.socket = WebSocket(self.port, path)
        self.version = self.socket.call("Browser.getVersion", {})["product"].split("/")[1]
        self.socket.call("Browser.setDownloadBehavior", {"behavior": "deny", "eventsEnabled": True})
        self.target = ""
        self.new_page()

    def new_page(self) -> None:
        old, self.target = self.target, self.socket.call("Target.createTarget", {"url": "about:blank"})["targetId"]
        self.session = self.socket.call("Target.attachToTarget", {"targetId": self.target, "flatten": True})["sessionId"]
        self.call("Page.enable")
        self.call("Emulation.setFocusEmulationEnabled", enabled=True)
        if old:
            self.socket.send("Target.closeTarget", {"targetId": old})

    def call(self, method: str, **parameters: Any) -> dict[str, Any]:
        return self.socket.call(method, parameters, sessionId=self.session)

    def send(self, method: str, **parameters: Any) -> None:
        self.socket.send(method, parameters, sessionId=self.session)

    def open(self, url: str) -> None:
        self.call("Page.navigate", url=url)

    def begin_to_open(self, url: str) -> None:
        self.send("Page.navigate", url=url)

    def do(self, action: str) -> None:
        if action == "goes_back":
            history = self.call("Page.getNavigationHistory")
            self.send("Page.navigateToHistoryEntry", entryId=history["entries"][history["currentIndex"] - 1]["id"])
        else:
            self.send({"reloads": "Page.reload", "closes_the_window": "Page.close"}[action])

    def answer(self, leaves: bool) -> None:
        self.call("Page.handleJavaScriptDialog", accept=leaves)

    def news(self) -> list[list[str]]:
        found = []
        for method, event in self.socket.news("Browser.getVersion"):
            if method == "Page.javascriptDialogOpening" and event["type"] == "beforeunload":
                found.append(["asks", ""])
            elif method == "Browser.downloadWillBegin":
                found.append(["saves", event["suggestedFilename"]])
        return found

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
        "dom.disable_beforeunload": False,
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
        # Nobody else answers the question before leaving a page.
        capabilities = {"alwaysMatch": {"unhandledPromptBehavior": {"beforeUnload": "ignore", "default": "ignore"}}}
        self.version = self.call("session.new", capabilities=capabilities)["capabilities"]["browserVersion"]
        self.call("session.subscribe", events=["browsingContext.userPromptOpened", "browsingContext.downloadWillBegin"])
        self.call("browser.setDownloadBehavior", downloadBehavior={"type": "denied"})
        self.context = self.first_context = self.call("browsingContext.getTree")["contexts"][0]["context"]

    def new_page(self) -> None:
        old, self.context = self.context, self.call("browsingContext.create", type="tab")["context"]
        # The last tab of a window would close without a question.
        if old != self.first_context:
            self.socket.send("browsingContext.close", {"context": old, "promptUnload": False})

    def call(self, method: str, **parameters: Any) -> dict[str, Any]:
        return self.socket.call(method, parameters)

    def do(self, action: str) -> None:
        method, more = {
            "goes_back": ("browsingContext.traverseHistory", {"delta": -1}),
            "reloads": ("browsingContext.reload", {}),
            "closes_the_window": ("browsingContext.close", {"promptUnload": True}),
        }[action]
        self.socket.send(method, {"context": self.context, **more})

    def answer(self, leaves: bool) -> None:
        self.call("browsingContext.handleUserPrompt", context=self.context, accept=leaves)

    def news(self) -> list[list[str]]:
        found = []
        for method, event in self.socket.news("session.status"):
            if method == "browsingContext.userPromptOpened" and event["type"] == "beforeunload":
                found.append(["asks", ""])
            elif method == "browsingContext.downloadWillBegin":
                found.append(["saves", event["suggestedFilename"]])
        return found

    def open(self, url: str) -> None:
        self.call("browsingContext.navigate", context=self.context, url=url, wait="complete")

    def begin_to_open(self, url: str) -> None:
        self.socket.send("browsingContext.navigate", {"context": self.context, "url": url, "wait": "none"})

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
    opens_windows = False  # A web view has only one.
    runs_scripts_while_it_loads = True
    after_the_scroll_to_the_focus = "setTimeout({})"  # It scrolls with a timer. And a view that nobody sees draws no frames.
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

    def begin_to_open(self, url: str) -> None:
        self.call({"begin_to_open": url})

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
        count = "window.kit ? [performance.timeOrigin, kit.inputs] : null"
        before = self.ask(count)
        self.call(input)
        if is_heard:
            wait_for("a key or a click", lambda: self.ask(count) != before)

    def click(self, x: float, y: float, is_heard: bool) -> None:
        self.send({"click": [x, y]}, is_heard)

    def new_page(self) -> None:
        self.call({"do": "new"})

    def do(self, action: str) -> None:
        self.call({"do": {"goes_back": "back", "reloads": "reload", "closes_the_window": "close"}[action]})

    def answer(self, leaves: bool) -> None:
        self.call({"answer": leaves})

    def news(self) -> list[list[str]]:
        return self.call({"news": True})


BROWSERS: dict[str, type[Browser]] = {"chrome": Chrome, "firefox": Firefox, "webkit": WebKit}


# ---------------------------------------------------------------------------
# The cases
# ---------------------------------------------------------------------------


def page_of(case: dict[str, Any], more: str = "") -> str:
    names = case.get("event_names", ["click", "submit", "invalid", "formdata", "reset"])
    recorder, start = RECORDER.replace("EVENT_NAMES", json.dumps(names)), "<!doctype html><html>"
    if re.search(r"<form\b(?:(?!</form>).)*<form\b", case["html"]):
        # The HTML parser leaves out a form in a form. Only the one for XHTML keeps it, like the parser for VML.
        recorder, start = f"<![CDATA[{recorder}]]>", '<html xmlns="http://www.w3.org/1999/xhtml">'
    return (
        f'{start}<head><meta charset="utf-8"/><title>{case["name"]}</title>'
        f"<script>{recorder}</script></head><body>{case['html']}{more}</body></html>"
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
        if not new:
            browser.press("Backspace")
        elif old and (old.startswith(new) or new.startswith(old)):
            browser.press("ArrowRight")  # What is there already stays.
            while len(browser.ask(f"{element}.value")) > len(new):
                browser.press("Backspace")
            new = new[len(old) :]
        for number, line in enumerate(new.split("\n") if new else []):
            if number:
                browser.press("Enter")
            browser.insert(line)
    else:
        values = state["values"] if "values" in state else [state["value"]]
        browser.evaluate(f"kit.choose({json.dumps(control)}, {json.dumps([str(value) for value in values])})")


def take_step(browser: Browser, step: dict[str, Any]) -> str | None:
    """Returns what the script of the page got, if that is not what the case says."""
    browser.evaluate("void (kit.invalid = [], kit.hasStepped = false)")
    if "script" in step:
        answer = browser.ask(f"kit.act({json.dumps(step)})")
        if step["script"] in ("history.back", "history.forward", "history.go"):
            wait_for("popstate", lambda: browser.ask("kit.hasStepped"))
        expected = {key: step[key] for key in ("returns", "throws") if key in step}
        return None if answer == expected else f"{step['script']}() gave {answer or 'nothing'}"
    if step["user"] == "edits":
        edit(browser, step["id"], step["control_state"])
    elif step["user"] == "chooses_files" and (step["files"] or step.get("success", True)):
        browser.evaluate(f"kit.chooseFiles({json.dumps(step['id'])}, {json.dumps(step['files'])})")
    elif step["user"] == "presses_return":
        browser.evaluate(f"kit.element({json.dumps(step['id'])}).focus()")
        browser.press("Enter")
    elif step["user"] == "presses":
        browser.click(*browser.ask(f"kit.target({json.dumps(step['id'])})"))
    elif step["user"] == "comes_back":
        browser.evaluate(later("location.href = '/another'"))
        wait_for("another page", lambda: try_to_ask(browser, "document.readyState == 'complete' && location.pathname == '/another'"))
        browser.evaluate(later("history.back()"))
        wait_for("the page of before", lambda: try_to_ask(browser, "window.kit != undefined && location.pathname != '/another'"))
        browser.evaluate("void (kit.isLeft = false)")
    elif step["user"] != "chooses_files":
        raise ValueError(step)
    return None


# Tells the server the name of its window.
IN_A_WINDOW = "<!doctype html><title>The window</title><script>fetch('/window?' + encodeURIComponent(window.name))</script>"


def run(browser: Browser, site: Site, case: dict[str, Any]) -> dict[str, Any]:
    """What a browser does with a case, in the form of the case itself."""
    browser.open("about:blank")  # Otherwise an address that only differs in its fragment would load nothing.
    wait_for("an empty page", lambda: browser.ask("location.href") == "about:blank")
    comes_back = {"user": "comes_back"} in case["steps"]
    headers = {"Cache-Control": "no-cache"} if comes_back else case.get("headers")  # Firefox keeps no page with "no-store".
    site.expect(page_of(case), headers, [Response(IN_A_WINDOW.encode())] if "opens" in case else None)
    browser.open(case["url"].replace(APP, site.origin))
    wait_for("the page", lambda: browser.ask("document.readyState == 'complete' && window.kit != undefined"))
    browser.evaluate(f"kit.listen({json.dumps(case['listeners'])})")
    surprises = []
    for step in case["steps"]:
        surprises.append(take_step(browser, step))
        if step == {"user": "comes_back"}:
            site.requests.clear()
    browser.evaluate("void (window.kit && kit.settle())")

    def result() -> Any:
        try:
            return browser.ask(RESULT)
        except BrowserError:
            return None  # The page has just gone.

    found = wait_for("the end of the case", result)
    url = found.pop("url")
    if "opens" in case:
        wait_for("the window", lambda: site.window_name is not None)
        request = site.requests.pop()
        found["opens"] = {"url": APP + request["path"], "target": 1, "window_name": site.window_name or None}
        browser.new_page()  # The one that has opened the window is behind it.
    if len(site.requests) != (1 if url else 0):
        surprises.append(f"{len(site.requests)} requests, and the browser shows {url or 'the page of the case'}")
    found["events"] = without_habits(browser, case, found["events"], found["dismiss"])
    request = as_in_a_case(site.requests[-1], url.replace(site.origin, APP)) if url and site.requests else None
    if request and "headers" in (case["request"] or {}):
        request["headers"] = {name: site.requests[-1]["headers"].get(name) for name in case["request"]["headers"]}
    return {**found, "request": request, "surprises": [surprise for surprise in surprises if surprise]}


def as_in_a_case(request: dict[str, Any], url: str) -> dict[str, Any]:
    content_type, body = request["content_type"], request["body"]
    if content_type and "boundary=" in content_type:
        boundary = content_type.split("boundary=")[1]
        content_type, body = content_type.replace(boundary, "BOUNDARY"), body.replace(boundary.encode(), b"BOUNDARY")
    body = None if body is None else body.decode()
    return {"method": request["method"], "url": url, "content_type": content_type, "body": body}


def without_habits(
    browser: Browser, case: dict[str, Any], events: list[dict[str, Any]], dismiss: dict[str, Any] | None
) -> list[dict[str, Any]]:
    """The browsers do not agree about `formdata`. One case names each difference. In all others they are left out here, so that
    they do not hide another one."""
    if case["name"] in ("formdata_comes_once", "a_dialog"):
        return events
    if browser.name == "Firefox":  # It also sends one if the form only closes a dialog.
        return events[:-1] if dismiss and events[-1]["event"] == "formdata" else events
    is_post = re.search(r'<form[^>]* method="post"', case["html"], re.IGNORECASE)
    # Chrome and WebKit send a second one for `post`, because their event `navigate` needs the data, too. It can come before or after `popstate`.
    ends = [place for place, event in enumerate(events) if event["event"] != "popstate"][-2:]
    if is_post and [events[place]["event"] for place in ends] == ["formdata", "formdata"]:
        return events[: ends[-1]] + events[ends[-1] + 1 :]
    return events


def run_with_answers(browser: Browser, site: Site, case: dict[str, Any]) -> dict[str, Any]:
    """The same for a case that also says what the server answers."""
    browser.new_page()
    site.expect("<!doctype html><title>The start</title>")
    browser.open(f"{site.origin}/start")
    wait_for("the start", lambda: try_to_ask(browser, "document.readyState == 'complete' && location.pathname == '/start'"))
    # The listeners are a part of the page, because it can send its form while it loads.
    listeners, state = f"<script>kit.listen({json.dumps(case['listeners'])})</script>", "complete"
    if "while_it_loads" in case:
        listeners, state = f'{listeners}<img src="/picture"/>', "interactive"
    site.expect(page_of(case, listeners), case.get("headers"), [response_of(answer) for answer in case["answers"]])
    browser.evaluate(later(f"location.href = {json.dumps(case['url'].removeprefix(APP))}"))
    wait_for("the page", lambda: try_to_ask(browser, f"document.readyState == '{state}' && sessionStorage.events != undefined"))
    surprises = [take_step(browser, step) for step in case["steps"]]

    expected = {key: case[key] for key in ("requests", "events", "history", "shows")}
    found: dict[str, Any] = {}
    changed = time.monotonic()
    # Nothing says when nothing more comes. So this waits a moment after the expected result, and longer after any other.
    while time.monotonic() < changed + (0.3 if found == expected else 10):
        time.sleep(0.05)
        if (place := try_to_ask(browser, PLACE)) is None:
            continue
        place = json.loads(json.dumps(place).replace(site.origin, APP))
        place["events"] = without_habits(browser, case, place["events"], None)
        requests = [{"method": request["method"], "url": APP + request["path"]} for request in site.requests]
        place["requests"] = [request for request in requests if request not in case.get("can_begin", [])]
        if place != found:
            found, changed = place, time.monotonic()
    site.is_picture_there.set()
    return {**found, "surprises": [surprise for surprise in surprises if surprise]}


def run_script(browser: Browser, site: Site, case: dict[str, Any]) -> dict[str, Any]:
    """The same for a case that is a script of the page."""
    browser.open("about:blank")
    wait_for("an empty page", lambda: browser.ask("location.href") == "about:blank")
    site.expect(f'<!doctype html><html><head><meta charset="utf-8"><title>{case["name"]}</title></head><body>{case["html"]}</body></html>')
    browser.open(case["url"].replace(APP, site.origin))
    wait_for("the page", lambda: browser.ask("document.readyState == 'complete' && location.href != 'about:blank'"))
    keep = "value => { window.found = {returns: value}; }, error => { window.found = {returns: String(error)}; }"
    browser.evaluate(f"void (async () => {{\n{case['script']}\n}})().then({keep})")
    found = wait_for("the end of the script", lambda: browser.ask("window.found ?? null"))
    return json.loads(json.dumps(found).replace(site.origin, APP)) | {"surprises": []}


def differences(case: dict[str, Any], found: dict[str, Any]) -> list[str]:
    lines = list(found["surprises"])
    for key in case:
        if key in found and found[key] != case[key]:
            lines.append(f"{key}: {json.dumps(found[key], ensure_ascii=False)}")
            lines.append(f"{' ' * len(key)}  {json.dumps(case[key], ensure_ascii=False)} in the case")
    return lines


# ---------------------------------------------------------------------------
# Leaving a page, and files
# ---------------------------------------------------------------------------

SOON = 3  # Seconds after which nothing more comes. Only a case that expects nothing gives up so early.

# Tells the server that it hears the event, because nobody can ask a page that is about to go.
LISTENING_PAGE = """<!doctype html><title>A page</title><script>
  window.kit = {inputs: 0};
  addEventListener("beforeunload", () => { navigator.sendBeacon("/heard"); }, true);
  addEventListener("mouseup", () => { kit.inputs += 1; }, true);
</script><button id="button" style="position: absolute; left: 10px; top: 10px; width: 80px; height: 30px">OK</button>"""


def wait_for_page(browser: Browser, path: str) -> None:
    is_there = f"document.readyState == 'complete' && location.pathname == {json.dumps(path)} && window.kit != undefined"
    wait_for("the page", lambda: try_to_ask(browser, is_there))


def try_to_ask(browser: Browser, expression: str) -> Any:
    try:
        return browser.ask(expression)
    except BrowserError:
        return None  # The page has just gone.


def later(script: str) -> str:
    """The page does it a moment later, because nothing here can wait for a script that waits for the user."""
    return f"void setTimeout(() => {{ {script} }})"


def leave(browser: Browser, site: Site, case: dict[str, Any]) -> dict[str, Any]:
    """Whether the page hears `beforeunload`, and whether the user is asked."""
    browser.new_page()
    site.expect(None)
    site.pages = {path: Response(f"{LISTENING_PAGE}{case['html']}".encode()) for path in ("/start", "/page")}
    browser.open(f"{site.origin}/start")
    wait_for_page(browser, "/start")
    if case["is_touched"] == "the_page_before":
        browser.click(20, 20, True)
    browser.evaluate(later("location.href = '/page'"))
    wait_for_page(browser, "/page")
    if case["is_touched"] is True:
        browser.click(20, 20, True)
        wait_for("the click", lambda: browser.ask("kit.inputs > 0"))
    if case["listener"] is not None:
        browser.evaluate(f"void (window.onbeforeunload = event => {{ {case['listener']} }})")
    if case["answer"]:
        site.pages["/next"] = response_of(case["answer"])
    site.requests.clear()
    site.has_heard.clear()
    site.is_answering.clear()
    browser.news()
    if "user" in case:
        browser.do(case["user"])
    else:
        browser.evaluate(later(case["script"]))

    def what_happens() -> str | None:
        if any(what == "asks" for what, _ in browser.news()):
            return "asks"
        return "requests" if site.requests else None

    patience = SOON if case["the_page_hears_it"] == "no" else PATIENCE - 1
    end = time.monotonic() + patience
    found = wait_for("something", lambda: what_happens() or ("nothing" if time.monotonic() > end else None))
    is_asked, has_request = found == "asks", bool(site.requests)
    # The server has not answered yet, so the page does not know what comes.
    has_heard = is_asked or site.has_heard.wait(patience)
    if is_asked:
        browser.answer(False)
    site.is_answering.set()
    if not has_heard:
        when = "no"
    elif is_asked and has_request:
        when = "after_the_request"
    else:
        when = "without_a_request" if case["what_happens"] in ("the_user_closes_the_window", "another_app") else "before_the_request"
    return {"the_page_hears_it": when, "the_user_is_asked": is_asked}


# Notes what the page hears of a step. The page after this one can still read it.
STEP_RECORDER = """
sessionStorage.heard ??= "[]";
const kit_link = document.createElement("a");
for (const name of ["popstate", "hashchange"]) {
  addEventListener(name, () => { sessionStorage.heard = JSON.stringify([...JSON.parse(sessionStorage.heard), name]); });
}
"""
STEP_RESULT = """document.readyState != "complete" ? null
  : {url: location.href, heard: JSON.parse(sessionStorage.heard), scrolled_to: Math.round(scrollY),
     focus: document.activeElement.id || null, target: document.querySelector(":target")?.id ?? null}"""
# A browser gives the focus to an element with `autofocus` only when the page is there, and then it scrolls to it. If the first step came
# before that, the browser would undo it.
HAS_BEGUN = "document.readyState == 'complete' && (!document.querySelector('[autofocus]') || window.kit_has_shown_focus == true)"
SHOWS_FOCUS = "(box => box.top >= 0 && box.bottom <= innerHeight)(document.activeElement.getBoundingClientRect())"


def take_steps(browser: Browser, site: Site, scenario: dict[str, Any]) -> list[str]:
    """What the page hears of each step, and what is on the screen then."""
    browser.new_page()
    site.expect(None)
    after_the_scroll = browser.after_the_scroll_to_the_focus.format("() => { window.kit_has_shown_focus = true; }")
    scripts = f"{STEP_RECORDER}addEventListener('focusin', () => {{ {after_the_scroll}; }}, true);"

    def page(html: str) -> Response:
        content = f"<!doctype html><title>A page</title><style>body {{ margin: 0 }}</style><script>{scripts}</script>{html}"
        # The browser may keep the page, but it has to ask for a new one.
        return Response(content.encode(), {"Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-cache"})

    site.any_other = page(scenario["html"])
    for step in scenario["steps"]:
        path = step.get("url", "").removeprefix(APP).partition("#")[0]
        if path.startswith("/other"):
            site.pages[path] = page(scenario["other"]["html"])
    browser.open(scenario["url"].replace(APP, site.origin))
    wait_for("the page and its focus", lambda: try_to_ask(browser, HAS_BEGUN))
    lines, url = [], scenario["url"]
    for number, step in enumerate(scenario["steps"], 1):
        browser.evaluate("void (sessionStorage.heard = '[]')")
        action = step.get("user") or step.get("app") or step["script"]
        address, value = json.dumps(step.get("url", "").replace(APP, site.origin)), json.dumps(step.get("value"))
        if action == "reloads":
            time.sleep(1)  # WebKit notes the position of the page only after a moment.
            browser.do(action)
        else:
            browser.evaluate(later({
                "scrolls": f"scrollTo(0, {step.get('to')})",
                "follows_a_link": f"document.body.append(kit_link); kit_link.href = {address}; kit_link.click(); kit_link.remove()",
                "goes_back": f"history.go({-step.get('by', 0)})",
                "goes_through_the_history": f"history.go({step.get('by')})",
                "history.pushState": f"history.pushState(null, '', {address})",
                "history.scrollRestoration": f"history.scrollRestoration = {value}",
                "location.hash": f"location.hash = {value}",
                "location.replace": f"location.replace({address})",
            }[action]))  # fmt: skip
        for entry in step["expected"]:
            url = entry.get("client_gets", {}).get("url", url)
        heard = [entry["page_hears"] for entry in step["expected"] if entry.get("page_hears") in ("popstate", "hashchange")]
        expected = {"url": url.replace(APP, site.origin), "heard": heard, **{key: step[key] for key in ("scrolled_to", "focus", "target")}}
        found = settled(browser, expected)
        if found != expected:
            lines.append(f"step {number}: {json.dumps(found)}")
            lines.append(f"{' ' * len(str(number))}       {json.dumps(expected)} in the case")
            break
    return lines


def settled(browser: Browser, expected: dict[str, Any]) -> Any:
    """What the page says once nothing changes any more. What a browser does wrong can still change for a while."""
    last, since, end = None, time.monotonic(), time.monotonic() + SOON
    while time.monotonic() < end:
        found = try_to_ask(browser, STEP_RESULT)
        if found and expected["scrolled_to"] is None and try_to_ask(browser, SHOWS_FOCUS):
            found["scrolled_to"] = None
        if found != last:
            last, since = found, time.monotonic()
        elif found == expected and time.monotonic() - since > 0.2:
            break
        time.sleep(0.02)
    return last


# What the user can tap on in a case about loading. Everything has its place, because Chrome answers to no question while it loads.
LOADING_PAGE = "".join(
    f'<div style="position: absolute; left: 10px; top: {10 + 40 * row}px">{element}</div>'
    for row, element in enumerate((
        '<a href="/slow">slow</a>', '<a href="/fast">fast</a>', '<a href="/nothing">nothing</a>', '<a href="/file">file</a>',
        '<a href="#there" id="there">place</a>', '<a href="/fast" target="_blank">window</a>', '<a href="x-fyre-nobody:hello">other app</a>',
        '<form id="form" action="/slow" method="post"><button>send</button></form>',
    ))
)  # fmt: skip
ROWS = ("slow", "fast", "nothing", "file", "place", "window", "other app", "send")
ASKS_THE_SERVER = """void setInterval(() => fetch("/goes_on").then(answer => {
  if (answer.status == 204 || window.has_run) return;
  window.has_run = true;
  %s;
  navigator.sendBeacon("/has_run");
}, () => {}), 50)"""


def show_the_last(browser: Browser, site: Site, case: dict[str, Any]) -> str:
    """The address that a browser shows if something else comes while `/slow` loads."""
    browser.new_page()
    site.expect(None)
    site.any_other = Response(f"{LISTENING_PAGE}{LOADING_PAGE}".encode())
    site.pages["/nothing"] = Response(b"", status=204)
    site.pages["/file"] = Response(b"%PDF-1.7", {"Content-Type": "application/pdf", "Content-Disposition": "attachment"})
    browser.open(f"{site.origin}/start")
    wait_for_page(browser, "/start")
    if case["before"]:
        browser.evaluate(f"void ({case['before']['script']})")
    site.slow_path = "/slow"
    site.requests.clear()
    site.is_answering.clear()
    waits_for_the_server = "script" in case["then"] and not browser.runs_scripts_while_it_loads
    if waits_for_the_server:
        # Nobody can ask Chrome to run a script while it loads. So the page asks the server when it can go on. It asks again and again,
        # because Firefox drops what still loads as soon as a link is clicked.
        browser.evaluate(ASKS_THE_SERVER % case["then"]["script"])

    def take(action: dict[str, Any]) -> None:
        if "user" in action:
            browser.click(20, 20 + 40 * ROWS.index(action["id"]), True)
        elif action.get("browser") == "opens":
            browser.begin_to_open(f"{site.origin}/slow")
        elif "browser" in action:
            browser.do(action["browser"])
        else:
            browser.evaluate(later(action["script"]))

    take(case["first"])
    plans_nothing = "window.stop()" in case["first"].get("script", "")
    if plans_nothing:
        time.sleep(1)
    else:
        wait_for("the first request", lambda: any(request["path"] == "/slow" for request in site.requests))
    if waits_for_the_server:
        site.goes_on.set()
        site.has_run.wait(PATIENCE - 1)
    else:
        take(case["then"])
    time.sleep(0.5)
    site.is_answering.set()
    where = "document.readyState == 'complete' ? location.pathname : null"
    # Only a case in which nothing comes gives up so early.
    patience = SOON if case["shows"] == "/start" or browser.name in case["differs_in"] else PATIENCE
    last, since, end = None, time.monotonic(), time.monotonic() + patience
    while time.monotonic() < end:
        found = try_to_ask(browser, where)
        if found != last:
            last, since = found, time.monotonic()
        elif found == case["shows"] != "/start" and time.monotonic() - since > 0.3:
            break
        time.sleep(0.02)
    return last or "nothing"


def begin_transition(browser: Browser, site: Site, case: dict[str, Any]) -> list[str]:
    """What a page hears of its view transition, and where it is then."""
    browser.new_page()
    site.expect(None)
    page = f"{LISTENING_PAGE}<script>{case['page_script']}</script>"
    site.any_other = Response(page.encode(), {"Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-cache"})
    browser.open(f"{site.origin}/start")
    wait_for_page(browser, "/start")
    browser.evaluate(later(case["script"]))
    # Nobody sees the page in the window of WebKit.
    is_hidden = browser.ask("document.hidden")
    expected = [line for line in case["heard"] if not is_hidden or not line.endswith(("ready", "finished"))]
    last, since, end = None, time.monotonic(), time.monotonic() + PATIENCE
    while time.monotonic() < end:
        found = try_to_ask(browser, "[location.pathname + location.hash, JSON.parse(sessionStorage.heard ?? '[]')]")
        if found != last:
            last, since = found, time.monotonic()
        # Something else can still come.
        elif time.monotonic() - since > (0.5 if found and found[0] == case["shows"] and set(expected) <= set(found[1]) else SOON):
            break
        time.sleep(0.02)
    shows, heard = last or ("nothing", [])
    heard = [line for line in heard if line in expected]
    lines = [] if shows == case["shows"] else [f"shows {shows}, and {case['shows']} in the case"]
    return lines if heard == expected else [*lines, f"heard {heard}, and {expected} in the case"]


def response_of(answer: dict[str, Any]) -> Response:
    body = bytes.fromhex(answer["body_hex"]) if "body_hex" in answer else answer["body"].encode()
    return Response(body, answer["headers"], answer["status"])


def follow_link(browser: Browser, site: Site, url: str, response: Response, patience: float) -> tuple[str, str]:
    """What a browser does with an answer: `shows_it`, `saves_it` with a name, or `changes_nothing` as long as we wait."""
    browser.new_page()
    site.expect(None)
    site.pages["/start"] = Response(LISTENING_PAGE.encode())
    browser.open(f"{site.origin}/start")
    wait_for_page(browser, "/start")
    browser.click(20, 20, True)
    path = url.removeprefix(APP)
    site.pages[path.split("#")[0]] = response
    site.requests.clear()
    browser.news()
    browser.evaluate(later(f"location.href = {json.dumps(site.origin + path)}"))

    def what_happens() -> tuple[str, str] | None:
        for what, name in browser.news():
            if what == "saves":
                return "saves_it", name
        if not site.requests:
            return None
        found = try_to_ask(browser, "[document.readyState, location.href]")
        if found and found[0] == "complete" and not found[1].endswith("/start"):
            return ("shows_it" if found[1].startswith("http") else "shows_an_error"), ""
        return None

    end = time.monotonic() + patience
    return wait_for("something", lambda: what_happens() or (("changes_nothing", "") if time.monotonic() > end else None))


# An image that every browser can read. None of them has to play a video.
IMAGE = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==")
SHOWS_A_FILE = """void (() => {
  const [kind, url] = %s;
  window.kit = {result: null};
  const [loads, fails] = [true, false].map(result => () => { kit.result ??= [result]; });
  if (kind == "font") return new FontFace("Font", `url("${url}")`).load().then(loads, fails);
  const element = document.createElement({image: "img", video: "video"}[kind]);
  Object.assign(element, {onload: loads, onerror: fails, src: url});
  document.body.append(element);
})()"""


@contextlib.contextmanager
def shown_page(browser: Browser, app: Site, scenario: dict[str, Any]) -> Iterator[tuple[dict[str, Site], Callable[[str], str]]]:
    """Shows the page of a scenario. Returns the websites, and a function that writes their addresses as they are in this test."""
    sites = {name: Site() for name in ("cdn", "other")} | {"app": app}

    def here(text: str) -> str:
        """Each website has a port of its own. If the scenario names a port, only that counts."""

        def address(found: re.Match[str]) -> str:
            return (found[1] and "http:" or "") + "//127.0.0.1" + (found[3] or f":{sites[found[2]].server.server_port}")

        return re.sub(r"(https:)?//(app|cdn|other)\.example(:\d+|:\*)?", address, text)

    try:
        app.expect(None)
        headers = {"Content-Type": "text/html"}
        for name, value in scenario["headers"]:
            headers[name] = ", ".join(filter(None, (headers.get(name), here(value))))
        app.pages["/start"] = Response(b"<!doctype html><title>A page</title>", headers)
        browser.new_page()
        browser.open(f"{app.origin}/start")
        wait_for("the page", lambda: try_to_ask(browser, "document.readyState == 'complete' && location.pathname == '/start'"))
        for site in sites.values():
            site.requests.clear()
        yield sites, here
    finally:
        for name in ("cdn", "other"):
            sites[name].close()


def website_and_path(url: str) -> tuple[str, str]:
    return re.fullmatch(r"https://(\w+)\.example(/.*)", url).groups()


def show_a_file(browser: Browser, app: Site, scenario: dict[str, Any], fonts: dict[str, str]) -> list[str]:
    """What is different from the scenario: which websites get a request, for which page, and whether the file loads."""
    (step,) = scenario["steps"]
    with shown_page(browser, app, scenario) as (sites, here):

        def answers_with(answer: dict[str, Any]) -> Response:
            is_image = answer["headers"].get("Content-Type") == "image/png"
            body = IMAGE if is_image else base64.b64decode(fonts[answer["font"]]) if "font" in answer else answer["body"].encode()
            return Response(body, {name: here(value) for name, value in answer["headers"].items()}, answer["status"])

        wanted = [line["server_gets"] for line in step["expected"] if "server_gets" in line]
        for request, answer in zip(wanted, step["answers"]):
            name, path = website_and_path(request["url"])
            sites[name].pages[path] = answers_with(answer)
        url = f"data:image/png;base64,{base64.b64encode(IMAGE).decode()}" if step["url"].startswith("data:image/") else here(step["url"])
        browser.evaluate(SHOWS_A_FILE % json.dumps([step["kind"], url]))
        (loads,) = wait_for("the file", lambda: try_to_ask(browser, "kit.result"))
        time.sleep(0.2)

        def what(request: dict[str, Any], name: str) -> str:
            """A browser can ask for the parts of a video, and for them more than once."""
            origin = request["headers"].get("Origin", "").replace(app.origin, APP)
            return name + request["path"] + (f" for {origin}" if origin else "")

        found = {what(request, name) for name, site in sites.items() for request in site.requests}
        expected = {
            re.sub(r"https://(\w+)\.example", r"\1", request["url"]) + (f" for {request['origin']}" if "origin" in request else "")
            for request in wanted
        }
        lines = [] if found == expected else [f"asks {sorted(found)}, and {sorted(expected)} in the case"]
        parts = [line["client_gets"].get("part") for line in step["expected"] if "client_gets" in line]
        is_loaded = 1 in parts and parts[-1] == 2
        if step["kind"] != "video" and loads != is_loaded:
            lines.append("loads it, but not in the case" if loads else "does not load it, but in the case it does")
        return lines


SHOWS_A_WEBSITE = """void (() => {
  window.kit = {result: null};
  addEventListener("securitypolicyviolation", () => { kit.result = false; });
  addEventListener("message", () => { kit.result = true; });
  document.body.append(Object.assign(document.createElement("iframe"), {src: %s}));
})()"""


def show_a_website(browser: Browser, app: Site, scenario: dict[str, Any]) -> list[str]:
    """Whether a page can show a website in an `<iframe>`. If not, its server must not get a request."""
    (step,) = scenario["steps"]
    with shown_page(browser, app, scenario) as (sites, here):
        name, path = website_and_path(urljoin("https://app.example", step["url"]))
        sites[name].any_other = Response(b"<!doctype html><script>parent.postMessage('I am here', '*')</script>")
        browser.evaluate(SHOWS_A_WEBSITE % json.dumps(sites[name].origin + path))
        # With `sandbox`, the website cannot run a script if the policy does not allow it. The cases do.
        loads = wait_for("the website", lambda: try_to_ask(browser, "kit.result === null ? null : [kit.result]"))[0]
        time.sleep(0.2)
        has_request = any(site.requests for site in sites.values())
        if loads != has_request:
            return ["asks the server, although it does not show the website"]
        if loads == (step["web_frame"] is not None):
            return []
        return ["loads it, but not in the case" if loads else "does not load it, but in the case it does"]


PLAYS_STREAMS = """void (() => {
  window.kit = {forbidden: []};
  addEventListener("securitypolicyviolation", event => kit.forbidden.push(event.blockedURI), true);
  kit.play = url => {
    const video = Object.assign(document.createElement("video"), {muted: true, src: url});
    document.body.append(video);
    video.play().catch(() => {});
  };
})()"""
PLAYLIST = "application/vnd.apple.mpegurl"


def stream_of(*parts: str, key: str = "") -> str:
    lines = [f'#EXT-X-KEY:METHOD=AES-128,URI="{key}"'] if key else []
    return "\n".join(["#EXTM3U", "#EXT-X-TARGETDURATION:4", *lines, *(f"#EXTINF:4,\n{part}" for part in parts), "#EXT-X-ENDLIST", ""])


def stream_with(address: str, next_part: str) -> str:
    """A stream with a `data:` address: a part, a key or another playlist. Nobody gets a request for it. But the player only asks for
    `next_part` if it has got over it."""
    if address.startswith("data:application/octet-stream"):
        return stream_of(next_part, key=address)
    if address.startswith(f"data:{PLAYLIST}"):
        inner = base64.b64encode(stream_of(next_part).encode()).decode()
        return f"#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=9000\ndata:{PLAYLIST};base64,{inner}\n"
    return stream_of(address, next_part)


def play_a_stream(browser: Browser, app: Site, scenario: dict[str, Any]) -> list[str]:
    """Which parts of a stream the player of a browser loads. Each one has a playlist of its own, because a player can stop at the first
    problem. None of them has to be a film."""
    (step,) = scenario["steps"]
    with shown_page(browser, app, scenario) as (sites, here):
        if not browser.ask(f"document.createElement('video').canPlayType('{PLAYLIST}')"):
            return ["plays no streams"]
        browser.evaluate(PLAYS_STREAMS)
        lines = []
        for number, (part, is_allowed) in enumerate(zip(step["urls"], step["allowed"])):
            name, path = website_and_path(f"{step['base']}?{number}")
            is_data, next_part = part.startswith("data:"), f"{app.origin}/next/{number}.ts"
            playlist = stream_with(part, next_part) if is_data else stream_of(here(part))
            sites[name].pages[path] = Response(playlist.encode(), {"Content-Type": PLAYLIST, "Access-Control-Allow-Origin": "*"})
            wanted = next_part if is_data else here(urljoin(step["base"], part))

            def what_happens() -> str | None:
                asked = {site.origin + request["path"] for site in sites.values() for request in site.requests}
                is_forbidden = ("data" if is_data else wanted) in browser.ask("kit.forbidden")
                return "refuses" if is_forbidden else "loads" if wanted in asked else None

            browser.evaluate(f"kit.play({json.dumps(sites[name].origin + path)})")
            found = wait_for(part, what_happens)
            if is_data:
                # The player can ask for the next part before it says that something is forbidden.
                time.sleep(0.5)
                found = what_happens()
            if found != ("loads" if is_allowed else "refuses"):
                lines.append(f"{found} {part}")
        return lines


def show_styles(browser: Browser, app: Site, case: dict[str, Any]) -> list[str]:
    """Which styles of a page count"""
    cdn = Site()
    try:
        app.expect(None)

        def here(text: str) -> str:
            return text.replace(APP, app.origin).replace("https://cdn.example", cdn.origin)

        def with_hash(html: str) -> list[list[str]]:
            """The addresses in a `<style>` are others here, so its hash is another one, too."""
            old, new = (re.search(r"<style.*?>(.*?)</style>", text)[1] for text in (html, here(html)))
            digests = [f"'sha256-{base64.b64encode(hashlib.sha256(text.encode()).digest()).decode()}'" for text in (old, new)]
            return [[name, here(value.replace(*digests))] for name, value in case["html_headers"]]

        headers = {"Content-Type": "text/html"}
        for name, value in with_hash(case["html"]):
            headers[name] = ", ".join(filter(None, (headers.get(name), value)))
        app.pages["/news"] = Response(here(case["html"]).encode(), headers)
        for site, name in ((app, "own"), (cdn, "linked"), (cdn, "imported")):
            site.pages[f"/{name}.css"] = Response(f"p {{ --{name}: 1; }}".encode(), {"Content-Type": "text/css"})
        browser.new_page()
        browser.open(f"{app.origin}/news")
        wait_for("the page", lambda: try_to_ask(browser, "document.readyState == 'complete' && location.pathname == '/news'"))
        names = ["own", "linked", "imported", "written", "attribute"]
        found = browser.ask(f"{json.dumps(names)}.filter(name => getComputedStyle(document.getElementById('text')).getPropertyValue('--' + name).trim() == '1')")
        return [] if found == case["in_a_browser"] else [f"these count: {found}, and {case['in_a_browser']} in the case"]
    finally:
        cdn.close()


def show_an_address(browser: Browser, app: Site, case: dict[str, Any], url: str) -> list[str]:
    """Where the address of the background leads"""
    cdn = Site()
    try:
        app.expect(None)
        websites = {APP: app.origin, "https://cdn.example": cdn.origin}

        def here(text: str) -> str:
            for name, origin in websites.items():
                text = text.replace(name, origin).replace(name.removeprefix("https:"), origin.removeprefix("http:"))
            return text

        for address, rules in case["css"].items():
            name = APP if address.startswith(APP) else "https://cdn.example"
            site = app if name == APP else cdn
            site.pages[address.removeprefix(name)] = Response(here(rules).encode(), {"Content-Type": "text/css"})
        app.pages[url.removeprefix(APP)] = Response(here(case["html"]).encode())
        browser.new_page()
        browser.open(here(url))
        is_there = f"document.readyState == 'complete' && location.href == {json.dumps(here(url))}"
        wait_for("the page", lambda: try_to_ask(browser, is_there))
        background = browser.ask("getComputedStyle(document.getElementById('text')).backgroundImage")
        address = re.search(r'url\("(.*?)"\)', background)
        found, expected = address[1] if address else background, here(case["expected"]["leads_to"])
        return [] if found == expected else [f"leads to {found}, and to {expected} in the case"]
    finally:
        cdn.close()


class Case(NamedTuple):
    name: str
    standard: str
    differs_in: dict[str, str]
    differences: Callable[[Browser, Site], list[str]]
    opens_a_window: bool = False
    only_in: str | None = None
    # Whether the text in `differs_in` stands for all of these differences
    explains: Callable[[str, list[str]], bool] = lambda text, lines: True


def form_case(case: dict[str, Any]) -> Case:
    play = run_with_answers if "answers" in case else run_script if "script" in case else run
    return Case(
        case["name"], case["standard"], case["differs_in"], lambda *place: differences(case, play(*place, case)), "opens" in case
    )


def leaving_case(case: dict[str, Any]) -> Case:
    def compare_with(browser: Browser, site: Site) -> list[str]:
        found = leave(browser, site, case)
        return [f"{key}: {found[key]}, and {case[key]} in the case" for key in found if found[key] != case[key]]

    return Case(case["id"], "7.4.2.4", case["differs_in"], compare_with)


def step_case(scenario: dict[str, Any]) -> Case:
    return Case(scenario["id"], "7.4.6", scenario["differs_in"], lambda *place: take_steps(*place, scenario))


def loading_case(case: dict[str, Any]) -> Case:
    def compare_with(browser: Browser, site: Site) -> list[str]:
        found = show_the_last(browser, site, case)
        return [] if found == case["shows"] else [f"shows {found}, and {case['shows']} in the case"]

    return Case(case["id"], "7.4.2.2", case["differs_in"], compare_with)


def transition_case(case: dict[str, Any]) -> Case:
    return Case(case["id"], "CSS View Transitions, Level 2", {}, lambda *place: begin_transition(*place, case))


def ask_debug_server(browser: Chrome, case: dict[str, Any]) -> list[str]:
    """Sends a request to the server that this program also uses."""
    path = "/json/list"
    # In the cases, the server always has the same port.
    headers = {name: value.replace(":9222", f":{browser.port}") for name, value in case["headers"].items()}
    if case["opens_a_web_socket"]:
        path = f"/devtools/page/{browser.target}"
        key = {"Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==", "Sec-WebSocket-Version": "13"}
        headers = {**headers, "Upgrade": "websocket", "Connection": "Upgrade", **key}
    lines = [f"GET {path} HTTP/1.1", *(f"{name}: {value}" for name, value in headers.items()), "", ""]
    with socket.create_connection(("127.0.0.1", browser.port), timeout=PATIENCE) as connection:
        connection.sendall("\r\n".join(lines).encode())
        answer = connection.makefile("rb")
        status = int(answer.readline().split()[1])
        allowed = http.client.parse_headers(answer)["Access-Control-Allow-Origin"]
    found = [] if status == case["status"] else [f"status {status}, and {case['status']} in the case"]
    return found if allowed is None else [*found, f"it allows {allowed} to read the answer"]


def debug_case(case: dict[str, Any]) -> Case:
    return Case(case["id"], "DevTools protocol", case["differs_in"], lambda browser, _: ask_debug_server(browser, case), only_in="Chrome")


def answer_case(case: dict[str, Any]) -> Case:
    def compare_with(browser: Browser, site: Site) -> list[str]:
        expects_nothing = case["in_a_browser"] == "changes_nothing" or browser.name in case["differs_in"]
        found, _ = follow_link(browser, site, case["url"], response_of(case), SOON if expects_nothing else PATIENCE - 1)
        return [] if found == case["in_a_browser"] else [f"{found}, and {case['in_a_browser']} in the case"]

    return Case(case["id"], "7.4.5", case["differs_in"], compare_with)


def name_case(case: dict[str, Any]) -> Case:
    def compare_with(browser: Browser, site: Site) -> list[str]:
        headers = {"Content-Type": case["type"]}
        if case["content_disposition"]:
            headers["Content-Disposition"] = case["content_disposition"]
        found, name = follow_link(browser, site, case["url"], Response(b"a,b", headers), PATIENCE - 1)
        name = unicodedata.normalize("NFC", name)  # macOS writes an `ü` as two characters.
        expected = case["differs_in"].get(browser.name, case["in_a_browser"])
        return [] if (found, name) == ("saves_it", expected) else [f"{found} {name!r}, and {expected!r} in the case"]

    return Case(case["id"], "4.6.6", {}, compare_with)


def resource_case(scenario: dict[str, Any], fonts: dict[str, str]) -> Case:
    def run(*place: Any) -> list[str]:
        match scenario["steps"][0]["client"]:
            case "asks":
                return play_a_stream(*place, scenario)
            case "shows":
                return show_a_website(*place, scenario)
        return show_a_file(*place, scenario, fonts)

    def explains(text: str, lines: list[str]) -> bool:
        """The text has the word with which each line begins: `asks` for other requests, `loads` for a file that only loads here, and
        `plays` for streams."""
        return {word for word in ("asks", "loads", "plays") if word in text.split()} == {line.split()[0] for line in lines}

    return Case(scenario["id"], "Fetch, CSP", scenario["differs_in"], run, explains=explains)


def policy_case(case: dict[str, Any]) -> Case:
    return Case(case["id"], "CSP", {}, lambda *place: show_styles(*place, case))


def address_case(case: dict[str, Any], url: str) -> Case:
    return Case(case["id"], "CSS Values 4", {}, lambda *place: show_an_address(*place, case, url))


def load_cases(suite: str) -> list[Case]:
    if suite == "forms":
        documents = [json.loads(path.read_text(encoding="utf-8")) for path in sorted((FIXTURES / "forms").glob("*.json"))]
        return [form_case(case) for document in documents for case in document["cases"] if case["html"] is not None]
    folder = {"resources": "resources", "policies": "vss", "addresses": "vss", "debug_server": "security"}.get(suite, "navigation")
    document = json.loads((FIXTURES / folder / f"{suite}.json").read_text(encoding="utf-8"))
    if suite == "resources":
        return [resource_case(scenario, document["fonts"]) for scenario in document["scenarios"] if scenario["in_a_browser"]]
    if suite == "policies":
        return [policy_case(case) for case in document["cases"]]
    if suite == "addresses":
        return [address_case(case, document["url"]) for case in document["cases"] if case["html"] is not None]
    if suite == "debug_server":
        return [debug_case(case) for case in document["request_cases"] if case["server"] == "devtools"]
    if suite == "leaving":
        return [leaving_case(case) for case in document["browser_cases"]]
    if suite == "loading":
        return [loading_case(case) for case in document["browser_cases"]]
    if suite == "view_transitions":
        return [transition_case({**case, "page_script": document["browser_script"]}) for case in document["browser_cases"]]
    if suite == "within_a_page":
        return [step_case(scenario) for scenario in document["scenarios"] if not any("client" in step for step in scenario["steps"])]
    answers = [answer_case(case) for case in document["answer_cases"] if case["in_a_browser"] is not None]
    return answers + [name_case(case) for case in document["name_cases"] if case["in_a_browser"] is not None]


def compare(kind: type[Browser], cases: list[Case]) -> bool:
    """Runs all cases in one browser and prints what it does. True if it does nothing that the cases do not say."""
    cases = [case for case in cases if case.only_in in (None, kind.name) and (kind.opens_windows or not case.opens_a_window)]
    if not cases:
        print(f"{kind.name}: none of these cases is for it")
        return True
    folder = Path(tempfile.mkdtemp(prefix="fyre-tck-browser-"))
    site, browser = Site(), kind(folder)
    known: list[str] = []
    problems: list[str] = []
    try:
        browser.launch()
        began = time.monotonic()
        for case in cases:
            try:
                lines = case.differences(browser, site)
            except BrowserError as error:
                lines = [str(error)]
            except OSError as error:
                raise SystemExit(f"{browser.name} no longer answers since {case.name}: {error}") from error
            is_known = browser.name in case.differs_in
            if lines and is_known and case.explains(case.differs_in[browser.name], lines):
                known.append(f"  {case.name}: {case.differs_in[browser.name]}")
            elif lines:
                problems.append("\n".join([f"  {case.name} ({case.standard})", *(f"      {line}" for line in lines)]))
            elif is_known and not case.differs_in[browser.name].startswith("Sometimes"):
                problems.append(f"  {case.name}: the case says that it is different here, but it is not")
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
    parser = argparse.ArgumentParser(description="Compares cases of the kit with real browsers")
    parser.add_argument("--suite", action="append", choices=SUITES, help="Only this one. Can be there several times")
    parser.add_argument("--browser", action="append", choices=BROWSERS, help="Only this one. Can be there several times")
    parser.add_argument("--case", default="", metavar="TEXT", help="Only the cases with this text in their name")
    args = parser.parse_args()

    cases = [case for suite in args.suite or SUITES for case in load_cases(suite) if args.case in case.name]

    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))  # Ends the browser, too.
    os.nice(10)
    results = [compare(BROWSERS[name], cases) for name in args.browser or BROWSERS]
    return 0 if all(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
