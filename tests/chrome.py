"""Drives the Chrome or Edge that is already on the computer, with real clicks and keys. Standard library only."""
import base64
import json
import os
import shutil
import socket
import struct
import subprocess
import time
import urllib.request
from pathlib import Path


def find() -> str | None:
    """The browser, or None when there isn't one."""
    names = [shutil.which(name) for name in ("chrome", "google-chrome", "chromium", "msedge")]
    names += [f"{os.environ.get(root, '')}/{path}" for root in ("ProgramFiles", "ProgramFiles(x86)", "LocalAppData")
              for path in ("Google/Chrome/Application/chrome.exe", "Microsoft/Edge/Application/msedge.exe")]
    return next((name for name in names if name and Path(name).is_file()), None)


class Chrome:
    """One tab. It talks over the browser's own debugging port, which only this computer can reach."""

    def __init__(self, program: str, folder: Path):
        self.process = subprocess.Popen([program, "--headless=new", "--remote-debugging-port=0", f"--user-data-dir={folder}", "--no-first-run",
                                         "--no-default-browser-check", "about:blank"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        port = self.wait(lambda: (folder / "DevToolsActivePort").exists() and (folder / "DevToolsActivePort").read_text().split("\n")[0])
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/json", timeout=10) as answer:
            path = next(tab for tab in json.load(answer) if tab["type"] == "page")["webSocketDebuggerUrl"].split(port, 1)[1]
        self.socket = socket.create_connection(("127.0.0.1", int(port)), timeout=20)
        key = base64.b64encode(os.urandom(16)).decode()
        self.socket.sendall(f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n".encode())
        self.stream, self.count = self.socket.makefile("rb"), 0
        while self.stream.readline().strip():
            pass

    def wait(self, ready, seconds: float = 10):
        """Ask again until the answer is true. A test that waits for nothing fails here."""
        end = time.monotonic() + seconds
        while not (found := ready()):
            if time.monotonic() > end:
                raise TimeoutError("the page never got there")
            time.sleep(.02)
        return found

    def send(self, method: str, **params) -> dict:
        self.count += 1
        data = json.dumps({"id": self.count, "method": method, "params": params}).encode()
        size = struct.pack("!B", 128 | len(data)) if len(data) < 126 else struct.pack("!BH", 254, len(data)) if len(data) < 65536 else struct.pack("!BQ", 255, len(data))
        self.socket.sendall(b"\x81" + size + bytes(4) + data)          # a mask of zeros leaves the text as it is
        while True:
            text, last = b"", False
            while not last:
                first, length = self.stream.read(2)
                length = struct.unpack("!H", self.stream.read(2))[0] if length == 126 else struct.unpack("!Q", self.stream.read(8))[0] if length == 127 else length
                text, last = text + self.stream.read(length), bool(first & 128)
            answer = json.loads(text)
            if answer.get("id") == self.count:
                if "error" in answer:
                    raise RuntimeError(f"{method}: {answer['error']}")
                return answer["result"]

    def js(self, code: str):
        answer = self.send("Runtime.evaluate", expression=code, awaitPromise=True, returnByValue=True)
        if "exceptionDetails" in answer:
            raise RuntimeError(answer["exceptionDetails"].get("exception", {}).get("description", "script error"))
        return answer["result"].get("value")

    def screen(self, width: int, height: int, phone: bool = False):
        self.send("Emulation.setDeviceMetricsOverride", width=width, height=height, deviceScaleFactor=1, mobile=phone)
        self.send("Emulation.setTouchEmulationEnabled", enabled=phone)
        self.phone = phone

    def open(self, url: str, script: bool = True):
        self.send("Emulation.setEmulatedMedia", features=[{"name": "prefers-reduced-motion", "value": "reduce"}])       # no smooth scrolling to wait for
        self.send("Emulation.setScriptExecutionDisabled", value=not script)
        self.send("Page.navigate", url="about:blank")
        self.send("Page.navigate", url=url)
        self.wait(lambda: self.js("location.href !== 'about:blank' && document.readyState") == "complete")

    def press_at(self, x: float, y: float):
        if self.phone:
            self.send("Input.dispatchTouchEvent", type="touchStart", touchPoints=[{"x": x, "y": y}])
            self.send("Input.dispatchTouchEvent", type="touchEnd", touchPoints=[])
        else:
            for kind in ("mouseMoved", "mousePressed", "mouseReleased"):
                self.send("Input.dispatchMouseEvent", type=kind, x=x, y=y, button="none" if kind == "mouseMoved" else "left", clickCount=int(kind != "mouseMoved"))

    def press(self, css: str):
        """A click or a tap in the middle of the thing, wherever that lands."""
        self.press_at(*self.js(f"""(() => {{ const e = document.querySelector({json.dumps(css)}); e.scrollIntoView({{ block: "center" }});
            const b = e.getBoundingClientRect(); return [b.left + b.width / 2, b.top + b.height / 2]; }})()"""))

    def key(self, name: str):
        code, text = {"Enter": (13, "\r"), "Escape": (27, ""), "Tab": (9, ""), " ": (32, " ")}[name]
        self.send("Input.dispatchKeyEvent", type="keyDown", key=name, code={" ": "Space"}.get(name, name), windowsVirtualKeyCode=code, **({"text": text} if text else {}))
        self.send("Input.dispatchKeyEvent", type="keyUp", key=name, code={" ": "Space"}.get(name, name), windowsVirtualKeyCode=code)

    def close(self):
        try:
            self.send("Browser.close")
            self.process.wait(10)
        except (OSError, ValueError, subprocess.TimeoutExpired):
            self.process.kill()
            self.process.wait(10)
        self.stream.close()
        self.socket.close()
