"""Minimal WebDriver BiDi client (stdlib only) for browser tests against Firefox."""
import base64
import json
import os
import socket
import struct
import subprocess
import time


class Bidi:
    def __init__(self, firefox, profile, port=9333, headless=True):
        args = [firefox, "--remote-debugging-port", str(port), "-no-remote", "-profile", profile, "--window-size=1280,900"]
        if headless:
            args.insert(1, "--headless")
        self.proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(100):
            try:
                self.sock = socket.create_connection(("127.0.0.1", port), timeout=60)
                break
            except OSError:
                time.sleep(0.2)
        else:
            raise RuntimeError("firefox did not open the remote port")
        key = base64.b64encode(os.urandom(16)).decode()
        self.sock.sendall((f"GET /session HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                           f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
        resp = b""
        while b"\r\n\r\n" not in resp:
            resp += self.sock.recv(4096)
        if b" 101 " not in resp.split(b"\r\n")[0]:
            raise RuntimeError(resp.decode(errors="replace"))
        self.buf = resp.split(b"\r\n\r\n", 1)[1]
        self.id = 0
        self.events = []
        self.cmd("session.new", {"capabilities": {"alwaysMatch": {"acceptInsecureCerts": True}}})
        self.cmd("session.subscribe", {"events": ["log.entryAdded"]})
        tree = self.cmd("browsingContext.getTree", {})
        self.ctx = tree["contexts"][0]["context"]

    def _send(self, payload: bytes):
        mask = os.urandom(4)
        n = len(payload)
        hdr = bytes([0x81])
        if n < 126:
            hdr += bytes([0x80 | n])
        elif n < 65536:
            hdr += bytes([0x80 | 126]) + struct.pack(">H", n)
        else:
            hdr += bytes([0x80 | 127]) + struct.pack(">Q", n)
        self.sock.sendall(hdr + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload)))

    def _read(self, n):
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ConnectionError("closed")
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def _recv(self):
        data = b""
        while True:
            b0, b1 = self._read(2)
            n = b1 & 0x7F
            if n == 126:
                n = struct.unpack(">H", self._read(2))[0]
            elif n == 127:
                n = struct.unpack(">Q", self._read(8))[0]
            data += self._read(n)
            if b0 & 0x80:
                return json.loads(data)

    def cmd(self, method, params):
        self.id += 1
        self._send(json.dumps({"id": self.id, "method": method, "params": params}).encode())
        while True:
            msg = self._recv()
            if msg.get("id") == self.id:
                if msg.get("type") == "error":
                    raise RuntimeError(f"{method}: {msg.get('error')}: {msg.get('message')}")
                return msg["result"]
            if msg.get("type") == "event":
                self.events.append(msg)

    def goto(self, url):
        return self.cmd("browsingContext.navigate", {"context": self.ctx, "url": url, "wait": "complete"})

    def js(self, expr, await_promise=True):
        r = self.cmd("script.evaluate", {"expression": expr, "target": {"context": self.ctx}, "awaitPromise": await_promise,
                                          "resultOwnership": "none"})
        if r.get("type") == "exception":
            raise RuntimeError("JS exception: " + json.dumps(r["exceptionDetails"])[:2000])
        return unwrap(r["result"])

    def wait(self, expr, timeout=15):
        end = time.time() + timeout
        while time.time() < end:
            if self.js(expr):
                return
            time.sleep(0.2)
        raise TimeoutError("waiting for " + expr + "\nconsole: " + json.dumps(self.console())[:3000])

    def screenshot(self, path):
        r = self.cmd("browsingContext.captureScreenshot", {"context": self.ctx, "origin": "document"})
        open(path, "wb").write(base64.b64decode(r["data"]))

    def console(self):
        return [e["params"].get("text") for e in self.events if e.get("method") == "log.entryAdded"]

    def close(self):
        try:
            self.cmd("browser.close", {})
        except Exception:
            pass
        self.proc.wait(20)


def unwrap(v):
    t = v.get("type")
    if t in ("string", "number", "boolean"):
        return v.get("value")
    if t in ("undefined", "null"):
        return None
    if t == "array":
        return [unwrap(x) for x in v.get("value", [])]
    if t == "object":
        return {k: unwrap(x) for k, x in v.get("value", [])}
    return v
