#!/usr/bin/env python3
"""TrueNAS JSON-RPC proxy.

Holds the TrueNAS API key locally (env), exposes a narrow HTTP API:
  GET  /health
  POST /rpc  {"method": "...", "params": [...]}   (Bearer PROXY_TOKEN)

Only allowlisted methods pass. app.update is restricted to changing
services.*.image inside custom_compose_config, verified against the
current config fetched from TrueNAS before applying.
"""
import base64
import copy
import hmac
import json
import os
import socket
import time
import ssl
import struct
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TRUENAS_HOST = os.environ.get("TRUENAS_HOST", "nas.makimaki.jp")
TRUENAS_USERNAME = os.environ["TRUENAS_USERNAME"]
TRUENAS_API_KEY = os.environ["TRUENAS_API_KEY"]
PROXY_TOKEN = os.environ["PROXY_TOKEN"]
TLS_VERIFY = os.environ.get("TRUENAS_TLS_VERIFY", "1") != "0"
PORT = int(os.environ.get("PORT", "8787"))

ALLOWED_METHODS = {
    "system.info",
    "system.general.config",
    "pool.query",
    "alert.list",
    "app.query",
    "app.config",
    "app.upgrade",
    "app.update",
    "core.get_jobs",
    "update.status",
}


class WSClient:
    def __init__(self, host):
        raw = socket.create_connection((host, 443), timeout=30)
        ctx = ssl.create_default_context()
        if not TLS_VERIFY:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        self.tls = ctx.wrap_socket(raw, server_hostname=host)
        key = base64.b64encode(os.urandom(16)).decode()
        req = (
            "GET /api/current HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            "Upgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        )
        self.tls.sendall(req.encode())
        resp = b""
        while b"\r\n\r\n" not in resp:
            chunk = self.tls.recv(4096)
            if not chunk:
                raise ConnectionError("websocket upgrade failed: empty response")
            resp += chunk
        head, _, rest = resp.partition(b"\r\n\r\n")
        if b" 101 " not in head.split(b"\r\n")[0]:
            raise ConnectionError(f"websocket upgrade failed: {head.splitlines()[0]!r}")
        self.buf = rest
        self.next_id = 1

    def _send(self, payload: bytes):
        mask = os.urandom(4)
        ln = len(payload)
        if ln < 126:
            hdr = struct.pack("!BB", 0x81, 0x80 | ln)
        elif ln < 65536:
            hdr = struct.pack("!BBH", 0x81, 0x80 | 126, ln)
        else:
            hdr = struct.pack("!BBQ", 0x81, 0x80 | 127, ln)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self.tls.sendall(hdr + mask + masked)

    def _recv_exact(self, n):
        while len(self.buf) < n:
            chunk = self.tls.recv(65536)
            if not chunk:
                raise ConnectionError("websocket closed")
            self.buf += chunk
        data, self.buf = self.buf[:n], self.buf[n:]
        return data

    def _recv(self):
        payload = b""
        while True:
            b0, b1 = self._recv_exact(2)
            fin, opcode = b0 & 0x80, b0 & 0x0F
            ln = b1 & 0x7F
            if ln == 126:
                ln = struct.unpack("!H", self._recv_exact(2))[0]
            elif ln == 127:
                ln = struct.unpack("!Q", self._recv_exact(8))[0]
            data = self._recv_exact(ln) if ln else b""
            if opcode == 0x9:  # ping -> pong
                mask = os.urandom(4)
                masked = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
                self.tls.sendall(struct.pack("!BB", 0x8A, 0x80 | len(data)) + mask + masked)
                continue
            if opcode == 0x8:
                raise ConnectionError("websocket closed by server")
            payload += data
            if fin:
                return payload

    def call(self, method, params):
        rid = self.next_id
        self.next_id += 1
        self._send(json.dumps(
            {"jsonrpc": "2.0", "id": rid, "method": method, "params": params}
        ).encode())
        while True:
            msg = json.loads(self._recv())
            if msg.get("id") != rid:
                continue  # notification or unrelated
            if "error" in msg:
                raise RuntimeError(json.dumps(msg["error"], ensure_ascii=False))
            return msg.get("result")

    def close(self):
        try:
            self.tls.close()
        except OSError:
            pass


def truenas_call(method, params):
    ws = WSClient(TRUENAS_HOST)
    try:
        auth = ws.call("auth.login_ex", [{
            "mechanism": "API_KEY_PLAIN",
            "username": TRUENAS_USERNAME,
            "api_key": TRUENAS_API_KEY,
        }])
        if not (isinstance(auth, dict) and auth.get("response_type") == "SUCCESS"):
            raise RuntimeError(f"auth failed: {auth}")
        return ws.call(method, params)
    finally:
        ws.close()


def truenas_logs(app_name, container_id, tail_lines, timeout=20):
    """Bounded tail via the app.container_log_follow event source."""
    ws = WSClient(TRUENAS_HOST)
    try:
        auth = ws.call("auth.login_ex", [{
            "mechanism": "API_KEY_PLAIN",
            "username": TRUENAS_USERNAME,
            "api_key": TRUENAS_API_KEY,
        }])
        if not (isinstance(auth, dict) and auth.get("response_type") == "SUCCESS"):
            raise RuntimeError(f"auth failed: {auth}")
        sub = {"app_name": app_name, "container_id": container_id,
               "tail_lines": tail_lines}
        name = "app.container_log_follow:" + json.dumps(sub)
        ws.call("core.subscribe", [name])
        lines = []
        deadline = time.time() + timeout
        ws.tls.settimeout(3)
        while time.time() < deadline and len(lines) < tail_lines:
            try:
                msg = json.loads(ws._recv())
            except (socket.timeout, TimeoutError):
                if lines:
                    break
                continue
            params = msg.get("params") or {}
            fields = params.get("fields") or {}
            data = fields.get("data")
            if data is not None:
                lines.append({"timestamp": fields.get("timestamp"),
                              "data": data})
        return lines
    finally:
        ws.close()


def check_app_update(params):
    """Allow only services.*.image changes inside custom_compose_config."""
    if len(params) != 2 or not isinstance(params[0], str) or not isinstance(params[1], dict):
        raise ValueError("app.update params must be [app_name, {custom_compose_config}]")
    name, update = params
    if set(update.keys()) != {"custom_compose_config"}:
        raise ValueError("app.update may only set custom_compose_config")
    new_cfg = update["custom_compose_config"]
    current = truenas_call("app.config", [name])
    if not isinstance(current, dict) or "services" not in current:
        raise ValueError("app is not a custom compose app")
    stripped_new = copy.deepcopy(new_cfg)
    stripped_cur = copy.deepcopy(current)
    for cfg in (stripped_new, stripped_cur):
        for svc in (cfg.get("services") or {}).values():
            if isinstance(svc, dict):
                svc.pop("image", None)
    if stripped_new != stripped_cur:
        raise ValueError("app.update may only change services.*.image")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        print(fmt % args, flush=True)

    def _json(self, code, obj):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if urllib.parse.urlparse(self.path).path == "/health":
            self._json(200, {"status": "ok"})
        else:
            self._json(404, {"error": "not found"})

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        if path not in ("/rpc", "/logs"):
            return self._json(404, {"error": "not found"})
        auth = self.headers.get("Authorization", "")
        if not hmac.compare_digest(auth, f"Bearer {PROXY_TOKEN}"):
            return self._json(401, {"error": "unauthorized"})
        try:
            length = int(self.headers.get("Content-Length", "0"))
            req = json.loads(self.rfile.read(length))
            if path == "/logs":
                app_name = req["app_name"]
                container_id = req["container_id"]
                tail = int(req.get("tail_lines", 500))
                if not (1 <= tail <= 2000):
                    return self._json(400, {"error": "tail_lines 1..2000"})
                lines = truenas_logs(app_name, container_id, tail)
                return self._json(200, {"lines": lines})
            method, params = req["method"], req.get("params", [])
            if method not in ALLOWED_METHODS:
                return self._json(403, {"error": f"method not allowed: {method}"})
            if not isinstance(params, list):
                return self._json(400, {"error": "params must be a list"})
            if method == "app.update":
                check_app_update(params)
            result = truenas_call(method, params)
            self._json(200, {"result": result})
        except ValueError as e:
            self._json(400, {"error": str(e)})
        except Exception as e:
            self._json(502, {"error": str(e)})


if __name__ == "__main__":
    print(f"truenas-proxy listening on :{PORT}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
