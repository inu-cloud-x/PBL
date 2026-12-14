"""Connection-bound allowlist for one experiment-owned HTTP service."""

import http.client
import base64
import hashlib
import ipaddress
import json
import os
import socket
import time
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlsplit

from pbl.protocol import MAX_MESSAGE, read_json, route, send_json, serve
from pbl.stream_protocol import CHUNK_BYTES, MAX_STREAM_BYTES, frame


class Denied(ValueError):
    pass


def normalize_ip(value: str):
    addr = ipaddress.ip_address(value.split("%", 1)[0])
    return addr.ipv4_mapped if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped else addr


def validate_url(url: str, allowed_host: str, allowed_port: int):
    parsed = urlsplit(url)
    try:
        port = parsed.port or (80 if parsed.scheme == "http" else 443)
    except ValueError as exc:
        raise Denied("invalid port") from exc
    if parsed.scheme != "http" or parsed.hostname != allowed_host or port != allowed_port:
        raise Denied("scheme, host or port denied")
    if parsed.username or parsed.password or parsed.fragment:
        raise Denied("URL credentials and fragments denied")
    return parsed


def resolve_and_pin(host: str, port: int, allowed_ips: set[str], resolver=socket.getaddrinfo):
    allowed = {normalize_ip(x) for x in allowed_ips}
    if not allowed:
        raise Denied("empty address allowlist")
    answers = resolver(host, port, type=socket.SOCK_STREAM)
    addresses = {normalize_ip(item[4][0]) for item in answers}
    if not addresses or not addresses.issubset(allowed):
        raise Denied("resolved address not allowed")
    return str(sorted(addresses, key=lambda x: (x.version, int(x)))[0])


class PinnedConnection(http.client.HTTPConnection):
    def __init__(self, host: str, port: int, pinned_ip: str, timeout: float):
        super().__init__(host, port, timeout=timeout)
        self.pinned_ip = pinned_ip

    def connect(self):
        family = socket.AF_INET6 if normalize_ip(self.pinned_ip).version == 6 else socket.AF_INET
        self.sock = socket.socket(family, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect((self.pinned_ip, self.port))
        if normalize_ip(self.sock.getpeername()[0]) != normalize_ip(self.pinned_ip):
            self.sock.close()
            raise Denied("connected peer differs from pinned address")


def open_fetch(request: dict, allowed_host: str, allowed_port: int, allowed_ips: set[str]):
    url = request.get("url", "")
    method = request.get("method")
    if method not in ("GET", "POST") or not isinstance(url, str) or len(url) > 4096:
        raise Denied("method or URL denied")
    timeout = float(request.get("timeout", 30))
    if not 0 < timeout <= 30:
        raise Denied("timeout outside supported range")
    parsed = validate_url(url, allowed_host, allowed_port)
    pinned = resolve_and_pin(allowed_host, allowed_port, allowed_ips)
    path = (parsed.path or "/") + ("?" + parsed.query if parsed.query else "")
    payload = request.get("json")
    if method == "POST":
        body = json.dumps(payload, separators=(",", ":")).encode()
        if len(body) > MAX_MESSAGE:
            raise Denied("request too large")
    else:
        body = None
    conn = PinnedConnection(allowed_host, allowed_port, pinned, timeout=timeout)
    try:
        host_header = f"[{allowed_host}]" if ":" in allowed_host else allowed_host
        conn.request(method, path, body=body, headers={
            "Host": f"{host_header}:{allowed_port}",
            "Content-Type": "application/json",
            "Connection": "close",
        })
        response = conn.getresponse()
        if 300 <= response.status < 400:
            raise Denied("redirect denied")
        return conn, response, timeout
    except BaseException:
        conn.close()
        raise


def fetch(request: dict, allowed_host: str, allowed_port: int, allowed_ips: set[str]):
    conn, response, _ = open_fetch(request, allowed_host, allowed_port, allowed_ips)
    try:
        raw = response.read(MAX_MESSAGE + 1)
        if len(raw) > MAX_MESSAGE:
            raise Denied("response too large")
        return {"status": response.status, "reason": response.reason,
                "body": raw.decode("utf-8")}
    finally:
        conn.close()


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if route(self) == "/health":
            send_json(self, 200, {"pid": os.getpid(), "allowed_host": os.environ.get("ALLOWED_HOST")})
        else:
            send_json(self, 404, {"error": "not found"})

    def do_POST(self):
        requested_route = route(self)
        if requested_route not in ("/fetch", "/fetch-stream"):
            send_json(self, 404, {"error": "not found"})
            return
        try:
            request = read_json(self)
            allowed = (os.environ["ALLOWED_HOST"], int(os.environ["ALLOWED_PORT"]),
                       set(os.environ["ALLOWED_IPS"].split(",")))
            if requested_route == "/fetch-stream":
                conn, response, timeout = open_fetch(request, *allowed)
                self.send_response(200)
                self.send_header("Content-Type", "application/x-ndjson")
                self.send_header("Connection", "close")
                self.end_headers()
                self.close_connection = True
                deadline = time.monotonic() + timeout
                digest = hashlib.sha256()
                total = count = 0
                pending = bytearray()
                try:
                    response_socket = conn.sock or response.fp.raw._sock
                    self.wfile.write(frame({"type": "start", "status": response.status,
                                            "reason": response.reason}))
                    self.wfile.flush()
                    while True:
                        if response.length == 0 or response.fp is None:
                            break
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise Denied("response deadline exceeded")
                        response_socket.settimeout(remaining)
                        raw = response.read1(CHUNK_BYTES)
                        if not raw:
                            break
                        total += len(raw)
                        if total > MAX_STREAM_BYTES:
                            raise Denied("stream response too large")
                        digest.update(raw)
                        pending.extend(raw)
                        while len(pending) >= CHUNK_BYTES:
                            chunk = bytes(pending[:CHUNK_BYTES])
                            del pending[:CHUNK_BYTES]
                            self.wfile.write(frame({"type": "chunk", "index": count,
                                                    "data": base64.b64encode(chunk).decode("ascii")}))
                            self.wfile.flush()
                            count += 1
                    if pending:
                        self.wfile.write(frame({"type": "chunk", "index": count,
                                                "data": base64.b64encode(pending).decode("ascii")}))
                        self.wfile.flush()
                        count += 1
                    self.wfile.write(frame({"type": "end", "chunks": count,
                                            "bytes": total, "sha256": digest.hexdigest()}))
                    self.wfile.flush()
                except (Denied, OSError, TimeoutError, http.client.HTTPException):
                    # A partial body has no authority: the worker requires the
                    # final digest and rejects either this frame or missing end.
                    try:
                        self.wfile.write(frame({"type": "error", "code": "incomplete"}))
                        self.wfile.flush()
                    except OSError:
                        pass
                finally:
                    conn.close()
                return
            result = fetch(request, *allowed)
            send_json(self, 200, result)
        except (Denied, ValueError, KeyError) as exc:
            send_json(self, 403, {"error": str(exc)})
        except (OSError, TimeoutError, http.client.HTTPException) as exc:
            send_json(self, 502, {"error": type(exc).__name__})


if __name__ == "__main__":
    serve(Handler, int(os.environ.get("PORT", "8080")))
