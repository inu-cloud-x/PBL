import json
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlsplit

MAX_MESSAGE = 16 * 1024


def read_json(handler: BaseHTTPRequestHandler):
    size = int(handler.headers.get("Content-Length", "0"))
    if size < 1 or size > MAX_MESSAGE:
        raise ValueError("invalid request size")
    return json.loads(handler.rfile.read(size))


def send_json(handler: BaseHTTPRequestHandler, status: int, value):
    body = json.dumps(value, separators=(",", ":")).encode()
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


def route(handler: BaseHTTPRequestHandler):
    return urlsplit(handler.path).path


def serve(handler, port: int):
    from http.server import ThreadingHTTPServer

    server = ThreadingHTTPServer(("0.0.0.0", port), handler)
    server.serve_forever()
