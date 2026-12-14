"""Isolated CCIP worker: forward fetches to the allowlisted broker."""

import json
import os
import time
from http.server import BaseHTTPRequestHandler

import requests

from pbl.protocol import read_json, route, send_json, serve
from pbl.stream_protocol import assemble


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if route(self) == "/health":
            send_json(self, 200, {"pid": os.getpid()})
        else:
            send_json(self, 404, {"error": "not found"})

    def do_POST(self):
        if route(self) != "/fetch":
            send_json(self, 404, {"error": "not found"})
            return
        try:
            request = read_json(self)
            timeout = float(request.get("timeout", 30))
            if not 0 < timeout <= 30:
                raise ValueError("timeout outside supported range")
            broker = os.environ["BROKER_URL"].rstrip("/")
            if request.get("stream") is True:
                deadline = time.monotonic() + timeout + 2
                with requests.post(
                    broker + "/fetch-stream", json=request,
                    timeout=timeout + 1, stream=True,
                ) as response:
                    response.raise_for_status()
                    result = assemble(response.iter_lines(), deadline=deadline)
                if len(json.dumps(result, separators=(",", ":")).encode()) > 512 * 1024:
                    raise ValueError("stream output too large")
            else:
                response = requests.post(broker + "/fetch", json=request, timeout=timeout + 1)
                response.raise_for_status()
                result = response.json()
            send_json(self, 200, result)
        except (OSError, ValueError, KeyError, requests.RequestException) as exc:
            send_json(self, 502, {"error": type(exc).__name__})


if __name__ == "__main__":
    serve(Handler, int(os.environ.get("PORT", "8080")))
