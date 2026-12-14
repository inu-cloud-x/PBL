"""Response adapter used by the AST-generated SDK functions."""

import asyncio
import json
import os
import requests
from aiohttp import ClientResponseError
from types import SimpleNamespace


class RemoteResponse(requests.Response):
    def __init__(self, status: int, body: str, url: str, reason: str = ""):
        super().__init__()
        self.status = self.status_code = status
        self._content = body.encode("utf-8")
        self.url = url
        self.reason = reason


class AsyncRemoteResponse(RemoteResponse):
    async def json(self):
        return json.loads(self.content)

    def raise_for_status(self):
        if self.status >= 400:
            raise ClientResponseError(SimpleNamespace(real_url=self.url), (),
                status=self.status, message=self.reason)


def fetch_sync(url, payload=None, timeout=30.0):
    endpoint = os.environ["WORKER_URL"].rstrip("/") + "/fetch"
    response = requests.post(endpoint, json={"method": "POST" if payload is not None else "GET",
                                            "url": str(url), "json": payload,
                                            "timeout": float(timeout)}, timeout=float(timeout) + 2)
    response.raise_for_status()
    value = response.json()
    return RemoteResponse(value["status"], value["body"], str(url), value.get("reason", ""))


async def fetch_async(url, payload=None, timeout=30.0):
    response = await asyncio.to_thread(fetch_sync, url, payload, timeout)
    return AsyncRemoteResponse(response.status, response.text, str(url), response.reason)
