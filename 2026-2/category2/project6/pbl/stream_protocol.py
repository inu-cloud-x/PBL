"""Bounded, ordered broker-to-worker response frames.

The broker is the only party that opens the HTTP destination.  It streams one
response in fixed chunks; the worker releases a body only after the final size,
chunk count, and SHA-256 digest agree.  No intermediate chunk is a DB result.
"""

from __future__ import annotations

import base64
import hashlib
import json
import time
from collections.abc import Iterable


MAX_STREAM_BYTES = 256 * 1024
CHUNK_BYTES = 4096
MAX_CHUNKS = MAX_STREAM_BYTES // CHUNK_BYTES
MAX_FRAME_BYTES = 8192


class InvalidStream(ValueError):
    pass


def frame(value: dict) -> bytes:
    encoded = json.dumps(value, separators=(',', ':'), allow_nan=False).encode() + b'\n'
    if len(encoded) > MAX_FRAME_BYTES:
        raise InvalidStream('frame_too_large')
    return encoded


def assemble(lines: Iterable[bytes], *, deadline: float) -> dict:
    status = None
    reason = None
    chunks: list[bytes] = []
    digest = hashlib.sha256()
    total = 0
    state = 'start'
    for line in lines:
        if time.monotonic() > deadline:
            raise InvalidStream('stream_deadline')
        if not isinstance(line, bytes) or len(line) > MAX_FRAME_BYTES:
            raise InvalidStream('invalid_frame_size')
        try:
            item = json.loads(line)
        except (ValueError, UnicodeError) as exc:
            raise InvalidStream('invalid_frame_json') from exc
        if not isinstance(item, dict):
            raise InvalidStream('invalid_frame')
        kind = item.get('type')
        if kind == 'error':
            raise InvalidStream('broker_stream_error')
        if state == 'start':
            if (set(item) != {'type', 'status', 'reason'} or kind != 'start' or
                type(item['status']) is not int or not 100 <= item['status'] <= 599 or
                not isinstance(item['reason'], str) or len(item['reason']) > 100):
                raise InvalidStream('invalid_start')
            status, reason = item['status'], item['reason']
            state = 'chunks'
        elif kind == 'chunk' and state == 'chunks':
            if (set(item) != {'type', 'index', 'data'} or
                type(item['index']) is not int or item['index'] != len(chunks) or
                not isinstance(item['data'], str) or len(chunks) >= MAX_CHUNKS):
                raise InvalidStream('chunk_sequence')
            try:
                raw = base64.b64decode(item['data'], validate=True)
            except (ValueError, base64.binascii.Error) as exc:
                raise InvalidStream('invalid_base64') from exc
            if not 0 < len(raw) <= CHUNK_BYTES:
                raise InvalidStream('invalid_chunk_size')
            total += len(raw)
            if total > MAX_STREAM_BYTES:
                raise InvalidStream('stream_too_large')
            digest.update(raw)
            chunks.append(raw)
        elif kind == 'end' and state == 'chunks':
            if (set(item) != {'type', 'chunks', 'bytes', 'sha256'} or
                type(item['chunks']) is not int or item['chunks'] != len(chunks) or
                type(item['bytes']) is not int or item['bytes'] != total or
                not isinstance(item['sha256'], str) or
                item['sha256'] != digest.hexdigest()):
                raise InvalidStream('invalid_end')
            state = 'done'
        else:
            raise InvalidStream('unexpected_frame')
    if state != 'done':
        raise InvalidStream('missing_end')
    try:
        body = b''.join(chunks).decode('utf-8')
    except UnicodeDecodeError as exc:
        raise InvalidStream('invalid_utf8') from exc
    return {'status': status, 'reason': reason, 'body': body}
