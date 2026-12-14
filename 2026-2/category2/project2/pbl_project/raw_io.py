from hashlib import sha256
from pathlib import Path, PurePosixPath
from .feature.manifest import need

MAX_FILE_BYTES = 64 * 1024 * 1024
ROLES = ('raw', 'sidecar', 'snapshot', 'ledger')


def read_pinned(root, spec):
    need(set(spec) == {'path', 'sha256'}, 'path and sha256 required')
    path = PurePosixPath(spec['path'])
    need(not path.is_absolute() and '..' not in path.parts and '\\' not in spec['path'] and str(path) == spec['path'], 'safe relative input path')
    candidate = root.joinpath(*path.parts)
    need(not any(parent.is_symlink() for parent in [candidate, *candidate.parents] if parent != root.parent), 'symlink input refused')
    resolved = candidate.resolve()
    need(resolved.is_relative_to(root) and resolved.is_file(), 'input must stay inside manifest folder')
    need(resolved.stat().st_size <= MAX_FILE_BYTES, 'input file size bound')
    with resolved.open('rb') as stream:
        body = stream.read(MAX_FILE_BYTES + 1)
    need(len(body) <= MAX_FILE_BYTES, 'input file size bound')
    need(sha256(body).hexdigest() == spec['sha256'], 'input file hash mismatch')
    return body

