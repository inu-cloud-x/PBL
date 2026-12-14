import hashlib
import json


class Hold(ValueError):
    pass


def need(ok, why):
    if not ok: raise Hold(why)


def canonical(x):
    return json.dumps(x, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode()


def digest(x):
    return hashlib.sha256(canonical(x)).hexdigest()


def split_for(run):
    need(type(run) is int and 1 <= run <= 20, 'logical run 01..20 only')
    return 'train' if run <= 14 else ('val' if run <= 18 else 'sealed_test')
