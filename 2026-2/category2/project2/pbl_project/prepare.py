import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat

from .feature.behavior_schema import label, strict_json
from .feature.decoder import decode_run
from .feature.manifest import canonical, need, split_for

RUNS = {"train": tuple(range(1, 15)), "val": tuple(range(15, 19)),
        "sealed_test": (19, 20)}
FILENAMES = {"raw": "raw.jsonl", "sidecar": "sidecar.jsonl",
             "snapshot": "snapshot.json", "ledger": "ledger.jsonl"}
MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_GENERATED_BYTES = 128 * 1024 * 1024


def identity(s):
    return (s.st_dev, s.st_ino, s.st_mode, s.st_size, s.st_mtime_ns, s.st_ctime_ns)


def safe_path(root, relative):
    path = root / relative
    need(path.is_relative_to(root), "input path leaves supplied folder")
    for part in (path, *path.parents):
        need(not part.is_symlink(), "symlink input is not supported")
    return path


def read_bound(root, relative, limit=MAX_FILE_BYTES):
    path = safe_path(root, relative)
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_size <= limit, "bounded regular input file")
    with path.open("rb") as source:
        opened = os.fstat(source.fileno())
        need(identity(before) == identity(opened), "input changed before read")
        body = source.read(limit + 1)
        after = os.fstat(source.fileno())
    need(len(body) <= limit and identity(before) == identity(after) == identity(path.lstat()),
         "input changed during read")
    return body, {"path": relative, "sha256": sha256(body).hexdigest()}, identity(before)


def create_only(path, body):
    with path.open("xb") as target:
        target.write(body)
        target.flush()
        os.fsync(target.fileno())


def prepare(input_dir, split, *, generate_missing_sidecars=False,
            synthetic=False, output_name="manifest.json"):
    need(split in RUNS and type(synthetic) is bool, "explicit split and provenance mode")
    need(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*\.json", output_name) is not None,
         "output name must be a JSON filename inside the input folder")
    supplied = Path(input_dir).absolute()
    need(supplied.exists() and supplied.is_dir(), "input folder does not exist")
    need(not any(p.is_symlink() for p in (supplied, *supplied.parents)), "symlink input folder")
    root = supplied.resolve(strict=True)
    destination = root / output_name
    need(not destination.exists() and not destination.is_symlink(), "output already exists")
    expected = {f"run-{n:02d}" for n in RUNS[split]}
    actual = {p.name for p in root.iterdir() if re.fullmatch(r"run-\d+", p.name)}
    need(actual == expected, "folder must contain exactly the requested split's run-NN directories")
    manifest = {"schema": "cloud-pbl.raw-142.v1", "split": split,
                "synthetic": synthetic, "runs": []}
    pending, observations, reports = [], [], []
    seen_attempts, seen_raw = set(), set()
    pending_bytes = 0
    for number in RUNS[split]:
        folder = f"run-{number:02d}"
        metadata_bytes, metadata_ref, metadata_identity = read_bound(root, folder + "/run.json", 65536)
        metadata = strict_json(metadata_bytes)
        need(type(metadata) is dict and set(metadata) == {
            "schema", "logical_run", "split", "physical_attempt_id"}, "run.json schema")
        attempt = metadata["physical_attempt_id"]
        need(metadata["schema"] == "cloud-pbl.run.v1" and
             type(metadata["logical_run"]) is int and metadata["logical_run"] == number and
             metadata["split"] == split == split_for(number), "run.json split/number mismatch")
        need(type(attempt) is str and 0 < len(attempt) <= 256 and
             attempt.strip() == attempt and all(ord(c) >= 32 for c in attempt) and
             attempt not in seen_attempts, "unique nonempty physical_attempt_id required")
        seen_attempts.add(attempt)
        observations.append((metadata_ref["path"], metadata_identity))
        contents, refs = {}, {}
        for role in ("raw", "snapshot", "ledger"):
            relative = folder + "/" + FILENAMES[role]
            body, ref, observed = read_bound(root, relative)
            contents[role], refs[role] = body, ref
            observations.append((relative, observed))
        raw = contents["raw"]
        count = len(raw.splitlines())
        need(raw.endswith(b"\n") and 0 < count <= 100000, "raw requires 1..100000 newline-terminated records")
        need(refs["raw"]["sha256"] not in seen_raw, "duplicate raw capture within split")
        seen_raw.add(refs["raw"]["sha256"])
        relative = folder + "/" + FILENAMES["sidecar"]
        sidecar_path = safe_path(root, relative)
        generated = not sidecar_path.exists()
        if generated:
            need(generate_missing_sidecars, "missing sidecar; use --generate-missing-sidecars explicitly")
            snapshot = strict_json(contents["snapshot"])
            ledger = [strict_json(line) for line in contents["ledger"].splitlines()]
            rows = label(raw, ledger, snapshot, f"run-{number:02d}", split)
            sidecar = b"".join(canonical(row) + b"\n" for row in rows)
            need(len(sidecar) <= MAX_FILE_BYTES, "generated sidecar exceeds file bound")
            pending_bytes += len(sidecar)
            need(pending_bytes <= MAX_GENERATED_BYTES, "generated sidecars exceed preparation bound")
            pending.append((sidecar_path, sidecar))
            refs["sidecar"] = {"path": relative, "sha256": sha256(sidecar).hexdigest()}
        else:
            sidecar, ref, observed = read_bound(root, relative)
            refs["sidecar"] = ref
            observations.append((relative, observed))
        descriptor = {"logical_run": number, "physical_attempt_id": attempt,
                      "raw_record_count": count, "files": refs}
        _, _, audit = decode_run(contents["raw"], sidecar, contents["snapshot"],
                                  contents["ledger"], dict(descriptor, artifacts=refs))
        manifest["runs"].append(descriptor)
        reports.append({"logical_run": number, "raw_records": count, "scope_counts": audit,
                        "sidecar_generated": generated, "metadata_sha256": metadata_ref["sha256"]})
    for relative, observed in observations:
        need(identity(safe_path(root, relative).lstat()) == observed, "input changed after validation")
    for path, _ in pending:
        need(not path.exists() and not path.is_symlink(), "sidecar appeared during preparation")
    need(not destination.exists() and not destination.is_symlink(), "output appeared during preparation")
    created = []
    try:
        for path, body in pending:
            create_only(path, body)
            created.append(str(path.relative_to(root)))
        create_only(destination, canonical(manifest) + b"\n")
    except BaseException as error:
        raise RuntimeError("Preparation stopped. Inputs were not overwritten; created sidecars retained: "
                           + json.dumps(created) + "; reason: " + str(error)) from error
    return {"status": "PREPARED", "manifest": str(destination),
            "manifest_sha256": sha256(canonical(manifest) + b"\n").hexdigest(),
            "split": split, "synthetic": synthetic, "runs": reports,
            "generated_sidecars": created,
            "labels": "receiver-observed behavioral labels, not verified sender/task origin",
            "cross_split_overlap_checked": False}


def add_arguments(parser):
    parser.add_argument("--input", type=Path, required=True,
                        help="one split folder containing its run-NN directories")
    parser.add_argument("--split", choices=tuple(RUNS), required=True)
    parser.add_argument("--generate-missing-sidecars", action="store_true")
    parser.add_argument("--synthetic", action="store_true",
                        help="mark explicitly fictional inputs, not real captures")
    parser.add_argument("--output-name", default="manifest.json")


def from_args(args):
    return prepare(args.input, args.split,
                   generate_missing_sidecars=args.generate_missing_sidecars,
                   synthetic=args.synthetic, output_name=args.output_name)


def main():
    parser = argparse.ArgumentParser(description="Validate one raw-data split and create its manifest.")
    add_arguments(parser)
    try:
        print(json.dumps(from_args(parser.parse_args()), indent=2))
    except (ValueError, RuntimeError, OSError, KeyError, TypeError) as error:
        parser.exit(2, str(error) + "\n")


if __name__ == "__main__":
    main()
