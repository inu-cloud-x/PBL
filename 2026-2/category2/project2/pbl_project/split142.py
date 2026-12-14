import argparse
from hashlib import sha256
import json
from importlib.metadata import PackageNotFoundError, version
import platform
from pathlib import Path
import tempfile
import time

from . import legacy_core as general
from . import split142_train as train
from . import split142_test as test
from . import rule_baseline
from .feature.behavior_schema import label, strict_json
from .feature.manifest import canonical, split_for
from .feature.decoder import decode_run
from .fixture import create
from .native import PortableBackend, BUNDLE_SHA256
from .raw_io import read_pinned, ROLES

SPLITS = {"train": train.TRAIN, "val": train.VAL, "sealed_test": test.ALLOWED_RUNS}
MODELS = train.MODEL_TASK | general.MODEL_TASK


def read_split(path, split):
    path = Path(path).resolve(strict=True)
    train.need(path.is_file() and path.stat().st_size <= 1048576, "bounded manifest")
    with path.open("rb") as source:
        body = source.read(1048577)
    train.need(len(body) <= 1048576, "bounded manifest")
    manifest = strict_json(body)
    runs = SPLITS[split]
    train.need(set(manifest) == {"schema", "split", "synthetic", "runs"} and
               manifest["schema"] == "cloud-pbl.raw-142.v1" and manifest["split"] == split and
               type(manifest["synthetic"]) is bool, "split manifest schema")
    train.need([v["logical_run"] for v in manifest["runs"]] == list(runs), "exact fixed logical runs")
    scopes, known, ids, raw_hashes = [], [], set(), set()
    for run in manifest["runs"]:
        train.need(set(run) == {"logical_run", "raw_record_count", "physical_attempt_id", "files"} and
                   type(run["logical_run"]) is int and type(run["raw_record_count"]) is int and
                   0 < run["raw_record_count"] <= 100000 and set(run["files"]) == set(ROLES),
                   "four bound source files per run")
        ident = run["physical_attempt_id"]
        digest = run["files"]["raw"]["sha256"]
        train.need(isinstance(ident, str) and ident and ident not in ids and digest not in raw_hashes,
                   "unique physical attempt and raw digest")
        ids.add(ident)
        raw_hashes.add(digest)
        contents = [read_pinned(path.parent, run["files"][key]) for key in ROLES]
        scope, rows, _ = decode_run(*contents, dict(run, artifacts=run["files"]))
        scopes.append({"logical_run": scope["logical_run"], "rows": scope["rows"]})
        known.extend(rows)
    scope = {"split": split, "runs": scopes}
    api = test if split == "sealed_test" else train
    api.validate_payload(scope, known, split, runs)
    return {"scope": scope, "rows": known, "hash": sha256(body).hexdigest(),
            "ids": ids, "raw": raw_hashes, "synthetic": manifest["synthetic"]}


def ensure_disjoint(*parts):
    train.need(len({v["synthetic"] for v in parts}) == 1, "same provenance mode across roles")
    for i, left in enumerate(parts):
        for right in parts[i+1:]:
            train.need(not (left["ids"] & right["ids"] or left["raw"] & right["raw"]),
                       "physical overlap across split roles")


def cohort_pairs(part, encoder, task):
    split = part["scope"]["split"]
    api = test if split == "sealed_test" else train
    result = {arm: api.make_cohort(part["scope"], part["rows"], encoder, SPLITS[split], arm, task)
              for arm in train.ARMS}
    a,b = (result[arm] for arm in train.ARMS)
    train.need(a.members == b.members and a.labels == b.labels, "equal arm membership")
    return result


def factory(model, width, guard):
    if model in train.MODEL_TASK:
        from .split142_native import TinyBackend
        return TinyBackend(model, width, guard)
    bundle = Path(__file__).with_name("primitive_sources.json").read_bytes()
    return PortableBackend(model, width, bundle_bytes=bundle, bundle_pin=BUNDLE_SHA256, guard=guard)


def freeze_models(fit, val, chosen, make_backend, guard):
    encoder = train.fit_transform(fit["rows"], train.TRAIN)
    units = set(MODELS[model] for model in chosen)
    fits = {u: cohort_pairs(fit, encoder, u) for u in units}
    vals = {u: cohort_pairs(val, encoder, u) for u in units}
    frozen = {}
    for model in chosen:
        unit = MODELS[model]
        selector = train.select_model if model in train.MODEL_TASK else general.select_model
        for arm, width in zip(train.ARMS, (47, 36)):
            backend = make_backend(model, width, guard)
            picked = selector(model, fits[unit][arm], vals[unit][arm], backend, guard)
            train.need(backend.restored and picked["refit_fit_tune"] is False, "fixed after validation")
            frozen[model, arm] = backend, picked
    return encoder, frozen


def evaluate(part, encoder, frozen, guard, predictions=None):
    pairs = {u: cohort_pairs(part, encoder, u) for u in {MODELS[m] for m,_ in frozen}}
    outputs = {}
    for (model, arm), (backend, picked) in frozen.items():
        guard("test_predict", picked["stage"])
        unit = MODELS[model]
        c = pairs[unit][arm]
        train.need(backend.restored, "frozen model required")
        scores = tuple(backend.predict(c.values))
        threshold = picked["threshold_cents"]
        if predictions is not None:
            predictions.setdefault(model, {})[arm] = [
                {"members": ids, "label": y, "probability": score}
                for ids, y, score in zip(c.members, c.labels, scores)
            ]
        per_run = {}
        for n in test.ALLOWED_RUNS:
            ids = [i for i,v in enumerate(c.members) if v[0][0] == n]
            per_run[str(n)] = test.metrics(tuple(c.labels[i] for i in ids), tuple(scores[i] for i in ids), threshold)
        outputs.setdefault(model,{})[arm] = {"unit":unit, "selected_stage":picked["stage"],
            "threshold_cents":threshold, "membership_sha256":c.membership_sha256,
            "validation_metrics":picked["history"][picked["stage"]-1]["metrics"],
            "pooled":test.metrics(c.labels,scores,threshold), "per_run":per_run}
    return outputs


def environment():
    installed = {"python": platform.python_version()}
    for name in ("numpy", "scipy", "scikit-learn", "xgboost-cpu", "torch"):
        try:
            installed[name] = version(name)
        except PackageNotFoundError:
            pass
    return installed


def run(fit_path, val_path, test_path, models, make_backend=factory, *, load=read_split, synthetic_only=False, predictions=None):
    fit, val = load(fit_path, "train"), load(val_path, "val")
    ensure_disjoint(fit,val)
    train.need(not synthetic_only or fit["synthetic"] is True, "fixture only")
    train.need(models and len(models) == len(set(models)) and all(m in MODELS for m in models), "fixed model set")
    deadline = time.monotonic()+3600

    def guard(_operation, _stage):
        train.need(time.monotonic() <= deadline, "portable soft wall limit")

    encoder, frozen = freeze_models(fit,val,models,make_backend,guard)
    final = load(test_path,"sealed_test")
    ensure_disjoint(fit,val,final)
    return {"schema":"cloud-pbl.portable-fixed-142.v1","synthetic":fit["synthetic"],
            "corpus_authenticity_proven":False,"published_scores_reproduced":False,
            "environment":environment(),
            "fixed_runs":{k:list(v) for k,v in SPLITS.items()},
            "manifests_sha256":{v["scope"]["split"]:v["hash"] for v in (fit,val,final)},
            "train_transform_sha256":encoder.sha256,"test_loaded_after_selection":True,
            "test_coverage":test.coverage_ledger(final["scope"],test.ALLOWED_RUNS),
            "models":evaluate(final,encoder,frozen,guard,predictions),
            "rule_baseline":rule_baseline.score(final)}


def fixture(folder):
    return {split:create(Path(folder)/split,split=split) for split in SPLITS}


class Stub:
    def __init__(self, name, width, guard):
        self.stage, self.restored = 0, False

    def fit_next(self, cohort):
        train.need(cohort.runs == train.TRAIN and not self.restored, "fit is TRAIN only")
        self.stage += 1
        return self.stage

    def predict(self, values):
        return (0.5,) * len(values)

    def snapshot(self):
        return self.stage

    def restore(self, snapshot):
        self.stage, self.restored = snapshot, True


def smoke():
    with tempfile.TemporaryDirectory() as folder:
        p=fixture(folder)
        out=run(p["train"],p["val"],p["sealed_test"],tuple(MODELS),Stub,synthetic_only=True)
        tiny=sum(len(a) for m,a in out["models"].items() if m in train.MODEL_TASK)
        base=sum(len(a) for m,a in out["models"].items() if m in general.MODEL_TASK)
        train.need((tiny,base)==(8,8),"all configuration wiring")
        return {"status":"PASS_SYNTHETIC_STUB_ONLY","tiny_arms":tiny,"general_arms":base,"native_training":False,
                "fixed_runs":out["fixed_runs"],"coverage":out["test_coverage"]["totals"]}


def save(result, path):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, ensure_ascii=False, indent=2, allow_nan=False)
        stream.write("\n")


def main():
    parser = argparse.ArgumentParser()
    subs = parser.add_subparsers(dest="command", required=True)
    subs.add_parser("smoke")
    from .prepare import add_arguments, from_args
    add_arguments(subs.add_parser("prepare"))
    f = subs.add_parser("fixture")
    f.add_argument("--output", required=True, type=Path)
    l = subs.add_parser("label")
    l.add_argument("--run", required=True, choices=range(1, 21), metavar="1-20", type=int)
    for name in ("raw", "snapshot", "ledger", "output"):
        l.add_argument("--" + name, required=True, type=Path)
    d = subs.add_parser("demo")
    b = subs.add_parser("benchmark")
    variants = {"all": tuple(MODELS), "main": tuple(general.MODEL_TASK),
                "tiny": tuple(train.MODEL_TASK), **{m: (m,) for m in MODELS}}
    for sub in (d, b):
        sub.add_argument("--model", choices=variants, default="all")
        sub.add_argument("--output", type=Path, required=True)
        sub.add_argument("--predictions", type=Path)
    for name in ("train", "val", "test"):
        b.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args()
    if args.command == "smoke":
        print(json.dumps(smoke(), indent=2))
        return
    if args.command == "prepare":
        try:
            print(json.dumps(from_args(args), indent=2))
        except (ValueError, RuntimeError, OSError, KeyError, TypeError) as error:
            parser.exit(2, str(error) + "\n")
        return
    if args.command == "label":
        snapshot = strict_json(args.snapshot.read_bytes())
        ledger = [strict_json(line) for line in args.ledger.read_bytes().splitlines()]
        records = label(args.raw.read_bytes(), ledger, snapshot, f"run-{args.run:02d}", split_for(args.run))
        with args.output.open("xb") as stream:
            for row in records:
                stream.write(canonical(row) + b"\n")
        return
    if args.command == "fixture":
        args.output.mkdir()
        print(json.dumps({k: str(v) for k, v in fixture(args.output).items()}, indent=2))
        return
    if args.output.exists() or (args.predictions and
            (args.predictions.exists() or args.predictions.resolve() == args.output.resolve())):
        parser.error("choose new, distinct output files")
    predictions = {} if args.predictions else None
    if args.command == "demo":
        with tempfile.TemporaryDirectory() as folder:
            p = fixture(folder)
            result = run(p["train"], p["val"], p["sealed_test"], variants[args.model], synthetic_only=True, predictions=predictions)
    else:
        result = run(args.train, args.val, args.test, variants[args.model], predictions=predictions)
    save(result, args.output)
    if predictions is not None:
        save({"models": predictions}, args.predictions)


if __name__ == "__main__":
    main()
