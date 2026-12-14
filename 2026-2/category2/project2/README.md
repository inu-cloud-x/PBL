# Cloud PBL: Category 2 behavior detection

This repository trains binary classifiers on Cilium Hubble flow records from a Kubernetes teaching lab. It compares four general-purpose models and four small models with and without policy-derived input features. It also evaluates a fixed policy-denial rule on the event cohort.

## Quick start

Use Python 3.12 on 64-bit Linux (or Ubuntu on WSL2). Run these commands from the directory containing this README. No Kubernetes cluster, GPU, private data, or downloaded model weights are needed for the demo.

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pip install torch==2.9.1 --index-url https://download.pytorch.org/whl/cpu

mkdir -p outputs
python -m pbl_project demo --output outputs/demo.json \
  --predictions outputs/demo.predictions.json
python -m pbl_project.verify_results outputs/demo.json \
  --predictions outputs/demo.predictions.json
```

The demo generates 20 synthetic captures, derives labels, fits all 16 model/feature configurations on CPU, and evaluates the two held-out synthetic runs. The verifier should report 16 conditions, `synthetic: true`, and `recomputed_from_predictions: true`. These are **not** the published scores. Add `--model RF` for a quick real fit of both Random Forest variants. Run `python -m pbl_project smoke` for a data-path check without installing ML dependencies; the smoke test uses simulated probabilities, not trained models.

## What was evaluated

| Partition | Whole capture runs | Purpose |
|---|---|---|
| Train | 01–14 | Fit the feature transform and model weights |
| Validation | 15–18 | Choose a stage/checkpoint and a decision threshold |
| Test | 19–20 | Score the selected model without refitting or retuning |

1. **Capture and labels.** Each run originally consisted of a 300-second Hubble capture and a matching endpoint-role inventory and run ledger. The labeler reads the observed request direction, protocol, destination port, and endpoint roles; replies are oriented back to the request. It marks the prescribed Category 2 behaviors as abnormal, including unexpected frontend access to defined roles or ports. Other resolved, in-scope behavior is normal. A policy drop is not the ground-truth label. Host-originated and out-of-round records are excluded; unresolved records are not converted to normal. Capture setup and workload definitions are in the [course lab repository](https://github.com/cclab-inu/Practical-Cloud-Security-PBL/tree/270bf2df9ae1eddfb26e8dc88cb92326c54a99a8). This repository starts from the captured files and does not deploy the lab or generate live traffic.
2. **Inputs.** The decoder verifies the sidecar against the raw log, inventory, and ledger, then extracts flow features. The experiment uses the ten feature groups previously selected on training data. The encoder is fitted on Train only, including categorical vocabularies and numeric scaling. The 47-column condition includes policy verdict, drop reason, and drop reason description. The 36-column condition removes the 11 columns from those three groups from the same transformed rows. This is an input-feature comparison, not a new capture with network policies turned off.
3. **Cohorts.** RF, XGBoost, and the event MLP use individual eligible events. The other five models use five consecutive eligible events, sorted by timestamp and raw line number, in non-overlapping windows within a run. An unresolved record breaks a segment; an incomplete tail is not scored as a window. A window is abnormal if any member is abnormal. Policy-on and policy-off arms use the same membership, order, and labels within each unit.
4. **Training and selection.** Model seed: `20261114`. Validation thresholds range from 0.05 to 0.95 in steps of 0.05. Selection maximizes F1, then minimizes the false-positive rate, then favors the higher threshold and the earlier stage. The runner restores the selected checkpoint; it does not combine Train and Validation for a second fit. The Test manifest is not read by the benchmark until validation selection has finished.
5. **Scoring.** The result records the selected stage, threshold, and validation metrics; it also records pooled and per-run test confusion matrices and scores. The denial-rule baseline predicts abnormal when the policy verdict is `DROPPED` and the reason description is `POLICY_DENIED`; it has no fitted threshold. Event scores and window scores have different denominators and should not be ranked as if they were the same task.

| Model | Input unit | Training schedule |
|---|---|---|
| Random Forest (`RF`) | Event | 16 trees per stage, up to 8 stages; patience 3 |
| XGBoost (`XGB`) | Event | 20 boosting rounds per stage, up to 10 stages; patience 3 |
| `ModernTCN`, `iTransformer` | 5-event window | Up to 50 epochs; patience 7 |
| `TinyEventMLP` | Event | Up to 50 epochs; patience 7 |
| `TinyDSCNN`, `TinyCausalTCN`, `TinyGRU` | 5-event window | Up to 50 epochs; patience 7 |

The ten encoded feature groups are:

| Group | Columns | Removed in 36-column condition |
|---|---:|---|
| Policy drop reason description | 4 | Yes |
| Reply indicator | 5 | No |
| Policy verdict | 5 | Yes |
| Source endpoint role | 7 | No |
| Source workload kinds | 4 | No |
| Observation point | 5 | No |
| Interface presence | 5 | No |
| Policy drop reason code | 2 | Yes |
| Trace reason | 6 | No |
| TCP SYN | 4 | No |

Neural models use CPU float32, AdamW (learning rate 0.001, weight decay 0.01), binary cross-entropy on logits, and batches of 32. Model architectures and tree settings are defined in the source files below. All reported thresholds for the fixed test were 0.95; the runner selects them afresh instead of setting them to 0.95.

## Run a benchmark on authorized capture data

Generate a complete synthetic input example to inspect the file shapes and manifests:

```bash
python -m pbl_project fixture --output example
```

The fixture generates manifests directly. To exercise manifest creation on the synthetic example without replacing its manifest:

```bash
python -m pbl_project prepare --input example/train --split train --synthetic --output-name checked-manifest.json
```

Put each capture in its fixed split directory. Each `run-NN` contains:

| File | Content |
|---|---|
| `raw.jsonl` | Original Hubble envelopes, one per line, unfiltered and in capture order |
| `snapshot.json` | Frozen endpoint-role inventory, pod identities, aliases, validity interval and clock error |
| `ledger.jsonl` | Matching run boundaries (`run_start`, `run_end`) and command records, when present |
| `sidecar.jsonl` | Row-aligned behavior label records, including unresolved records |
| `run.json` | Run number, split and unique physical attempt identifier; used when building the manifest |

For example, `data/train/run-01/run.json`:

```json
{"schema":"cloud-pbl.run.v1","logical_run":1,"split":"train","physical_attempt_id":"capture-01-attempt-01"}
```

Use the original sidecar if supplied. A generated sidecar reflects receiver-observed behavior; it does not establish sender or task attribution. For a new capture, `label --help` shows how to derive a sidecar from the first three files. Do not renumber replacement captures as additional logical runs; use the accepted physical attempt for the relevant logical run. Prepare each split separately to record file digests:

```bash
python -m pbl_project prepare --input data/train --split train
python -m pbl_project prepare --input data/val --split val
python -m pbl_project prepare --input data/sealed_test --split sealed_test
```

Each split manifest contains the ordered logical runs and the four source paths and SHA-256 hashes per run. The paths are relative to that split's manifest. Existing raw files and sidecars are not overwritten. For a new capture only, add `--generate-missing-sidecars` to create missing sidecars. Do not replace archived labels.

```bash
python -m pbl_project benchmark \
  --train data/train/manifest.json --val data/val/manifest.json \
  --test data/sealed_test/manifest.json \
  --output outputs/result.json --predictions outputs/test.predictions.json

python -m pbl_project.verify_results outputs/result.json \
  --predictions outputs/test.predictions.json
```

The optional prediction file contains probabilities, labels, and original line memberships, not raw feature values. Keep it local when using private captures. The verifier recalculates all pooled and per-run confusion counts and scores from these predictions and checks that both feature variants used the same members. It is a consistency check, not an authenticity certificate for a third-party dataset.

For the original corpus only, add `--reference reference/test_19_20.csv` to the verifier command. It compares the 16 historical thresholds, denominators, and pooled confusion matrices and exits nonzero if any differ. The original benchmark had 3,493 events and 692 five-event windows; the reference CSV is copied from the confirmed results, not generated from the demo.

**Reproduction limit.** The historical Hubble logs, weights and frozen feature transform are not distributed. With those files absent, a download can reproduce the full procedure on synthetic inputs, but cannot reproduce the historical scores. The packaged runner fits a new transform from the supplied training captures; its CPU environment is pinned for portability and differs from the historical training environment. Even a numeric match is not evidence that the original inputs were used. If a different training corpus produces different category widths, the runner stops rather than padding or silently changing the feature sets. The original test was reused for the final policy-feature comparison; it is not a new independent external test. Exploratory cross-validation and incomplete four-class work are not part of this release.

## Repository layout

| Path | Role |
|---|---|
| `pbl_project/__main__.py`, `split142.py` | CLI, fixed split loading, train/validation/test orchestration |
| `pbl_project/prepare.py`, `raw_io.py` | Split manifest creation; checked relative paths and file hashes |
| `pbl_project/feature/behavior_schema.py`, `decoder.py` | Label rules, row-level binding, scope and timestamp checks |
| `pbl_project/feature/features.py`, `manifest.py` | Hubble feature extraction and shared schema helpers |
| `pbl_project/split142_train.py`, `legacy_core.py` | Train-only transform, window rules, threshold and stage selection |
| `pbl_project/native.py`, `split142_native.py` | General models and compact neural models, respectively |
| `pbl_project/split142_test.py`, `rule_baseline.py` | Test cohorts, score calculations, and fixed denial baseline |
| `pbl_project/fixture.py`, `verify_results.py` | Synthetic input generator and output verifier |
| `reference/test_19_20.csv` | Historical fixed-test aggregate reference, not training input |
| `requirements.txt`, `third_party/` | Public CPU dependencies and licenses |

The [ModernTCN](https://github.com/luodhhh/ModernTCN) and [iTransformer](https://github.com/thuml/iTransformer) definitions used by the runner are bundled in `pbl_project/primitive_sources.json`. Their MIT license notices are in `third_party/`. No license is assigned here to the project's own code or the original lab captures.
