# Reproducibility and final freeze

This run is `/home/cclab/ChannelGuard/evaluation/final_strengthening/20261129T054652Z`. Existing production source, SDK/dependencies, policies, image digests, archive and original results are frozen by `implementation_manifest/baseline_hashes.json`; final comparison is in `implementation_hashes.json`. The original archive is copied as `implementation_manifest/frozen_client.tgz` and contains the SDK/dependencies and executable classes. Original source/results and the first security harness version are archived separately. The final evaluation harness, raw data, figures, CSVs, primary references and reports are included in the result inventory.

`implementation_manifest/bundle_compiled_binding.json` compares the bundled SDK JAR with the original JAR and all ten application/protection classes with an isolated rebuild from unchanged source. This verifies the source/build binding of the frozen runtime archive without overwriting the original build directory.

## Rebuild aggregates and figures without Kubernetes mutations

```bash
cd /home/cclab/ChannelGuard/evaluation/final_strengthening/20261129T054652Z
/home/cclab/ChannelGuard/.venv/bin/python harness/plots.py
```

This deterministically recomputes statistics from raw observations. It writes only aggregate/figure files in this directory; verify the preserved final inventory before regenerating, or use a copied result directory if byte-identical frozen outputs must remain untouched. SVG creation metadata can vary. All outliers are kept.

The final raw-to-derived replay is recorded in `../raw/aggregation_replay_verification.json`: all aggregate values (excluding the generation timestamp), four CSVs and all 18 PNGs are compared. `harness/verify_derived.py` performs this check before the result inventory is frozen. It is an offline replay of existing measurements, not another live experiment or a new cluster installation.

## Independent new experiment, preserving this result directory

```bash
cd /home/cclab/ChannelGuard/evaluation/final_strengthening/20261129T054652Z
python3 harness/new_run.py
# Use the new directory printed by the command:
cd /home/cclab/ChannelGuard/evaluation/final_strengthening/<new_run_id>
bash harness/replay_experiment.sh
```

The clone checks original frozen inputs and refuses to overlap another active evaluation. It creates a new timestamped directory. Manual-namespace artifact claims are run-specific; original artifacts/bundle are read-only, B5 retains the existing selected namespace and canonical policy, and all test Pods carry a run label. Only newly owned temporary Pods/Deployments are deleted. Dedicated PVs use Retain. Controller failure tests restore replicas and policy contents in finally blocks. The original non-evaluation protected client remains running. A frozen run's full experiment script refuses to overwrite the completed result set.

Prerequisites are this retained authorized cluster/context, master placement, official frozen images/tools, test MSP identities and retained private test signing key in `/home/cclab/ChannelGuard/results/private/`. The private signing key is not copied into runtime Pods or public result archives. Dedicated alternative policies are evaluation-only. See the original root README for local tool/network setup; no existing cluster deletion or system-wide installation is performed here.

The complete strengthening sequence was executed in this existing lab. A second cold installation or full new-directory replay after freezing has not been completed independently; supplied replay steps and safe project redeployment are the reproduced scope. Do not claim a verified fresh-cluster installation. Changed namespace/node/path assumptions need deliberate adaptation and a new recorded experiment.
