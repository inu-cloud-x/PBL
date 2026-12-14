# ChannelGuard

Kubernetes-native protection for a retained Fabric Java SDK 2.2.26 client. The implementation combines scoped Java 17 deserialization filtering (D1), signed channel-state approval (D2), and namespace-scoped mutating/validating admission with runtime startup checks (D3). All blockchain operations use real Fabric 2.5.12 peers/orderer and the official Asset Transfer Basic contract.

Start with [PROJECT_STATUS.md](PROJECT_STATUS.md), [implementation report](results/final_implementation_report.md), [evaluation report](results/final_evaluation_report.md), and [presentation outline](docs/presentation_summary.md). Raw measurements are under `evaluation/raw/`; figure source data and seven PNG/SVG figures are under `evaluation/figures/`.

## Existing environment

This installation uses context `kubernetes-admin@kubernetes` and four newly created project namespaces: `channelguard-fabric`, `channelguard-client`, `channelguard-system`, `channelguard-manual`. Client and chaincode local PVs are bound to node `master` and directories under this project `.state/`. Existing cluster workloads are outside scope. No context switch or global package/runtime setting is required.

```bash
cd /home/cclab/ChannelGuard
source scripts/env.sh
kubectl --context "$CG_CONTEXT" -n channelguard-client get pods
python3 scripts/regression.py
.venv/bin/python scripts/generate_figures.py
```

The regression creates/signs new test artifacts using the retained test signing key, redeploys the project client, performs actual transactions and benign policy tests, and removes only its temporary Pod. It preserves the measured artifact set first. Running it intentionally updates project-only state.

For runtime verification without changing artifacts or deployments:

```bash
kubectl --context kubernetes-admin@kubernetes -n channelguard-client \
  logs deployment/asset-client -c client
python3 scripts/deploy_client.py exec smoke B4
```

## Rebuild / full experiment

`bash scripts/reproduce.sh` installs pinned tools locally, prepares the isolated network and client, then runs the manual B4 stage followed by admission-enabled B5. The complete comparative suite requires a fresh project experiment **before** webhook registration. It refuses to silently disable an existing registered protection policy. On an already protected installation, use the regression or B5 checks. To start the complete suite afresh, explicitly run `bash scripts/cleanup_project.sh`, wait for the owned namespaces to finish deletion, and then run `bash scripts/reproduce.sh`. Logs/PV data remain retained. Cleanup has not been run automatically.

Prerequisites for another host: Linux amd64, Python 3 with PyYAML, Go 1.25.1, kubectl and authorized isolated Kubernetes namespaces, a node/path configuration adjusted deliberately in `scripts/kube.py` and `scripts/env.sh`. The current environment's tools, source commit, images and archive checksums are fixed in `results/version_manifest.json`. Plotting bootstrap uses a project venv and does not install system packages.

```bash
bash scripts/build_client.sh
go test -C channelguard/security-controller -v
python3 scripts/evaluate.py full
python3 scripts/evaluate.py performance B5
```

## Scope limits

This is a working experimental prototype, not a production deployment. The signing key and all MSP identities are dedicated test keys. No RCE/gadget experiment is implemented. D1 is an explicitly reviewed allowlist for the tested SDK/configurations. D2 uses static approval and an exact revision. D3 protects new/updated Pods in its exact Namespace, does not retrofit arbitrary pre-existing workloads, and assumes trusted administrators/policy storage.

CA is running but cryptogen supplies the initial test MSPs. Peer/orderer ledgers use emptyDir; client artifacts use persistent local volumes. Local volumes pin client replicas to one node. The external chaincode service uses plaintext within the isolated project network, while peer/orderer connections use TLS. Docker access was unavailable, so the approved digest-pinned Java base image loads a SHA-256-approved, read-only application bundle through a verified init container. Benchmark throughput is sequential transfers with interleaved queries, not a saturation-capacity result.
