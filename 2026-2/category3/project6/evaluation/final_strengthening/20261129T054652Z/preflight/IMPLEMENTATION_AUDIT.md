# Phase 7 implementation audit

The existing P1/A1/D1, P2/A2/D2 and P3/A3/D3 architecture is preserved. The audit inspected the source, manifests, existing raw results and machine-readable summary before generating new observations.

* D1: frozen Enforcer.install registers the JEP 415 factory; scoped establishes a ThreadLocal policy before SDK HFClient.deSerializeChannel creates its ObjectInputStream. Existing E1 data contains actual native callback counts and rejection decisions. The new harness invokes that unchanged byte-array SDK API.
* D2: frozen Integrity.verify returns the input byte[] itself; Integrity.restore passes that same reference to Enforcer.restore or the SDK and checks the actual Channel name afterwards. Existing unit tests assertSame on verified bytes. Metadata is checked against a separately mounted context.
* D3: live Mutating/ValidatingWebhookConfiguration objects select the exact client namespace with failurePolicy Fail. The frozen Go service performs both handlers; raw API outcomes and runtime startup data exist. New admission tests retain this actual server/control-plane path.
* Startup: frozen Main.serve binds its HTTP socket only after policy/key verification, guarded restoration, initialization and a real ledger query. Existing D1/D2 initialization-failure logs show no serving socket. This behavior is retested.
* Ledger: actual SDK commit-event checks, transaction IDs and independently distinguishable A/B seeds are present. New preflight/outputs/health.json confirms current real ledger access to both channels.
* Graph replay: a private copy of old raw data and the original generator reproduced every aggregate result and all seven PNG hashes. No original output was rewritten. See figure_replay_verification.json.

329 original source/policy/dependency/binary/result files were hashed before new evaluations, with source/results archived and the original client archive copied. No original source or policy is edited to add test coverage. The new Java harness and orchestration scripts live wholly within this run directory. They use the frozen approved classes plus evaluation-only data fixtures and timers.

Available preflight resources: about 7.7 GiB memory and 13 GiB disk, two Ready Kubernetes nodes, low initial host CPU load. Experiments run sequentially with at most one measured client Pod; concurrency is bounded inside that Pod and uses separate assets. Per-run memory/load/disk checks, CPU-quota/throttling snapshots and finite request counts are retained. Fresh cluster installation/deletion is excluded.
