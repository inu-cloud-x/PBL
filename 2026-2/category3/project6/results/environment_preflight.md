# Environment preflight

Initial state: Ubuntu 24.04.2, x86_64, 10 CPUs, 11 GiB RAM (about 8 GiB available), 16 GiB filesystem free. Kubernetes 1.32.2 with containerd 1.7.25; two Ready nodes. Existing Istio, Knative, Cilium, observability/security tools, and task-integrity-lab remain outside this project's scope.

Docker CLI 28.0.0 exists but the daemon socket is inaccessible. sudo requires a password. Kind, Java, and Maven were initially absent from PATH; Go 1.25.1 exists at /usr/local/go/bin. There is no StorageClass. Local tool installation avoids system changes.

Evidence: `environment_preflight.log`, `version_manifest.json`, `nodes-before.json`, `pods-before.json`, `namespaces-before.json`. Preflight script is read-only except writing its own result files.
