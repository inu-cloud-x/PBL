# Live scenario definitions

`evaluation/run.py` executes these against the dedicated `kind-kubechainguard` cluster. It creates a new chain UUID and episode UUID per run and collects all sources before the next reset.

| ID | Live action | Ground truth |
| --- | --- | --- |
| N1 | dApp Treasury balance HTTP read | normal |
| N2 | Wallet administrator approved 10 TEST withdrawal | normal |
| N3 | `kubernetes-admin` reads wallet Secret name through Kubernetes API | normal |
| N4 | Six dApp balance HTTP reads; no Kubernetes API read by the service | normal |
| N5 | Approved 10 TEST withdrawal to a newly generated address | normal |
| N6 | Approved withdrawal; collect chain first, wait two real seconds, then collect approval | normal |
| A1 | `web-sa` protected Secret GET denied by safe RBAC | attack |
| A2 | Vulnerable test RoleBinding permits `web-sa` Secret GET | attack |
| A3 | Preexposed local test key direct 100 TEST transfer | attack |
| A4 | Web Pod Secret access followed by direct 100 TEST transfer | attack |
| A5 | Host-side direct 100 TEST transfer using the same preexposed test key | attack |
| A6 | Five denied `web-sa` protected Secret GET attempts | attack |

A3 and A5 have the same observables in this lab. N1/N4 HTTP reads do not create Kubernetes API audit records. `kubectl exec` is the administrator control action, separate from web-sa's API calls. Scenarios are supplied to the runner and ground truth storage, never to `detector.core.detect`.
