# CCIP Read isolation core

Minimal implementation of the CCIP Read isolation path from the blockchain project.
It targets **web3.py 7.13.0**. The source transformer discovers the synchronous
and asynchronous offchain lookup functions, checks their source fingerprints and
call shapes, and generates derived functions that send HTTP work to a separate
Worker. The Broker is the only component that connects to the allowed offchain
service; it checks the host, port and resolved address before connecting.

## Included

- `pbl/transform.py`: pinned SDK source analysis and function generation.
- `generated/`: generated sync and async functions, hashes, and upstream MIT license.
- `pbl/integration.py` and `pbl/worker_client.py`: backend SDK binding and Worker IPC.
- `pbl/worker.py`, `pbl/broker.py`, `pbl/protocol.py`, `pbl/stream_protocol.py`:
  isolated fetch path and bounded responses.
- `k8s/namespace-policy.yaml`: Cilium network policy for the Worker and Broker.

## Use

Install the pinned dependencies with Python 3.12, then regenerate the SDK-derived
functions to verify that the installed SDK has the expected source:

```bash
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m pbl.transform
```

Run the Broker with `ALLOWED_HOST`, `ALLOWED_PORT` and comma-separated
`ALLOWED_IPS`, and run the Worker with `BROKER_URL`. Set `WORKER_URL` in the
Backend and call `pbl.integration.install_generated()` before its web3.py
`eth_call` path. The services use `PORT=8080` by default. Deploy the Worker and
Broker as separate Pods with the labels and network policy in
`k8s/namespace-policy.yaml`; process separation alone does not enforce the
network boundary.

The generated functions contain code derived from web3.py under its MIT
license, preserved in `generated/LICENSE.web3.txt`. This folder omits the
experiment fixtures, comparison baselines, evaluation results, local cluster
credentials, and third-party application checkout.
