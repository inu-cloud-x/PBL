# Phase 2 — PASS

Official advisory and actual release source were checked. The method resides in HFClient, while Channel has its own readObject hook. Client-side object processing precedes the Channel cast; peer/orderer flaws are not inferred. NVD content could not be retrieved, so no NVD-specific assertion is made.

M1/M4: real SDK restoration and ledger operations succeeded in Kubernetes. M2: a side-effect-free, data-only Serializable fixture reaches ClassCastException in the baseline; separate observation records its class. M3: damaged header yields StreamCorruptedException. D1's later REJECTED result is native policy enforcement, not an RCE reproduction.

See `docs/motivating_example.md`, `sources/`, `evaluation/E1_deserialization/baseline/`, and `evaluation/raw/e1-*.json`.
