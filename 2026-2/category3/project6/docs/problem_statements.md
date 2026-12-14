# Problems, approaches and details

| Problem | Approach | Detail | Independent evidence |
|---|---|---|---|
| P1: Unsafe Channel deserialization | A1: Context-aware deserialization protection | D1: Channel Deserialization Enforcer | B0/B1 versus B2; actual native filter callbacks and benign rejections |
| P2: Untrusted Channel state restoration | A2: Verified Channel state restoration | D2: Channel Integrity Verifier | Valid Channel B passes D1 but fails A's approved context; actual wrong-ledger observation |
| P3: Inconsistent protection across Pod lifecycles | A3: Lifecycle-aware enforcement | D3: Kubernetes Security Controller | Correct manual templates persist; a new omitted startup configuration is automatically repaired or rejected |

P2/P3 are independent application/deployment problems, not additional CVEs. The prototype integrates established native filtering, signatures, and Kubernetes admission for retained legacy Fabric clients. It makes no claim of inventing deserialization filtering or automatically synthesizing a semantically complete policy.
