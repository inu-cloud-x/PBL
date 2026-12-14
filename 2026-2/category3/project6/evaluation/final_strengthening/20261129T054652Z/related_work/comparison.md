# Scope-aware related-work comparison

This is a descriptive comparison, not an O/X superiority ranking. Capabilities outside a publication’s evaluated environment are not inferred to be impossible.

| System | Mechanism | Evaluated environment / scope | Relation |
|---|---|---|---|
| DeseriGuard | Semantic property-tree analysis, allowlist synthesis, Java-agent enforcement | 12 vulnerabilities; 109 developer policies; application tests | P1/A1 precedent; ChannelGuard uses manual review and native filtering |
| FLASH | Deserialization controllability and hybrid-dispatch call graphs | 30 Java applications; gadget-chain discovery evaluation | P1 analysis context; discovery rather than our runtime enforcement |
| in-toto | Authenticated software-supply-chain steps and provenance verification | 30 supply-chain compromises; cloud/hybrid deployments | P2/A2 provenance context; our D2 approves one static artifact |
| K8s manifest study | Empirical taxonomy and static SLI-KUBE manifest analysis | 2,039 manifests; 92 repositories; 11 misconfiguration categories | P3 motivation; manifest analysis versus live admission |
| Hyperledger Fabric | Permissioned membership and execute/order/validate architecture | Fabric architecture and blockchain scalability experiments | Real substrate; our client security does not alter consensus |
| Java deserialization study | Empirical analysis of dependencies, gadgets and CVE patching | 19 exploits, 256,515 experiments and 104 CVEs | P1 risk context; reinforces version-specific review |
| Java native filters | Native class/graph limits and context-selected filter factories | API specification; separately exercised in this prototype | Underlying D1 mechanism; not a competing new primitive |
| Kubernetes admission | TLS mutation/validation callbacks and configurable failure policy | Native control-plane API; real v1.32.2 tests here | Underlying D3 extension point; our controller supplies rules |
| Admission threat model | Threat analysis of admission infrastructure and policy rules | Engineering threat model, not a controlled benchmark | P3 trust and availability assumptions |

Comparison axes: native deserialization checks and context selection are supplied by Java; approved artifact bytes/context/revision are supplied by this D2 policy; live Pod settings and startup enforcement are supplied by D3. in-toto addresses broader provenance; DeseriGuard provides semantic policy synthesis not implemented here; FLASH and the Java study analyze vulnerability surfaces. The Fabric paper supplies the underlying permissioned ledger, not a client-restoration defense.

A trusted exact hash pin can provide strong approval of one fixed byte artifact, including implicitly selected context through its trusted mapping. Our lightweight hash-only comparator deliberately checks one pin and ignores metadata; its acceptance of metadata-only negative cases is a different approval predicate, not evidence that hash pinning is universally weaker. Name-only checking runs after object processing and supplies no native type policy. See the separately measured alternative results under E2.
