# Implemented architecture

```mermaid
flowchart LR
  Prep[Trusted preparation: real SDK serializes A and B] --> Sign[SHA-256 + canonical manifest + Ed25519]
  Sign --> PV[Project artifact PV]
  Req[Client Pod request] --> Mutate[D3 mutating webhook]
  Mutate --> Validate[D3 validating webhook]
  Validate --> Bundle[Init: verify bundle SHA-256 and unpack]
  Bundle --> D2[D2: signature, hash, context and revision]
  PV --> D2
  D2 --> D1[D1: scoped Java filter factory]
  D1 --> SDK[Unmodified Fabric Java SDK 2.2.26]
  SDK --> Check[Check restored name, initialize and query ledger]
  Check --> Ready[Bind service socket and become Ready]
  Ready --> Fabric[Real Kubernetes Fabric A/B ledgers]
```

Fabric services run in channelguard-fabric; admission lives in channelguard-system; all service clients in channelguard-client are protected after registration. The existing cluster is reused without context switching, ingress installation, StorageClass creation, Docker privileges, or global JVM changes. Namespace NetworkPolicies restrict Pod communications to project traffic and DNS. Webhook registration is cluster-scoped but its selector applies only to the exact project client namespace.

D3 pins the Java runtime by digest and the locally delivered application archive by SHA-256 anchored in trusted policy storage. An init container validates/extracts it to emptyDir; the application mounts the extracted classes/jars read-only. The artifact PV survives client replacement. This delivery adaptation substitutes for building a custom OCI image, unavailable without Docker; both runtime image and executable bundle are approval inputs.

The client starts no HTTP service socket before protection initialization, byte verification, scoped SDK restoration, channel identity checks, initialization and a real ledger query. Readiness reports completed protection status; it is additional observation, not the enforcement boundary.
