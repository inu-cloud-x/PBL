# Final implementation report

**PASS — real Kubernetes/Fabric ChannelGuard prototype.** 2026-11-29T05:26:17.066586+00:00

## Implemented system

| Problem–Approach–Detail | Implemented component | Main files and functions |
|---|---|---|
| P1–A1–D1 | Context-specific native object filtering | `channelguard/deserialization-enforcer/src/lab/channelguard/Enforcer.java`: install, scoped, restore, boundedRead; reviewed `policies/deserialization/approved.json` |
| P2–A2–D2 | Signed artifact integrity and approval | `channelguard/integrity-verifier/src/lab/channelguard/Integrity.java`: canonical, verify, restore; `scripts/sign_artifacts.py`; manifest schema and separate trusted context |
| P3–A3–D3 | Namespace-scoped lifecycle protection | `channelguard/security-controller/main.go`: mutate, validate, handler; `scripts/deploy_controller.py`; runtime Main.serve |

The original Fabric SDK JAR and source are unchanged. The new application wraps its byte-array restoration API, adds startup gating, exposes readiness/asset/transaction/test-benchmark routes, and supplies a dedicated test identity. No javaagent or SDK patch is required. JEP 415's filter factory supplies the native check to the stream created inside HFClient. A ThreadLocal confines D1 to this synchronous restoration context and any pre-existing filter remains reject-dominantly merged.

The trusted preparation process initializes/serializes real A/B Channels. A fixed-schema sorted-key UTF-8 JSON manifest binds SHA-256 bytes, application, namespace, channel, organization, SDK version and exact revision; Ed25519 signs the complete canonical bytes. Runtime receives only the verification public key and an independently stored trusted context. D2 rejects malformed/ambiguous metadata, signature/hash/context/revision failures, forwards the same bounded byte array into D1+SDK, then checks the actual restored name. Org1MSP's test client identity is configured independently from artifact metadata.

D3 approves the digest-pinned Java base image and an archive SHA anchored in policy storage. Its init container verifies/extracts the local PV application bundle; the application mounts extracted code read-only. This is the concrete adaptation for missing Docker/image-build access. Local PVs persist artifact data and pin client replicas to master. No dynamic storage provisioner, ingress, cert-manager, Docker socket or global runtime configuration is installed. TLS webhook certificates, controller executable and policy reside in the project system namespace. No Pod needs Kubernetes API credentials.

Execution: trusted real artifact preparation → signing/policy preparation → Pod mutation → final validation → verified bundle init → D1 factory and policy initialization → D2 verification → scoped SDK restoration → restored-name check → channel initialize and real seed query → bind HTTP service → Ready. Socket creation occurs after successful security and ledger checks; readiness alone is not relied upon for enforcement.

Automated: exact Pod settings injection/validation, fail-closed admission, byte approval/restoration, startup gating, lifecycle scenarios, measurements/figures, result aggregation. Manual/trusted: class review, static signing approval/revision/key configuration, selecting the authorized context/node/local paths, and invoking explicit cleanup. Candidate class collection never automatically approves classes.

## Runtime and limits

Real Fabric 2.5.12 orderer + two organization peers, running Fabric CA 1.5.15, official Asset Transfer Basic logic with a small CCAAS server entry point, Legacy Java SDK 2.2.26 and Java 17. Full versions, image digests, source commit and hashes are in `version_manifest.json`; actual Pod image IDs and resources are in the saved startup/network state.

CA enrollment is not used; cryptogen creates dedicated test MSPs. Peer/orderer emptyDir ledgers do not survive their own replacement, while client artifacts do survive client replacement. External chaincode transport is plaintext inside namespace network isolation; peer/orderer TLS is enabled. This is a single-orderer experimental topology, not a production/high-availability network. D3 protects the configured Namespace's admission events and does not retrofit arbitrary older Pods; baseline clients were retired before activation.

The allowlist is manually reviewed for three observed normal configurations and does not enforce all object invariants or String content. D2 is static approval, without distributed signing, key rotation, expiry or rollback history beyond exact approved revision. Admin/kernel/JVM compromise and arbitrary gadget/RCE execution are excluded. Policy/bundle/key storage and the approved application are trusted. Native filtering and artifact signing are existing mechanisms; the integration is the contribution claimed here.

Code and validation inventory: `client/src/`, `channelguard/`, `environment/fabric/chaincode/`, `environment/kubernetes/`, `policies/`, `scripts/`, 11 Java unit tests, 5 Go tests, live E1–E4 data and final regression. The final source/file hashes are saved separately for review.
