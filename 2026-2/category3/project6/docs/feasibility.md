# Technical feasibility (2026-11-29 UTC)

P1 → A1 → D1: unsafe SDK deserialization → context-specific native filtering → Channel Deserialization Enforcer.
P2 → A2 → D2: untrusted state restoration → signed context and revision verification → Channel Integrity Verifier.
P3 → A3 → D3: lifecycle configuration omissions → scoped admission and startup enforcement → Kubernetes Security Controller.

The [GitHub advisory](https://github.com/advisories/GHSA-prf8-cf2x-rhx7) and its downloaded API record `sources/advisory.json` identify Maven SDK versions 1.0.0 through 2.2.26, with no patched version recorded. This is a client SDK issue, not a peer/orderer or consensus flaw. The advisory's illustrative class placement differs from the actual release source: `HFClient.java:301–328` contains `deSerializeChannel(byte[])`, constructing an unfiltered ObjectInputStream and casting the result of readObject afterwards. `Channel.readObject` calls defaultReadObject. Sources are preserved in `sources/`.

The NVD URL returned no readable record through the browser; NVD details are not inferred. No exploit payload or deserialization hook is used in this project.

The published [CVE Services CNA record](https://cveawg.mitre.org/api/cve/CVE-2026-41586) was subsequently retrieved as `sources/cve-record.json` and corroborates the affected range. The Maven sources JAR was also retrieved: its HFClient source exactly matches the inspected release-tag source; `sources/HFClient-bytecode.txt` records the actual binary's readObject/cast path.

The [SDK 2.2.26 POM](https://github.com/hyperledger/fabric-sdk-java/blob/v2.2.26/pom.xml) targets Java 8 bytecode and includes Java 9+ support dependencies. That is not an official Java 17 compatibility guarantee. Actual build, restoration, and Fabric transactions under Java 17 determine project compatibility. Fabric server 2.5.12 is pinned; application channel capabilities use V2_0. SDK-to-server interoperability remains an empirical acceptance test.

[Java 17 serialization filtering](https://docs.oracle.com/en/java/javase/17/core/serialization-filtering1.html) supports a JVM filter factory, including streams constructed inside libraries. D1 uses a factory and a scoped ThreadLocal guard around the synchronous SDK byte-array API. It preserves any existing filter through reject-dominant merging. Input bytes are independently bounded before deserialization; filtering does not inspect all String contents or validate channel semantics.

[Kubernetes admission](https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/) supports TLS mutating/validating webhooks. D3 is scoped to the immutable namespace-name label of a newly created client namespace, with failurePolicy Fail. Controller resources live in a different project namespace so an outage cannot prevent their recovery.

The [official Kubernetes test network](https://github.com/hyperledger/fabric-samples/tree/main/test-network-k8s) was inspected and checked out. Its unmodified cluster initialization requires Docker/Kind, cluster ingress, storage setup, and certificate-manager assumptions unavailable here. Rather than running those global setup scripts, a minimal namespace-only deployment uses official Fabric 2.5.12 images, TLS, two organizations, an orderer, LevelDB, and the official Asset Transfer Basic contract with a CCAAS entry point. A test CA runs separately; cryptogen supplies the initial static test MSP identities. CA enrollment is not claimed.

Constraints: no Docker daemon access, no passwordless sudo, no StorageClass, existing shared cluster. Local JDK/Maven/Fabric tools install only below this directory. No existing cluster workload is deleted or reconfigured. Test artifact persistence and exact client delivery are documented with the implementation results.
