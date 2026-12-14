# Phase 1 — PASS

Real Kubernetes deployments: Fabric 2.5.12 orderer, Org1 peer, Org2 peer; Fabric CA 1.5.15; external chaincode server using official Asset Transfer Basic logic; Legacy Java SDK 2.2.26 client under Temurin Java 17. Test MSPs and TLS certificates are cryptogen-generated project identities. CA enrollment is not used.

Both peers joined channel-a and channel-b, and both organizations installed/approved the external chaincode package. Each channel has its own committed definition and separate ledger seed. SDK-generated transactions have valid commit events and txids. CreateAsset, UpdateAsset, TransferAsset and ReadAsset returned the expected final owner/size; querying the other channel's seed failed as expected.

Serialized initialized channels reside on project local persistent volumes. Client replacement reuses those same byte artifacts; `phase1-pod-recreation-smoke.log` records subsequent successful transactions. All images are digest-pinned in `environment/kubernetes/images.lock.json`.

Evidence: `fabric-channels-final.log`, `chaincode-deploy-verified.log`, `phase1-client.log`, `phase1-smoke.log`, `phase1-pod-recreation-smoke.log`, `.state/work/phase1-transactions.json`, `.state/work/smoke-B0.json`. Source manifests and scripts are in `environment/kubernetes/` and `scripts/`.

Initial failures: missing Orderer capability in generated channel configuration; rejected join left a project test peer ledger partially created. Only this project's new emptyDir-backed peer/orderer pods were recreated before retry. A Java SDK helper call absent from the actual API was corrected at compilation. No existing workload or volume was changed. Peer/orderer ledger persistence across their own replacement is outside this client-lifecycle prototype; their test storage is emptyDir.
