# Verified references

The five requested works and one directly relevant Java deserialization study were rechecked against conference pages, original papers and publisher-deposited metadata. Native APIs and the SIG Security engineering document are clearly identified separately from peer-reviewed research. Access records, PDFs/HTML and hashes are in `source_verification.json` and `sources/`.

## DeseriGuard

Automatic Policy Synthesis and Enforcement for Protecting Untrusted Deserialization. Quan Zhang, Yiwen Xu, Zijing Yin, Chijin Zhou, Yu Jiang. NDSS, 2024. [Official source](https://www.ndss-symposium.org/ndss-paper/automatic-policy-synthesis-and-enforcement-for-protecting-untrusted-deserialization/).

Semantic property-tree analysis, allowlist synthesis, Java-agent enforcement. Evaluation scope: 12 vulnerabilities; 109 developer policies; application tests. P1/A1 precedent; ChannelGuard uses manual review and native filtering. This prototype implements no semantic policy synthesis or Java agent. The reported paper overhead is not transferred to our workloads.

## FLASH

Precise and Effective Gadget Chain Mining through Deserialization Guided Call Graph Construction. Yiheng Zhang, Ming Wen, Shunjie Liu, Dongjie He, Hai Jin. USENIX Security, 2025. [Official source](https://www.usenix.org/conference/usenixsecurity25/presentation/zhang-yiheng).

Deserialization controllability and hybrid-dispatch call graphs. Evaluation scope: 30 Java applications; gadget-chain discovery evaluation. P1 analysis context; discovery rather than our runtime enforcement. ChannelGuard mines or executes no gadget chain. Our data-only fixture corpus does not reproduce FLASH evaluation.

## in-toto

in-toto: Providing farm-to-table guarantees for bits and bytes. Santiago Torres-Arias, Hammad Afzali, Trishank Karthik Kuppusamy, Reza Curtmola, Justin Cappos. USENIX Security, 2019. [Official source](https://www.usenix.org/conference/usenixsecurity19/presentation/torres-arias).

Authenticated software-supply-chain steps and provenance verification. Evaluation scope: 30 supply-chain compromises; cloud/hybrid deployments. P2/A2 provenance context; our D2 approves one static artifact. D2 is not an in-toto implementation and verifies no entire build pipeline or distributed signing workflow.

## K8s manifest study

Security Misconfigurations in Open Source Kubernetes Manifests: An Empirical Study. Akond Rahman, Shazibul Islam Shamim, Dibyendu Brinto Bose, Rahul Pandita. ACM Transactions on Software Engineering and Methodology, 2023. [Official source](https://doi.org/10.1145/3579639).

Empirical taxonomy and static SLI-KUBE manifest analysis. Evaluation scope: 2,039 manifests; 92 repositories; 11 misconfiguration categories. P3 motivation; manifest analysis versus live admission. The study does not establish that recreating a correctly templated Pod loses settings.

## Hyperledger Fabric

Hyperledger Fabric: A Distributed Operating System for Permissioned Blockchains. Elli Androulaki, Artem Barger, Vita Bortnikov, Christian Cachin, Konstantinos Christidis, Angelo De Caro, David Enyeart, Christopher Ferris, Gennady Laventman, Yacov Manevich, Srinivasan Muralidharan, Chet Murthy, Binh Nguyen, Manish Sethi, Gari Singh, Keith Smith, Alessandro Sorniotti, Chrysoula Stathakopoulou, Marko Vukolić, Sharon Weed Cocco, Jason Yellick. Proceedings of the Thirteenth EuroSys Conference, 2018. [Official source](https://doi.org/10.1145/3190508.3190538).

Permissioned membership and execute/order/validate architecture. Evaluation scope: Fabric architecture and blockchain scalability experiments. Real substrate; our client security does not alter consensus. The paper benchmarks a different system/workload; its throughput is not comparable to our sequential transfer/query TPS.

## Java deserialization study

An In-depth Study of Java Deserialization Remote-Code Execution Exploits and Vulnerabilities. Imen Sayar, Alexandre Bartel, Eric Bodden, Yves Le Traon. ACM Transactions on Software Engineering and Methodology, 2023. [Official source](https://doi.org/10.1145/3554732).

Empirical analysis of dependencies, gadgets and CVE patching. Evaluation scope: 19 exploits, 256,515 experiments and 104 CVEs. P1 risk context; reinforces version-specific review. This is an empirical security study, not the runtime protection implemented here. No exploit corpus is executed in ChannelGuard.

## Java native filters

Java SE 17 ObjectInputFilter and ObjectInputStream documentation. Oracle. Official Java API documentation, 2026. [Official source](https://docs.oracle.com/en/java/javase/17/docs/api/java.base/java/io/ObjectInputFilter.html).

Native class/graph limits and context-selected filter factories. Evaluation scope: API specification; separately exercised in this prototype. Underlying D1 mechanism; not a competing new primitive. No application policy synthesis or artifact approval is supplied automatically. Concrete String objects do not invoke the native filter; the SDK post-read cast rejects our String fixture.

## Kubernetes admission

Dynamic Admission Control (Kubernetes v1.32 documentation). Kubernetes Authors. Official Kubernetes documentation, 2026. [Official source](https://v1-32.docs.kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/).

TLS mutation/validation callbacks and configurable failure policy. Evaluation scope: Native control-plane API; real v1.32.2 tests here. Underlying D3 extension point; our controller supplies rules. Generic admission does not infer the required Java/Fabric policy. Runtime protection is separately checked before service binding.

## Admission threat model

Kubernetes Admission Control Threat Model. Kubernetes SIG Security. Official SIG Security engineering document, 2026. [Official source](https://github.com/kubernetes/sig-security/blob/main/sig-security-docs/papers/admission-control/kubernetes-admission-control-threat-model.md).

Threat analysis of admission infrastructure and policy rules. Evaluation scope: Engineering threat model, not a controlled benchmark. P3 trust and availability assumptions. Used as threat-model guidance, not cited as an empirical superiority baseline or a peer-reviewed paper.

## Metadata and interpretation notes

The Java study has an author version dated 2022; publisher metadata identifies the final TOSEM 32(1) article in 2023. It is listed as 2023 here. Publication versus access dates are distinguished: the year shown for technical documentation is this verification/access year, not a new research publication year. ACM full pages were previously inaccessible; publisher-deposited Crossref records and open author papers are preserved as primary alternatives. An institution-page download timeout is logged and not treated as successful retrieval.

The [official Fabric SDK advisory](https://github.com/advisories/GHSA-prf8-cf2x-rhx7) recommends migration to [Fabric Gateway](https://hyperledger.github.io/fabric-gateway/). ChannelGuard is a bridge for retained legacy clients, not the fundamental migration remedy. No claim of inventing Java filtering, signatures or Kubernetes admission is made.
