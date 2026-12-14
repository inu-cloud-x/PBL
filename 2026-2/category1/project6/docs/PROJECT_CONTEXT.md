# Project Context

- 기한: 2026-11-29 KST. 2026-11-26에 Phase 0, 이후 3일간 핵심 구현·평가·제출을 계획한다.
- 교수 과제: 실제 클라우드 공격 재현, 탐지 규칙 구현, 정상/공격 구분, 판단 근거, FP/FN 분석, GitHub 저장소·발표 자료·영상 제출.
- 본 프로젝트: 로컬 Kubernetes에 실제 EVM 기반 지갑 서비스를 배포하고 실험용 Secret 유출을 통한 ERC-20 무단 송금과 교차 계층 탐지를 검증한다. 논문의 신규성이나 실제 사건의 개인키 탈취를 주장하지 않는다.
- 범위: 전용 kind 클러스터, Anvil chainId 31337, DemoToken, dApp/Wallet API, 로컬 시험 계정, 탐지/평가. 공개 체인·실제 자산·외부 스캔·운영 서비스 접근은 제외.
- 핵심 질문: RQ1 서비스 계정과 리소스 맥락이 단일 API 규칙의 오탐을 줄이는가? RQ2 승인 기록과 온체인 거래가 감사 로그 단독의 관측 공백을 메우는가? RQ3 교차 계층 상관분석이 단순 경보 결합 이상의 사건 맥락을 제공하는가?
- [원 PBL](https://github.com/cclab-inu/Practical-Cloud-Security-PBL), [Category 3](https://github.com/cclab-inu/Practical-Cloud-Security-PBL/tree/main/category3), [Kubernetes 감사 공식 문서](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/), [ServiceAccount](https://kubernetes.io/docs/concepts/security/service-accounts/), [RBAC](https://kubernetes.io/docs/reference/access-authn-authz/rbac/).
- [Unit 42 2026 보고서](https://unit42.paloaltonetworks.com/modern-kubernetes-threats/)는 2025년 거래소에서 Kubernetes 신원 오용과 금융 백엔드 확장을 기술한다. 이번 개인키 Secret 탈취·직접 ERC-20 전송은 프로젝트의 변형 PoC이며 보고서에 입증된 사건 경로로 취급하지 않는다.
- 선행 비교 대상: [Falco k8saudit](https://falco.org/docs/concepts/event-sources/plugins/k8s-audit/), [K8NTEXT](https://www.usenix.org/conference/usenixsecurity24/presentation/chen-k8ntext), [Google Cloud 위협 보고](https://cloud.google.com/blog/topics/threat-intelligence). 구체적인 규칙/논문/보고서 주장은 해당 자료를 Phase 4에서 확인한 뒤 기준선에 반영한다.
