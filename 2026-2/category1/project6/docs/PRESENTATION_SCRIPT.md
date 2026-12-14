# KubeChainGuard 발표 대본 (약 6분)

슬라이드 파일: [KubeChainGuard.pptx](../presentation/KubeChainGuard.pptx). 숫자는 [CP4](../results/cp4-summary.json)와 [CP5](../results/cp5-defense-summary.json)에서 확인했다. 영상은 아직 제작하지 않았다.

## 1. Title — 20초

“KubeChainGuard는 Kubernetes 지갑 서비스에서 서비스 계정 자격증명 오용이 실제 테스트 토큰 이전으로 이어지는지, 그리고 서로 다른 로그로 이를 어떻게 판단할 수 있는지 검증한 프로젝트입니다. 전용 로컬 클러스터와 TEST 토큰만 사용했습니다.”

## 2. Background & Motivation — 30초

“Kubernetes 감사 로그에는 API 요청 주체와 Secret 접근 여부가 보입니다. 반면 온체인 Transfer에는 돈의 이동이 보이지만 업무 승인이 있었는지는 보이지 않습니다. 어느 한 로그만 보면 한쪽 사실을 놓칩니다. 이 관측 공백을 세 소스로 비교했습니다.”

## 3. Real-World Incident — 35초

“Unit 42는 2025년 암호화폐 거래소 사례에서 개발자 클라우드 세션을 이용한 악성 파드 배포, 높은 권한의 서비스 계정 토큰 노출, Secret 열거와 금융 시스템으로의 확장을 기술합니다. 저희는 그 사건 자체를 재현하지 않았습니다. Treasury Secret에서 키를 얻어 ERC-20 TEST를 직접 보내는 경로는 교육용으로 별도 설계한 변형 PoC입니다.” 출처: [Unit 42](https://unit42.paloaltonetworks.com/modern-kubernetes-threats/).

## 4. Problem Statement & Need — 30초

“질문은 세 가지입니다. Secret 접근을 신원과 자원으로 분리할 수 있는가, 승인과 실제 이전을 맞춰 Audit의 공백을 메울 수 있는가, 그리고 단순 경보 합집합보다 상관분석이 무엇을 더 설명하는가입니다. 마지막 질문의 답을 탐지율 개선으로 미리 정하지 않았습니다.”

## 5. Threat Model — 35초

“공격자는 웹 파드에서 코드를 실행한다고 가정합니다. 이 시작점은 관리자 kubectl exec로 모의했고 실제 RCE를 만들지 않았습니다. 기본 웹 SA에는 wallet Secret 권한이 없습니다. 취약 실험에서만 좁은 RoleBinding을 켭니다. 공격 성공은 200 응답이 아니라, 승인 없는 100 TEST 이전의 receipt·Transfer·잔액 변화로 판정합니다.”

## 6. Kubernetes + Blockchain Testbed — 35초

“웹 dApp은 조회만, Wallet API는 관리자 승인 출금을 담당합니다. Anvil은 로컬 체인이고 DemoToken 1,000 TEST가 Treasury에 있습니다. 정상 출금은 거래 해시를 SQLite에 먼저 승인으로 기록합니다. Audit Metadata, 승인 DB, 체인 Transfer를 각각 읽고 다음 초기화 전에 수집합니다.”

## 7. Attack PoC — 35초

“D0 취약 기준선에서는 웹 파드의 SA 토큰과 잘못된 RBAC로 Secret GET 200이 발생했습니다. Wallet API 승인 없이 100 TEST가 Treasury에서 Attacker로 옮겨졌습니다. [Recorded Demo](../presentation/recorded-demo.json) 카드에는 실제 실행의 잔액 1,000→900과 0→100이 있습니다. 키 값은 화면에 표시하지 않습니다.”

## 8. Detection Engine Architecture — 35초

“K01은 Secret 접근, K02는 반복 열거, B01은 승인과 맞지 않는 성공 Transfer입니다. X01은 성공 Secret 접근과 무승인 이전을 같은 실험 에피소드·체인 UUID·Treasury에서 연결합니다. 운영 환경에는 실험용 episode ID가 자동으로 없으므로, 이 연결 성능을 운영 자동 사건 식별 능력으로 확대할 수 없습니다.”

## 9. Evaluation Results — 45초

“정상 6종과 공격 6종을 각 5회, 총 60회 새 체인에서 실행했습니다. B0는 공격 30개 중 20개, B1은 15개, 단순 합집합 B2와 제안 구성 P는 30개를 탐지했고 정상 30개에서 경보가 없었습니다. P의 Precision/Recall은 B2와 같습니다. X01은 A4 5/5를 묶었고 잘못된 연결은 0건입니다. 이 수치는 통제된 로컬 데이터에 한정됩니다.”

## 10. Defense Validation & Limitations — 45초

“방어 5개 조건을 각 3회 실행했습니다. 토큰 마운트 차단 D1은 RBAC가 취약해도 파드에 자격증명이 없어 공격이 멈췄습니다. 최소 권한 D2는 토큰이 있어도 Secret 요청을 403으로 막았습니다. 두 방어 모두 정상 10 TEST 승인 출금은 3/3 유지했습니다. 그러나 이미 탈취한 Treasury 키로는 직접 100 TEST 이전이 3/3 가능했습니다. 방어 경계가 다릅니다.”

## 11. Conclusion — 25초

“교차 소스 결합은 이 실험에서 Audit 단독과 체인 단독의 공백을 메웠습니다. 상관관계는 이진 탐지율보다 사건 설명을 보탰습니다. 방어는 신규 Secret 획득 경로를 차단했지만 기유출 키는 키 교체·별도 거래 통제가 필요합니다. 실시간 탐지 지연, 블록 재조직, 고부하·다중 클러스터 성능은 아직 측정하지 않았습니다.”

총 약 6분. 발표 도중 실제 클러스터를 재실행하면 [시연 안내](DEMO_RUNBOOK.md)의 초기화 경고와 기록/라이브 구분을 따른다.
