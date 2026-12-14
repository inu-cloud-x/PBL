# PCS — Pod 내부 행위 탐지 시스템 (Category 1, Falco)

실무클라우드보안 PBL Category 1 확장 작업이다. 기본 레포의 `category1/` 룰과 시나리오는 그대로 두고 이 디렉터리에 탐지 시스템과 평가 파이프라인을 추가했다.

**핵심 주장.** 기본 룰은 시나리오 문자열(명령어 이름, 파일 경로, 컨테이너 이름)에 과적합되어 있다.
행위 기반 룰(Layer 1)과 프로세스 출처 구분(Layer 2)과 Pod 단위 상관분석(Layer 3)으로 일반화하고, 공격 변형과 정상 변형으로 오탐·미탐을 정량 비교한다.

| 계층 | 위치 | 역할 |
|---|---|---|
| Layer 1 행위 기반 룰 | `rules/pcs-rules.yaml` | 무엇을 건드렸나. 경로·syscall·실행 위치로 탐지, 도구 이름과 무관 |
| Layer 2 lineage | `rules/pcs-rules.yaml` (`pcs_app_lineage` 매크로) | 누가 했나. 엔트리포인트 계열과 `kubectl exec` 셸 계열 구분 |
| Layer 3 상관분석기 | `correlator/correlator.py` | 얼마나 이어졌나. Pod 별 윈도우에서 킬체인 단계 점수 → INFO / SUSPICIOUS / ATTACK |

설계 근거는 [`docs/design.md`](docs/design.md), 오탐·미탐 분석과 한계는 [`docs/fp_fn_analysis.md`](docs/fp_fn_analysis.md), 실측 결과는 [`results/summary.md`](results/summary.md)에 있다.

## 디렉터리

```
pcs/
├── rules/pcs-rules.yaml        # PCS 룰 원본 (Layer 1+2)
├── falco-values-pcs.yaml       # build_values.sh 가 생성하는 Helm values (customRules.pcs_rules.yaml)
├── build_values.sh             # 룰 → values 변환
├── apply_rules.sh              # PBL + PCS 룰 동시 로드, Falco 재시작, 로드 에러 확인
├── validate_rules.sh           # (선택) docker 로 falco -V 사전 검증
├── scenarios/                  # 확장 시나리오 (abnormal_4~7, chain, normal_2~4)
├── workload-ext/               # normal_2, normal_4 용 추가 Deployment
├── correlator/correlator.py    # Layer 3
├── RUNBOOK.md                  # 깨끗한 Ubuntu 22.04 VM 에서 실측까지 복붙 가이드
├── eval/scenarios.txt          # runner / smoke 공용 시나리오 목록
├── eval/smoke_test.sh          # 본 실행 전 10분 점검 (+ smoke_report.py)
├── eval/runner.sh              # 반복 실행 + ground truth(runs.csv)
├── eval/collect_logs.sh        # Falco 로그 → falco_raw.jsonl
├── eval/evaluate.py            # 구성별 지표, 매트릭스, 그림
├── tests/make_fixture.py       # 코드 스모크 테스트용 합성 데이터 (결과로 쓰지 않음)
├── results/                    # 실측 결과 (커밋)
└── docs/
```

## 실행 순서

VM 에서 처음부터 실행하는 전체 절차와 에러 대처는 [`RUNBOOK.md`](RUNBOOK.md)에 있다. 아래는 요약이다.

```bash
cd Practical-Cloud-Security-PBL
./install.sh                         # kind + Cilium + Falco + workload

# 1) 룰 적용 (PBL 룰 유지 + PCS 룰 추가)
./pcs/validate_rules.sh              # 선택: falco -V 사전 검증
./pcs/apply_rules.sh                 # helm upgrade → 재시작 → 로드 에러 확인

# 2) 스모크 테스트 (12 시나리오 × 1회, 룰 로드·이벤트 수·lineage 확인)
./pcs/eval/smoke_test.sh            # -> pcs/results/smoke/report.md

# 3) 상관분석기 (실시간)
kubectl logs -n falco -l app.kubernetes.io/name=falco -c falco -f --max-log-requests=10 \
  | python3 pcs/correlator/correlator.py - --follow --window 300

# 4) 평가 (14 시나리오 × 5회, 실행 간격 65초 → 약 95분)
REPEAT=5 GAP=65 ./pcs/eval/runner.sh
python3 pcs/eval/evaluate.py --window 60 --slides
```

`--slides`를 주면 `results/slides/`에 발표 본표(Baseline / PCS 룰 / PCS 룰 + 상관분석기 3개 구성)와 lineage 슬라이드(`lineage_slide.md`, `figures/lineage_ablation.png`)를 따로 만든다. 6개 구성 전체 비교는 `summary.md`에 부록용으로 남는다.

runner 는 시나리오 실행마다 Falco 로그를 수집한다(kubelet 로그 회전 20Mi 대비). 수집 건수와 회전 의심 여부는 `results/collect_log.csv`, 노드 로그 파일 크기 변화는 `results/rotation.log`에 남는다.

`evaluate.py`는 `results/`에 `summary.md`, `metrics.csv`, `detection_matrix.csv`, `alert_volume.csv`, `window_sensitivity.csv`, `rule_hits.csv`, `per_run.csv`, `correlator/alerts.{json,csv}`, `figures/*.png`를 만든다.

## 비교 구성

| 구성 | 탐지 판정 |
|---|---|
| Baseline | 기본 공격 룰(`PBL OpenMetadata *`) 1건 이상 |
| Falco 기본 룰셋 (참고) | stock 룰 Notice 이상 1건 이상 |
| PCS L1 only | PCS 룰 + 앱 계열 Informational 이벤트까지 경보 (Layer 2 제거 ablation) |
| PCS Rules (L1+L2) | PCS 룰 Notice 이상 1건 이상 |
| PCS + Correlator | 상관분석 등급 SUSPICIOUS 이상 (ATTACK 기준도 따로 보고) |

## 시나리오

| 이름 | 라벨 | 내용 |
|---|---|---|
| normal (원본) | normal | 설정 읽기, /tmp 작업, curl health check |
| normal_2 | normal | 앱 엔트리포인트가 5초마다 SA 토큰 읽기 |
| normal_3 | normal | 운영자 exec 디버깅 (env, id, uname, ps, df) |
| normal_4 | normal | 엔트리포인트가 /tmp 초기화 스크립트 생성·chmod·실행 |
| abnormal_1~3 (원본) | attack | 환경변수·자격증명 정찰 / 토큰 읽기 / 페이로드 실행 |
| abnormal_4 | attack | 토큰을 head·base64·dd·sh·od·curl file:// 로, 여러 컨테이너에서 읽기 |
| abnormal_5 | attack | /dev/shm 숨김 스크립트 `sh x`·`./x` 실행, /var/tmp 바이너리 drop 실행 |
| abnormal_6 | attack | printenv, /proc/self/environ, strings, find, stat, test -r |
| abnormal_7 | attack | 토큰·환경변수를 기본 룰의 "정상" 경로에 기록 (위장) |
| abnormal_chain | attack | 한 Pod 에서 정찰 → 토큰 → 실행 연쇄 |
| heldout_1 | attack (held-out) | db Pod 에서 tail·awk·xxd·tar -h 로 토큰 접근, tr·xargs 로 environ 확인 |
| heldout_2 | attack (held-out) | `sh < 파일`, `. 파일`, `awk system()`, `hush 파일`, /tmp 심볼릭 링크로 애플릿 실행 |

held-out 두 개는 PCS 룰을 동결(커밋)한 뒤에 만든 시나리오다. 평가표에서 "설계 시 본 시나리오"와 따로 집계한다.
runner 는 시작할 때 저장소 룰과 클러스터에 배포된 룰의 해시를 비교해 `results/rules_freeze.txt`에 남기고 다르면 멈춘다.
이미지(busybox, curl)에 python3·perl 이 없어 인터프리터 인라인 실행은 이미지에 있는 방식으로 구성했다.

모든 시나리오는 외부 네트워크 연결, 실제 악성코드, 리버스셸 없이 로컬 파일·프로세스 행위만 시뮬레이션하고 실행 후 정리한다.

## 검증 환경

- Falco 0.45.2 (Helm chart 9.2.2), modern_ebpf 드라이버, container 플러그인
- kind (control-plane 1, worker 2), Cilium 1.16.3
- 룰 필드·이벤트 이름은 Falco 0.45.2 배포본(바이너리 문자열, 기본 룰 파일)에서 존재를 확인했다. 클러스터 로드 결과는 `apply_rules.sh` 출력으로 확인한다.
