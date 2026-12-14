# Category 2: Hubble 연결 기록으로 Pod 내부 정찰·이동 탐지

Cilium Hubble 연결 기록으로 Pod의 내부 정찰·이동을 탐지하는 코드, 실험 데이터, 결과입니다.

## 구성

```
experiments/
├─ run_pipeline.sh     전처리부터 평가·표·그림까지 한 번에 실행
├─ capture.sh          시나리오 실행 중 Hubble 기록 수집
├─ scenarios/          정상·공격 시나리오, 수집 계획(collect.sh)
├─ detector/           전처리, 정책 위반 경보, 순차 검정, 행동 패턴 판정
├─ baseline/           비교용 단순 규칙
├─ evaluation/         평가, 표, 그림
├─ data/connections/   전처리된 연결 기록 (학습 7회, 평가 77회)
├─ data/raw-samples/   Hubble 원본 기록 샘플 21회
└─ results/            학습 결과, 평가, 표(tables/*.csv), 그림
```

## 환경

- 실습 클러스터: 저장소 루트의 `install.sh`
- Python 3 (분석은 표준 라이브러리만 사용)
- 그림: `pip install -r experiments/requirements.txt`

## 실행

저장된 연결 기록으로 평가 재현 (클러스터 불필요, 약 15초)

```bash
experiments/run_pipeline.sh
```

원본 기록 샘플로 전처리부터 실행

```bash
experiments/run_pipeline.sh --raw experiments/data/raw-samples --conns /tmp/conns --results /tmp/results
```

클러스터에서 처음부터 수집 (84회, 약 5시간)

```bash
./install.sh
cilium hubble port-forward &
experiments/scenarios/collect.sh
experiments/run_pipeline.sh --raw experiments/data/raw
```

전체 원본 기록(약 1.5GB)은 크기 때문에 저장소에 넣지 않았으며, 위 수집 절차로 다시 만들 수 있습니다.
