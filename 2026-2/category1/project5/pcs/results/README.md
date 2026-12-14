# results

실제 테스트베드에서 생성한 결과만 둔다.

1. `REPEAT=5 GAP=65 ../eval/runner.sh` → `runs.csv`, `falco_raw.jsonl`
2. `python3 ../eval/evaluate.py --window 60` → `summary.md`, `*.csv`, `figures/`, `correlator/`

`tests/make_fixture.py`의 합성 데이터 결과는 여기에 넣지 않는다.
