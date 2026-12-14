# Next Codex Session — KubeChainGuard submission handoff

마감: **2026-11-29(일) KST**. 전용 프로젝트 `/home/cclab/kubechainguard`; Private 개인 저장소 <https://github.com/MPEffinc/kubechainguard>. CP0~CP4 구현 및 CP5 방어 실험은 완료됐고, 최종 보고서·발표 자료·시연/제출 안내도 작성했다. 최종 Commit SHA, 원격 상태, GitHub Actions 결과는 작업 시작 시 `git status -sb`, `git log -1`, `git ls-remote origin refs/heads/main`, `gh run list --limit 5`로 새로 확인한다. 이전 세션의 SHA만 신뢰하지 않는다.

## 실제 결과

- CP4: `results/cp4-evaluation.json`의 60/60 VALID(정상/공격 각 30). B0 TP20/FN10, B1 TP15/FN15, B2/P TP30/FP0/TN30/FN0. X01 A4 5/5, 잘못된 연결 0. CP4 원본 SHA는 `results/cp5-defense-summary.json`에 동결했다. **`make evaluate`를 실행하면 새 에피소드가 누적될 수 있다.**
- CP5: `results/cp5-defense.json`의 D0/D1/D2/D1+D2/기유출 키 각 3회, 15/15 VALID. D0·기유출 키만 무단 100 TEST 3/3, 나머지는 0/3. 정상 승인 10 TEST는 전 조건 3/3, 웹 Pod Wallet 출금은 401. 상세는 `docs/CP5_DEFENSE_EVALUATION.md`.
- 최종 상태: 전용 `kind-kubechainguard`의 dApp `automountServiceAccountToken=false`, 취약 wallet Role/RoleBinding 제거, `web-sa` get/list/watch 거부. 기존 `sregym-lab`은 보존.

## 바로 검토할 자료

- `README.md`와 `docs/FINAL_REPORT.md`: 배경, 출처, 구조, 지표, 경계 및 재현 절차.
- `presentation/KubeChainGuard.pptx`(편집 가능 11장), `presentation/KubeChainGuard.pdf`(11쪽), `presentation/preview.png`.
- `docs/PRESENTATION_SCRIPT.md`와 `docs/DEMO_RUNBOOK.md`: 5~7분 발표 및 Recorded Demo. 영상은 만들지 않았다.
- `docs/SUBMISSION_CHECKLIST.md`: 정확한 URL, 자료 목록, Private 접근 및 사용자 제출 단계.

## 검증 명령과 주의

`make verify-final`은 `make check`(Python 30 tests), Forge 4 tests, CP4/CP5 결과 재계산, 문서·PPTX/PDF·링크, 비밀 검사, 전용 클러스터 상태를 확인한다. 전용 kubeconfig는 `.runtime/kubeconfig`에 있다. `make report`/`make report-defense`는 저장된 요약 재계산이다. `make test-normal`, `make test-attack`, `make evaluate*`, `make test-defense*`, `make reset-lab`은 전용 체인/승인 상태를 바꾸거나 결과를 추가할 수 있으므로 동결 자료가 필요한 현재 작업 디렉터리에서는 실행하지 않는다. 다른 클러스터와 저장소를 건드리지 않는다. 키·JWT·kubeconfig·원본 감사/SQLite는 Git 제외 `.runtime`에만 둔다.

발표 자료 수정 시 `presentation/README.md`의 생성 절차를 참고한다. 보고서가 강조하는 제한: P와 B2의 이진 지표 동일, X01은 실험용 `episode_id`와 체인 UUID 의존, K01/K02는 알려진 주체/자원 특화, N6은 오프라인 승인 수집 지연이고 실시간 경보 지연 측정이 아님. CP5의 K01 LIST/WATCH 수정은 CP4 수치에 소급 반영하지 않는다. 과목 시트 수정·제출 시스템 업로드·Private collaborator 초대·Public 전환은 별도 사용자 지시/직접 조치가 필요하다.
