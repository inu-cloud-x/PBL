# 제출 안내 — KubeChainGuard

마감: **2026-11-29(일) KST**. 저장소는 현재 **Private**이며 정확한 주소는 <https://github.com/MPEffinc/kubechainguard>이다. PBL topics 시트와 제출 시스템에는 사용자가 이 주소를 기재한다. 외부 시트 수정과 업로드는 수행하지 않았다.

| 제출 자료 | 위치 | 상태 |
| --- | --- | --- |
| 소스·재현 안내 | [`README.md`](../README.md) | 완료 |
| 최종 실험 보고서 | [`FINAL_REPORT.md`](FINAL_REPORT.md) | 완료 |
| CP4 탐지 결과 | [`CP4_EVALUATION.md`](CP4_EVALUATION.md), [`cp4-summary.json`](../results/cp4-summary.json) | 완료; 60회 원본 동결 |
| CP5 방어 결과 | [`CP5_DEFENSE_EVALUATION.md`](CP5_DEFENSE_EVALUATION.md), [`cp5-defense-summary.json`](../results/cp5-defense-summary.json) | 완료; 별도 15회 |
| 발표 자료 | [`KubeChainGuard.pptx`](../presentation/KubeChainGuard.pptx), [`PDF`](../presentation/KubeChainGuard.pdf) | 편집 가능 PPTX 11장; PDF 11쪽 렌더 확인 |
| 시연 자료·대본 | [`DEMO_RUNBOOK.md`](DEMO_RUNBOOK.md), [`PRESENTATION_SCRIPT.md`](PRESENTATION_SCRIPT.md), [`recorded-demo.json`](../presentation/recorded-demo.json) | 기록된 실행 표시; 영상 파일 없음 |

Private 저장소 링크는 권한 없는 검토자에게 보이지 않는다. 저장소 소유자가 GitHub **Settings → Collaborators**에서 검토자의 GitHub ID를 초대하고, 상대가 초대를 수락한 뒤 접근을 확인해야 한다. Public 전환이 필요한 경우 비밀 노출·원본 로그·히스토리를 별도로 검토하고 사용자 승인 후 결정한다. 현재 저장소의 공개 상태는 변경하지 않는다.

제출 전 사용자가 직접 확인할 항목:

1. PBL topics 시트에 위 저장소 URL과 제출 자료 목록을 기록한다.
2. 검토자 GitHub ID를 확인하고 Private 접근을 부여하거나 과목에서 허용하는 별도 제출 방식을 확인한다.
3. PPTX/PDF의 화면 크기와 발표 시간(기본 5~7분)을 최종 확인한다.
4. 영상이 필수이면 [`DEMO_RUNBOOK.md`](DEMO_RUNBOOK.md)에 따라 직접 녹화하고, `Recorded Demo`와 라이브 실행을 화면에 명확히 표시한다.
5. 과목 제출 시스템에 필요한 파일을 직접 업로드한다.

시연용 초기화와 공격 재현은 전용 테스트베드의 체인/승인 상태를 바꾼다. 동결된 CP4/CP5 자료가 필요한 이 작업 디렉터리에서는 재실험하지 말고 별도 복제본을 사용한다.
