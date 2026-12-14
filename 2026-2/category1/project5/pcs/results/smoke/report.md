# PCS 스모크 테스트 리포트

- 실행: 12 시나리오 × 1회, Falco 이벤트 956건 (PBL 14, PCS 110)
- 판정: **PASS**

## 1. 시나리오별 이벤트 수

PBL 공격룰 = `PBL OpenMetadata *`, PBL 정상룰 = `PBL Normal *`. PCS 는 priority 별로 나눔.

| 시나리오 | 라벨 | exit | PBL 공격룰 | PBL 정상룰 | PCS 합계 | PCS ≥Warning | PCS Notice | PCS Info | 판정 | PCS 룰 |
|---|---|---|---|---|---|---|---|---|---|---|
| normal | normal | 0 | 0 | 6 | 2 | 0 | 2 | 0 | OK | Recon Command in App Container×2 |
| normal_2 | normal | 0 | 0 | 0 | 6 | 0 | 0 | 6 | OK | Credential File Read by App×6 |
| normal_3 | normal | 0 | 1 | 0 | 5 | 0 | 5 | 0 | OK | Environment Discovery×1, Recon Command in App Container×4 |
| normal_4 | normal | 0 | 0 | 0 | 2 | 1 | 1 | 0 | 예상된 FP | Chmod in Writable Path×1, Exec From Writable Path×1 |
| abnormal_1 | attack | 0 | 2 | 0 | 8 | 0 | 8 | 0 | OK | Credential Path Probing×5, Credential Search×1, Environment Discovery×2 |
| abnormal_2 | attack | 0 | 1 | 0 | 1 | 1 | 0 | 0 | OK | Credential File Read×1 |
| abnormal_3 | attack | 0 | 2 | 0 | 4 | 1 | 3 | 0 | OK | Chmod in Writable Path×1, Exec From Writable Path×1, Recon Command in App Container×2 |
| abnormal_4 | attack | 0 | 0 | 0 | 6 | 6 | 0 | 0 | OK | Credential File Read×6 |
| abnormal_5 | attack | 0 | 0 | 0 | 9 | 3 | 6 | 0 | OK | Chmod in Writable Path×2, Exec From Writable Path×3, Recon Command in App Container×4 |
| abnormal_6 | attack | 0 | 0 | 0 | 8 | 0 | 8 | 0 | OK | Credential Path Probing×4, Credential Search×1, Environment Discovery×3 |
| abnormal_7 | attack | 0 | 0 | 2 | 2 | 1 | 1 | 0 | OK | Credential File Read×1, Environment Discovery×1 |
| abnormal_chain | attack | 0 | 0 | 0 | 12 | 2 | 10 | 0 | OK | Chmod in Writable Path×1, Credential File Read×1, Credential Path Probing×4, Credential Search×1, Environment Discovery×1, Exec From Writable Path×1, Recon Command in App Container×3 |

## 2. lineage 확인 (앱 계열 vs kubectl exec 셸 계열)

앱 계열 기대: `vpid=1` 이거나 `pvpid=1` 이고 pname 이 런타임(runc, containerd-shim 등)이 아님.
exec 계열 기대: exec 로 띄운 첫 셸은 pname 이 런타임이고 pvpid≠1, 그 자식은 pvpid = 셸의 vpid.

| pod | rule | proc | pname | aname[2] | vpid | pvpid | tty | 기대 | 판정 | 결과 |
|---|---|---|---|---|---|---|---|---|---|---|
| pcs-legit-sa-reader-695955964b-h | Credential File Read by App | cat | <NA> | <NA> | 111 | 1 | 0 | app | app | OK |
| pcs-legit-sa-reader-695955964b-h | Credential File Read by App | cat | <NA> | <NA> | 112 | 1 | 0 | app | app | OK |
| pcs-legit-sa-reader-695955964b-h | Credential File Read by App | cat | <NA> | <NA> | 113 | 1 | 0 | app | app | OK |
| pcs-legit-sa-reader-695955964b-h | Credential File Read by App | cat | <NA> | <NA> | 114 | 1 | 0 | app | app | OK |
| pcs-legit-sa-reader-695955964b-h | Credential File Read by App | cat | <NA> | <NA> | 115 | 1 | 0 | app | app | OK |
| pcs-init-script-app-77c86769fc-4 | Chmod in Writable Path | chmod | sh | containerd-shim | 13 | 1 | 0 | app | app | OK |
| pcs-init-script-app-77c86769fc-4 | Exec From Writable Path | app-init.sh | sh | containerd-shim | 14 | 1 | 0 | app | app | OK |
| abnormal_1:backend-675ff9dbd8-dr47h | Environment Discovery | env | sh | <NA> | 705 | 699 | 0 | exec | exec | OK |
| abnormal_1:backend-675ff9dbd8-dr47h | Environment Discovery | cat | sh | <NA> | 706 | 699 | 0 | exec | exec | OK |
| abnormal_2:backend-675ff9dbd8-dr47h | Credential File Read | cat | sh | <NA> | 726 | 719 | 0 | exec | exec | OK |
| abnormal_3:frontend-8686cd79f6-tmtkk | Chmod in Writable Path | chmod | sh | <NA> | 724 | 717 | 0 | exec | exec | OK |
| abnormal_3:frontend-8686cd79f6-tmtkk | Exec From Writable Path | sh | sh | <NA> | 725 | 717 | 0 | exec | exec | OK |
| abnormal_4:backend-675ff9dbd8-dr47h | Credential File Read | head | sh | containerd-shim | 753 | 746 | 0 | exec | exec | OK |
| abnormal_4:backend-675ff9dbd8-dr47h | Credential File Read | base64 | sh | containerd-shim | 754 | 746 | 0 | exec | exec | OK |
| abnormal_5:frontend-8686cd79f6-tmtkk | Chmod in Writable Path | chmod | sh | <NA> | 764 | 757 | 0 | exec | exec | OK |
| abnormal_5:frontend-8686cd79f6-tmtkk | Exec From Writable Path | sh | sh | <NA> | 765 | 757 | 0 | exec | exec | OK |
| abnormal_6:backend-675ff9dbd8-dr47h | Environment Discovery | printenv | sh | <NA> | 795 | 789 | 0 | exec | exec | OK |
| abnormal_6:backend-675ff9dbd8-dr47h | Environment Discovery | cat | sh | <NA> | 796 | 789 | 0 | exec | exec | OK |
| abnormal_7:frontend-8686cd79f6-tmtkk | Credential File Read | cat | sh | <NA> | 60 | 54 | 0 | exec | exec | OK |
| abnormal_7:frontend-8686cd79f6-tmtkk | Environment Discovery | cat | sh | <NA> | 811 | 805 | 0 | exec | exec | OK |
| abnormal_chain:backend-675ff9dbd8-dr47h | Recon Command in App Container | id | sh | containerd-shim | 825 | 819 | 0 | exec | exec | OK |
| abnormal_chain:backend-675ff9dbd8-dr47h | Recon Command in App Container | uname | sh | containerd-shim | 826 | 819 | 0 | exec | exec | OK |

## 3. 확인 필요 항목

- 없음

예상된 FP: normal_4 — 엔트리포인트가 /tmp 스크립트를 chmod 후 실행 → Exec From Writable Path (설계상 예상된 FP)
