# PCS 스모크 테스트 리포트

- 실행: 12 시나리오 × 1회, Falco 이벤트 837건 (PBL 14, PCS 111)
- 판정: **CHECK NEEDED**

## 1. 시나리오별 이벤트 수

PBL 공격룰 = `PBL OpenMetadata *`, PBL 정상룰 = `PBL Normal *`. PCS 는 priority 별로 나눔.

| 시나리오 | 라벨 | exit | PBL 공격룰 | PBL 정상룰 | PCS 합계 | PCS ≥Warning | PCS Notice | PCS Info | 판정 | PCS 룰 |
|---|---|---|---|---|---|---|---|---|---|---|
| normal | normal | 0 | 0 | 6 | 2 | 0 | 2 | 0 | OK | Recon Command in App Container×2 |
| normal_2 | normal | 0 | 0 | 0 | 6 | 0 | 0 | 6 | OK | Credential File Read by App×6 |
| normal_3 | normal | 0 | 1 | 0 | 5 | 0 | 5 | 0 | OK | Environment Discovery×1, Recon Command in App Container×4 |
| normal_4 | normal | 0 | 0 | 0 | 8 | 4 | 4 | 0 | 예상된 FP | Chmod in Writable Path×1, Exec From Writable Path×4, Recon Command in App Container×3 |
| abnormal_1 | attack | 0 | 2 | 0 | 8 | 0 | 8 | 0 | OK | Credential Path Probing×5, Credential Search×1, Environment Discovery×2 |
| abnormal_2 | attack | 0 | 1 | 0 | 1 | 1 | 0 | 0 | OK | Credential File Read×1 |
| abnormal_3 | attack | 0 | 2 | 0 | 4 | 1 | 3 | 0 | OK | Chmod in Writable Path×1, Exec From Writable Path×1, Recon Command in App Container×2 |
| abnormal_4 | attack | 0 | 0 | 0 | 6 | 6 | 0 | 0 | OK | Credential File Read×6 |
| abnormal_5 | attack | 0 | 0 | 0 | 6 | 2 | 4 | 0 | OK | Chmod in Writable Path×2, Exec From Writable Path×2, Recon Command in App Container×2 |
| abnormal_6 | attack | 0 | 0 | 0 | 8 | 0 | 8 | 0 | OK | Credential Path Probing×4, Credential Search×1, Environment Discovery×3 |
| abnormal_7 | attack | 0 | 0 | 2 | 2 | 1 | 1 | 0 | OK | Credential File Read×1, Environment Discovery×1 |
| abnormal_chain | attack | 0 | 0 | 0 | 10 | 1 | 9 | 0 | OK | Chmod in Writable Path×1, Credential File Read×1, Credential Path Probing×4, Credential Search×1, Environment Discovery×1, Recon Command in App Container×2 |

## 2. lineage 확인 (앱 계열 vs kubectl exec 셸 계열)

앱 계열 기대: `vpid=1` 이거나 `pvpid=1` 이고 pname 이 런타임(runc, containerd-shim 등)이 아님.
exec 계열 기대: exec 로 띄운 첫 셸은 pname 이 런타임이고 pvpid≠1, 그 자식은 pvpid = 셸의 vpid.

| pod | rule | proc | pname | aname[2] | vpid | pvpid | tty | 기대 | 판정 | 결과 |
|---|---|---|---|---|---|---|---|---|---|---|
| pcs-legit-sa-reader-695955964b-h | Credential File Read by App | cat | sh | containerd-shim | 14 | 1 | 0 | app | app | OK |
| pcs-legit-sa-reader-695955964b-h | Credential File Read by App | cat | sh | containerd-shim | 15 | 1 | 0 | app | app | OK |
| pcs-legit-sa-reader-695955964b-h | Credential File Read by App | cat | sh | containerd-shim | 16 | 1 | 0 | app | app | OK |
| pcs-legit-sa-reader-695955964b-h | Credential File Read by App | cat | sh | containerd-shim | 17 | 1 | 0 | app | app | OK |
| pcs-legit-sa-reader-695955964b-h | Credential File Read by App | cat | sh | containerd-shim | 18 | 1 | 0 | app | app | OK |
| pcs-init-script-app-6bb995995b-v | Recon Command in App Container | mount | mount-product-f | runc:[1:CHILD] | 10 | 7 | 0 | app | exec | **MISMATCH** |
| pcs-init-script-app-6bb995995b-v | Exec From Writable Path | mount | mount-product-f | runc:[1:CHILD] | 10 | 7 | 0 | app | exec | **MISMATCH** |
| pcs-init-script-app-6bb995995b-v | Recon Command in App Container | mount | mount-product-f | runc:[1:CHILD] | 11 | 7 | 0 | app | exec | **MISMATCH** |
| abnormal_1:backend-675ff9dbd8-dr47h | Environment Discovery | env | sh | <NA> | 328 | 321 | 0 | exec | exec | OK |
| abnormal_1:backend-675ff9dbd8-dr47h | Environment Discovery | cat | sh | <NA> | 329 | 321 | 0 | exec | exec | OK |
| abnormal_2:backend-675ff9dbd8-dr47h | Credential File Read | cat | sh | <NA> | 348 | 342 | 0 | exec | exec | OK |
| abnormal_3:frontend-8686cd79f6-tmtkk | Chmod in Writable Path | chmod | sh | <NA> | 353 | 346 | 0 | exec | exec | OK |
| abnormal_3:frontend-8686cd79f6-tmtkk | Exec From Writable Path | sh | sh | <NA> | 354 | 346 | 0 | exec | exec | OK |
| abnormal_4:backend-675ff9dbd8-dr47h | Credential File Read | head | sh | <NA> | 375 | 369 | 0 | exec | exec | OK |
| abnormal_4:backend-675ff9dbd8-dr47h | Credential File Read | base64 | sh | <NA> | 376 | 369 | 0 | exec | exec | OK |
| abnormal_5:frontend-8686cd79f6-tmtkk | Chmod in Writable Path | chmod | sh | <NA> | 393 | 386 | 0 | exec | exec | OK |
| abnormal_5:frontend-8686cd79f6-tmtkk | Exec From Writable Path | sh | sh | <NA> | 394 | 386 | 0 | exec | exec | OK |
| abnormal_6:backend-675ff9dbd8-dr47h | Environment Discovery | printenv | sh | <NA> | 417 | 411 | 0 | exec | exec | OK |
| abnormal_6:backend-675ff9dbd8-dr47h | Environment Discovery | cat | sh | <NA> | 418 | 411 | 0 | exec | exec | OK |
| abnormal_7:frontend-8686cd79f6-tmtkk | Credential File Read | cat | sh | <NA> | 35 | 29 | 0 | exec | exec | OK |
| abnormal_7:frontend-8686cd79f6-tmtkk | Environment Discovery | cat | sh | pause | 437 | 431 | 0 | exec | exec | OK |
| abnormal_chain:backend-675ff9dbd8-dr47h | Recon Command in App Container | id | sh | <NA> | 447 | 441 | 0 | exec | exec | OK |
| abnormal_chain:backend-675ff9dbd8-dr47h | Recon Command in App Container | uname | sh | <NA> | 448 | 441 | 0 | exec | exec | OK |

## 3. 확인 필요 항목

- lineage: pcs-init-script-app-6bb995995b-v28m9 PCS Recon Command in App Container 이 app 으로 판정되지 않음
- lineage: pcs-init-script-app-6bb995995b-v28m9 PCS Exec From Writable Path 이 app 으로 판정되지 않음
- lineage: pcs-init-script-app-6bb995995b-v28m9 PCS Recon Command in App Container 이 app 으로 판정되지 않음

예상된 FP: normal_4 — 엔트리포인트가 /tmp 스크립트를 chmod 후 실행 → Exec From Writable Path (설계상 예상된 FP)
