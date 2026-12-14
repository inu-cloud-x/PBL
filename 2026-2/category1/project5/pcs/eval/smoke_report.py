#!/usr/bin/env python3
"""smoke_test.sh 의 결과 리포트.

- 시나리오별 PBL_EVENT / PCS_EVENT 건수 표
- 기대와 다른 시나리오 표시 (공격인데 PCS 경보 0건, 정상인데 PCS Warning 이상)
- lineage 확인표: 앱 워크로드 이벤트와 kubectl exec 셸 이벤트의 vpid / pvpid / pname 을 나란히 출력

종료 코드: 기대와 다른 항목이 없으면 0, 있으면 2.
"""
from __future__ import annotations

import argparse
import os
import sys
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "correlator"))
import correlator as corr  # noqa: E402
from evaluate import load_falco, load_runs, in_run, prio_ge, md_table  # noqa: E402

# 설계상 예상된 FP (fp_fn_analysis.md 1.2). 표에는 표시하되 실패로 세지 않는다.
KNOWN_FP = {
    "normal_4": "엔트리포인트가 /tmp 스크립트를 chmod 후 실행 → Exec From Writable Path (설계상 예상된 FP)",
}
# lineage 기대값: 이 Pod 접두사의 PCS 이벤트는 앱 계열이어야 한다
APP_PODS = ("pcs-legit-sa-reader-", "pcs-init-script-app-")


def fv(rec, key):
    v = rec.get("output_fields", {}).get(key)
    return "<NA>" if v is None or v == "" else v


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", required=True)
    ap.add_argument("--falco", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)

    runs = load_runs(a.runs)
    recs = load_falco(a.falco)
    problems = []

    # ------------------------------------------------------------ 1. 건수 표
    rows = []
    for run in runs:
        hit = [r for r in recs if in_run(r["_ts"], r["_pod"], run)]
        pbl_atk = sum(r["rule"].startswith("PBL OpenMetadata") for r in hit)
        pbl_norm = sum(r["rule"].startswith("PBL Normal") for r in hit)
        pcs = [r for r in hit if r["rule"].startswith("PCS ")]
        pcs_warn = sum(prio_ge(r.get("priority", ""), "Warning") for r in pcs)
        pcs_notice = sum(r.get("priority", "").capitalize() == "Notice" for r in pcs)
        pcs_info = len(pcs) - pcs_warn - pcs_notice
        rules = Counter(r["rule"].removeprefix("PCS ") for r in pcs)
        flags = []
        if run["exit_code"] != "0":
            flags.append(f"**SCRIPT ERROR** (exit {run['exit_code']})")
        if run["label"] == "attack" and pcs_warn + pcs_notice == 0:
            flags.append("**MISS**: 공격인데 PCS 경보 0건")
        if run["label"] == "normal" and pcs_warn > 0:
            if run["scenario"] in KNOWN_FP:
                flags.append("예상된 FP")
            else:
                flags.append("**FP**: 정상인데 PCS Warning 이상")
        problems += [f"{run['scenario']}: {f}" for f in flags if f.startswith("**")]
        rows.append([run["scenario"], run["label"], run["exit_code"], pbl_atk, pbl_norm, len(pcs),
                     pcs_warn, pcs_notice, pcs_info, " / ".join(flags) or "OK",
                     ", ".join(f"{k}×{v}" for k, v in sorted(rules.items())) or "-"])

    # ------------------------------------------------------------ 2. lineage 표
    def lineage_row(r, expected):
        got = corr.infer_lineage(r)
        ok = got == expected
        pvpid = fv(r, "proc.pvpid")
        note = "OK" if ok else "**MISMATCH**"
        if pvpid == "<NA>":
            note += " (pvpid 없음)"
        return [r["_pod"][:32], r["rule"].removeprefix("PCS "), fv(r, "proc.name"), fv(r, "proc.pname"),
                fv(r, "proc.aname[2]"), fv(r, "proc.vpid"), pvpid, fv(r, "proc.tty"), expected, got, note], ok

    lin_rows = []
    # 앱 계열: legit-sa-reader 는 상시 동작하므로 전체 로그에서 최대 5건, init-script-app 최대 3건
    for prefix, limit in (("pcs-legit-sa-reader-", 5), ("pcs-init-script-app-", 3)):
        sel = [r for r in recs if r["rule"].startswith("PCS ") and r["_pod"].startswith(prefix)][:limit]
        if not sel:
            lin_rows.append([prefix + "*", "(이벤트 없음)"] + ["-"] * 9)
            problems.append(f"lineage: {prefix}* 의 PCS 이벤트가 없음 (워크로드 동작 또는 룰 확인)")
        for r in sel:
            row, ok = lineage_row(r, "app")
            lin_rows.append(row)
            if not ok:
                problems.append(f"lineage: {r['_pod']} {r['rule']} 이 app 으로 판정되지 않음")
    # exec 계열: 공격 실행 구간의 PCS 이벤트, 시나리오당 최대 2건
    for run in runs:
        if run["label"] != "attack":
            continue
        sel = [r for r in recs if r["rule"].startswith("PCS ") and in_run(r["_ts"], r["_pod"], run)
               and not r["_pod"].startswith(APP_PODS)][:2]
        for r in sel:
            row, ok = lineage_row(r, "exec")
            lin_rows.append([f"{run['scenario']}:{row[0]}"] + row[1:])
            if not ok:
                problems.append(f"lineage: {run['scenario']} {r['rule']} 이 exec 로 판정되지 않음")

    # ------------------------------------------------------------ 출력
    L = ["# PCS 스모크 테스트 리포트", "",
         f"- 실행: {len(runs)} 시나리오 × 1회, Falco 이벤트 {len(recs)}건 "
         f"(PBL {sum(r['rule'].startswith('PBL ') for r in recs)}, PCS {sum(r['rule'].startswith('PCS ') for r in recs)})",
         f"- 판정: **{'PASS' if not problems else 'CHECK NEEDED'}**", "",
         "## 1. 시나리오별 이벤트 수", "",
         "PBL 공격룰 = `PBL OpenMetadata *`, PBL 정상룰 = `PBL Normal *`. PCS 는 priority 별로 나눔.", "",
         md_table(["시나리오", "라벨", "exit", "PBL 공격룰", "PBL 정상룰", "PCS 합계", "PCS ≥Warning",
                   "PCS Notice", "PCS Info", "판정", "PCS 룰"], rows), "",
         "## 2. lineage 확인 (앱 계열 vs kubectl exec 셸 계열)", "",
         "앱 계열 기대: `vpid=1` 이거나 `pvpid=1` 이고 pname 이 런타임(runc, containerd-shim 등)이 아님.",
         "exec 계열 기대: exec 로 띄운 첫 셸은 pname 이 런타임이고 pvpid≠1, 그 자식은 pvpid = 셸의 vpid.", "",
         md_table(["pod", "rule", "proc", "pname", "aname[2]", "vpid", "pvpid", "tty", "기대", "판정", "결과"], lin_rows), "",
         "## 3. 확인 필요 항목", ""]
    L += [f"- {p}" for p in problems] or ["- 없음"]
    L += ["", "예상된 FP: " + "; ".join(f"{k} — {v}" for k, v in KNOWN_FP.items())]
    text = "\n".join(L) + "\n"
    with open(a.out, "w", encoding="utf-8") as f:
        f.write(text)
    print(text)
    return 0 if not problems else 2


if __name__ == "__main__":
    sys.exit(main())
