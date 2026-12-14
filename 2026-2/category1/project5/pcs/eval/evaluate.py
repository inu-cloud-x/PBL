#!/usr/bin/env python3
"""PCS 평가 스크립트.

results/runs.csv(ground truth) 와 results/falco_raw.jsonl(Falco 출력)을 시간 구간 + Pod 기준으로 매칭해
구성별 실행 단위 TP/FP/FN/TN, Precision/Recall/F1, 시나리오별 탐지 매트릭스, 알림 수를 계산한다.

구성
  baseline      기본 PBL 룰 중 공격 라벨 룰(PBL OpenMetadata *) 이 하나라도 발생하면 탐지
  falco_stock   Falco 기본 룰셋(PBL/PCS 이외) 중 Notice 이상이 발생하면 탐지 (참고용)
  pcs_l1        PCS 룰, Layer 2 제거(ablation): lineage=app 이벤트도 경보로 취급
  pcs_l1l2      PCS 룰 Notice 이상 (Layer 1 + Layer 2)
  pcs_corr      PCS 룰 + 상관분석기, 등급 SUSPICIOUS 이상이면 탐지
  pcs_corr_atk  PCS 룰 + 상관분석기, 등급 ATTACK 이면 탐지 (엄격 기준)

사용
  python3 evaluate.py [--results DIR] [--window 60]
"""
from __future__ import annotations

import argparse
import csv
import os
import sys
from collections import Counter, defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "correlator"))
import correlator as corr  # noqa: E402

PRIO = ["Debug", "Informational", "Notice", "Warning", "Error", "Critical", "Alert", "Emergency"]
CONFIGS = ["baseline", "falco_stock", "pcs_l1", "pcs_l1l2", "pcs_corr", "pcs_corr_atk"]
CONFIG_LABEL = {
    "baseline": "Baseline (PBL 6룰)",
    "falco_stock": "Falco 기본 룰셋 (참고)",
    "pcs_l1": "PCS L1 only (lineage 제거)",
    "pcs_l1l2": "PCS Rules (L1+L2)",
    "pcs_corr": "PCS + Correlator (≥SUSPICIOUS)",
    "pcs_corr_atk": "PCS + Correlator (ATTACK)",
}
# Falco 기본 룰 중 시나리오와 무관하게 상시 발생하는 배경 소음 룰.
# busybox httpd 가 kubelet 헬스체크 연결을 받을 때마다 발생해서 실행 구간과 우연히 겹친다.
# 'Falco 기본 룰셋' 구성 판정에서는 제외하고, 발생 건수는 summary 에 따로 보고한다.
STOCK_NOISE_RULES = {"Redirect STDOUT/STDIN to Network Connection in Container"}
PRE_SLACK_NS = 1_000_000_000      # 실행 시작 1초 전부터
POST_SLACK_NS = 3_000_000_000     # 종료 3초 후까지 (Falco 출력 지연 여유)


def prio_ge(p: str, floor: str) -> bool:
    try:
        return PRIO.index(p.capitalize()) >= PRIO.index(floor)
    except ValueError:
        return False


def load_runs(path: str) -> list[dict]:
    with open(path, encoding="utf-8") as f:
        runs = list(csv.DictReader(f))
    for r in runs:
        r["start_ns"], r["end_ns"] = int(r["start_ns"]), int(r["end_ns"])
        r["prefixes"] = [p for p in r["target_prefixes"].split(";") if p]
        r["group"] = r.get("group") or "seen"   # seen: 설계 시 본 시나리오, heldout: 룰 동결 후 추가
    return runs


def load_falco(path: str) -> list[dict]:
    recs = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            rec = corr.parse_line(line)
            if rec and "rule" in rec:
                rec["_ts"] = corr.falco_time_ns(rec)
                of = rec.get("output_fields", {})
                rec["_pod"] = of.get("k8s.pod.name") or ""
                recs.append(rec)
    recs.sort(key=lambda r: r["_ts"])
    return recs


def classify(rec: dict) -> set[str]:
    """이 Falco 이벤트가 어떤 룰-기반 구성에서 '경보'로 셀지."""
    rule, pr = rec["rule"], rec.get("priority", "")
    out = set()
    if rule.startswith("PBL OpenMetadata"):
        out.add("baseline")
    elif rule.startswith("PCS "):
        if prio_ge(pr, "Notice"):
            out |= {"pcs_l1", "pcs_l1l2"}
        elif "pcs_lineage_app" in (rec.get("tags") or []):
            out.add("pcs_l1")
    elif not rule.startswith("PBL ") and rule not in STOCK_NOISE_RULES:
        if prio_ge(pr, "Notice"):
            out.add("falco_stock")
    return out


def in_run(ts: int, pod: str, run: dict) -> bool:
    return (run["start_ns"] - PRE_SLACK_NS <= ts <= run["end_ns"] + POST_SLACK_NS
            and any(pod.startswith(p) for p in run["prefixes"]))


def evaluate(runs, recs, window_s: float, sus_th=4.0, atk_th=8.0):
    # 상관분석기: 모든 PCS 이벤트(앱 계열 포함)를 시간순으로 투입하고 이벤트 시점 등급을 사용
    events = [e for e in (corr.to_event(r) for r in recs) if e is not None]
    c = corr.run(events, corr.Config(window_s=window_s, suspicious_th=sus_th, attack_th=atk_th))
    points = c.point_scores

    per_run, rule_hits, baseline_normal_in_attack = [], defaultdict(Counter), Counter()
    for run in runs:
        alerts = Counter()
        for rec in recs:
            if rec["_ts"] > run["end_ns"] + POST_SLACK_NS:
                break
            if not in_run(rec["_ts"], rec["_pod"], run):
                continue
            for cfg in classify(rec):
                alerts[cfg] += 1
            if rec["rule"].startswith("PCS "):
                rule_hits[run["scenario"]][rec["rule"]] += 1
            elif rec["rule"].startswith("PBL "):
                rule_hits[run["scenario"]][rec["rule"]] += 1
                if rec["rule"].startswith("PBL Normal") and run["label"] == "attack":
                    baseline_normal_in_attack[run["scenario"]] += 1
            else:
                rule_hits[run["scenario"]]["[stock] " + rec["rule"]] += 1
        best_grade, best_score = "NONE", 0.0
        for e, score, grade in points:
            if in_run(e.ts, e.pod, run):
                if best_grade == "NONE" or corr.GRADES.index(grade) > corr.GRADES.index(best_grade):
                    best_grade = grade
                best_score = max(best_score, score)
        det = {cfg: alerts[cfg] > 0 for cfg in ["baseline", "falco_stock", "pcs_l1", "pcs_l1l2"]}
        det["pcs_corr"] = best_grade in ("SUSPICIOUS", "ATTACK")
        det["pcs_corr_atk"] = best_grade == "ATTACK"
        alerts["pcs_corr"] = int(det["pcs_corr"])       # 상관분석기 알림 = 실행당 최대 1건(사건 단위)
        alerts["pcs_corr_atk"] = int(det["pcs_corr_atk"])
        per_run.append({**run, "det": det, "alerts": alerts, "grade": best_grade, "score": best_score})
    return per_run, rule_hits, baseline_normal_in_attack, c


def metrics(per_run, cfg):
    tp = sum(1 for r in per_run if r["label"] == "attack" and r["det"][cfg])
    fn = sum(1 for r in per_run if r["label"] == "attack" and not r["det"][cfg])
    fp = sum(1 for r in per_run if r["label"] == "normal" and r["det"][cfg])
    tn = sum(1 for r in per_run if r["label"] == "normal" and not r["det"][cfg])
    p = tp / (tp + fp) if tp + fp else 0.0
    rc = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * p * rc / (p + rc) if p + rc else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    return {"TP": tp, "FP": fp, "FN": fn, "TN": tn, "precision": p, "recall": rc, "f1": f1, "fpr": fpr}


def md_table(header, rows):
    out = ["| " + " | ".join(header) + " |", "|" + "|".join("---" for _ in header) + "|"]
    out += ["| " + " | ".join(str(x) for x in r) + " |" for r in rows]
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", default=os.path.join(HERE, "..", "results"))
    ap.add_argument("--runs", default=None)
    ap.add_argument("--falco", default=None)
    ap.add_argument("--window", type=float, default=60.0, help="상관분석기 윈도우 초 (runner GAP 보다 작게)")
    ap.add_argument("--no-figures", action="store_true")
    ap.add_argument("--slides", action="store_true",
                    help="발표 본표용 results/slides/ 생성 (Baseline / PCS 룰 / PCS 룰+상관분석기 3개 + lineage 슬라이드)")
    a = ap.parse_args(argv)
    R = os.path.abspath(a.results)
    runs = load_runs(a.runs or os.path.join(R, "runs.csv"))
    recs = load_falco(a.falco or os.path.join(R, "falco_raw.jsonl"))
    per_run, rule_hits, bl_normal, c = evaluate(runs, recs, a.window)
    corr.write_outputs(c.closed, os.path.join(R, "correlator"))

    scen_order = list(dict.fromkeys(r["scenario"] for r in sorted(
        runs, key=lambda r: (r["group"] == "heldout", r["label"] != "normal", r["scenario"]))))
    label_of = {r["scenario"]: r["label"] for r in runs}
    group_of = {r["scenario"]: r["group"] for r in runs}
    disp = lambda s: f"{s} [held-out]" if group_of[s] == "heldout" else s

    # per_run.csv
    with open(os.path.join(R, "per_run.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["run_id", "scenario", "label", "rep", "corr_grade", "corr_score"]
                   + [f"det_{c_}" for c_ in CONFIGS] + [f"alerts_{c_}" for c_ in CONFIGS])
        for r in per_run:
            w.writerow([r["run_id"], r["scenario"], r["label"], r["rep"], r["grade"], f"{r['score']:.1f}"]
                       + [int(r["det"][c_]) for c_ in CONFIGS] + [r["alerts"][c_] for c_ in CONFIGS])

    # 시나리오 × 구성 탐지율 매트릭스
    matrix, volume = [], []
    for s in scen_order:
        rs = [r for r in per_run if r["scenario"] == s]
        n = len(rs)
        matrix.append([disp(s), label_of[s], n] + [f"{sum(r['det'][c_] for r in rs)}/{n}" for c_ in CONFIGS]
                      + [Counter(r["grade"] for r in rs).most_common(1)[0][0]])
        volume.append([disp(s), label_of[s]] + [f"{sum(r['alerts'][c_] for r in rs) / n:.1f}" for c_ in CONFIGS])
    with open(os.path.join(R, "detection_matrix.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f); w.writerow(["scenario", "label", "runs"] + CONFIGS + ["corr_grade_mode"]); w.writerows(matrix)
    with open(os.path.join(R, "alert_volume.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f); w.writerow(["scenario", "label"] + CONFIGS); w.writerows(volume)

    mets = {c_: metrics(per_run, c_) for c_ in CONFIGS}
    # 설계 시 본 시나리오(seen: 정상 전부 + 기존 공격) vs 처음 본 시나리오(held-out: 룰 동결 후 추가한 공격)
    seen_runs = [r for r in per_run if r["group"] != "heldout"]
    held_runs = [r for r in per_run if r["group"] == "heldout"]
    mets_seen = {c_: metrics(seen_runs, c_) for c_ in CONFIGS}
    mets_held = {c_: metrics(held_runs, c_) for c_ in CONFIGS}
    with open(os.path.join(R, "metrics_by_group.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f); w.writerow(["group", "config", "TP", "FP", "FN", "TN", "precision", "recall", "f1"])
        for g, mm in (("seen", mets_seen), ("heldout", mets_held)):
            for c_ in CONFIGS:
                m = mm[c_]
                w.writerow([g, c_, m["TP"], m["FP"], m["FN"], m["TN"]] + [f"{m[k]:.3f}" for k in ("precision", "recall", "f1")])
    n_held = len(held_runs)
    group_rows = [[CONFIG_LABEL[c_], mets_seen[c_]["TP"], mets_seen[c_]["FP"], mets_seen[c_]["FN"], mets_seen[c_]["TN"],
                   f"{mets_seen[c_]['precision']:.2f}", f"{mets_seen[c_]['recall']:.2f}", f"{mets_seen[c_]['f1']:.2f}",
                   f"{mets_held[c_]['TP']}/{n_held}" if n_held else "-",
                   f"{mets_held[c_]['recall']:.2f}" if n_held else "-"] for c_ in CONFIGS]
    with open(os.path.join(R, "metrics.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f); w.writerow(["config", "TP", "FP", "FN", "TN", "precision", "recall", "f1", "fpr"])
        for c_ in CONFIGS:
            m = mets[c_]
            w.writerow([c_, m["TP"], m["FP"], m["FN"], m["TN"]] + [f"{m[k]:.3f}" for k in ("precision", "recall", "f1", "fpr")])

    # 윈도우 민감도
    sens = []
    for W in (10, 30, 60, 120, 300, 600):
        pr, _, _, _ = evaluate(runs, recs, W)
        m1, m2 = metrics(pr, "pcs_corr"), metrics(pr, "pcs_corr_atk")
        sens.append([W, m1["TP"], m1["FP"], m1["FN"], f"{m1['f1']:.3f}", m2["TP"], m2["FP"], m2["FN"], f"{m2['f1']:.3f}"])
    with open(os.path.join(R, "window_sensitivity.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["window_s", "sus_TP", "sus_FP", "sus_FN", "sus_F1", "atk_TP", "atk_FP", "atk_FN", "atk_F1"])
        w.writerows(sens)

    # 룰 히트
    with open(os.path.join(R, "rule_hits.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f); w.writerow(["scenario", "rule", "events", "events_per_run"])
        nrun = Counter(r["scenario"] for r in runs)
        for s in scen_order:
            for rule, n in sorted(rule_hits[s].items()):
                w.writerow([s, rule, n, f"{n / nrun[s]:.1f}"])

    # summary.md
    gap = sorted((runs[i + 1]["start_ns"] - runs[i]["end_ns"]) / 1e9 for i in range(len(runs) - 1))
    L = ["# PCS 평가 결과 요약", "",
         f"- 실행 수: {len(runs)} (공격 {sum(r['label'] == 'attack' for r in runs)}, 정상 {sum(r['label'] == 'normal' for r in runs)})",
         f"- Falco 이벤트: {len(recs)} (PBL {sum(r['rule'].startswith('PBL ') for r in recs)}, "
         f"PCS {sum(r['rule'].startswith('PCS ') for r in recs)}, 기본 룰 {sum(not r['rule'].startswith(('PBL ', 'PCS ')) for r in recs)})",
         f"- 상관분석기 윈도우: {a.window:.0f}s, 실행 간 최소 간격: {gap[0] if gap else 0:.0f}s",
         "- 탐지 판정: 실행 구간(시작-1s ~ 종료+3s) 안에서 대상 Pod 에 경보가 1건 이상",
         "- 'Falco 기본 룰셋' 판정에서 제외한 배경 소음 룰: "
         + ", ".join(f"`{x}` ({sum(r['rule'] == x for r in recs)}건)" for x in sorted(STOCK_NOISE_RULES))
         + ". busybox httpd 가 헬스체크를 받을 때마다 발생해 실행과 무관하게 계속 울린다.", "",
         "## 1. 구성별 지표 (실행 단위)", "",
         md_table(["구성", "TP", "FP", "FN", "TN", "Precision", "Recall", "F1", "FPR"],
                  [[CONFIG_LABEL[c_], m["TP"], m["FP"], m["FN"], m["TN"], f"{m['precision']:.2f}",
                    f"{m['recall']:.2f}", f"{m['f1']:.2f}", f"{m['fpr']:.2f}"] for c_, m in mets.items()]), "",
         "## 1-1. 설계 시 본 시나리오 vs 처음 본 시나리오 (held-out)", "",
         "held-out 은 PCS 룰을 동결(커밋, 해시는 rules_freeze.txt)한 뒤에 만든 공격 시나리오다. 공격만 있으므로 탐지율(Recall)만 의미가 있다.", "",
         md_table(["구성", "seen TP", "FP", "FN", "TN", "Precision", "Recall", "F1", "held-out 탐지", "held-out Recall"], group_rows), "",
         "## 2. 시나리오별 탐지 매트릭스 (탐지된 실행 / 전체 실행)", "",
         md_table(["시나리오", "라벨", "n"] + [CONFIG_LABEL[c_] for c_ in CONFIGS] + ["상관분석 등급(최빈)"], matrix), "",
         "## 3. 실행당 평균 알림 수 (알림 피로도)", "",
         "상관분석기는 Pod 사건 단위 1건으로 센다.", "",
         md_table(["시나리오", "라벨"] + [CONFIG_LABEL[c_] for c_ in CONFIGS], volume), "",
         "## 4. 기본 룰이 공격을 '정상'으로 라벨링한 이벤트 수", "",
         md_table(["시나리오", "PBL Normal * 이벤트"], [[s, n] for s, n in sorted(bl_normal.items())] or [["(없음)", 0]]), "",
         "## 5. 상관분석 윈도우 민감도", "",
         f"runner GAP 보다 윈도우가 길면 이전 실행 이벤트가 섞여 정상 실행 점수가 오른다.", "",
         md_table(["window(s)", "≥SUS TP", "FP", "FN", "F1", "ATTACK TP", "FP", "FN", "F1"], sens), "",
         "## 6. 시나리오별 룰 히트 (실행당 평균 이벤트)", ""]
    rows = []
    nrun = Counter(r["scenario"] for r in runs)
    for s in scen_order:
        for rule, n in sorted(rule_hits[s].items()):
            rows.append([s, rule, f"{n / nrun[s]:.1f}"])
    L += [md_table(["시나리오", "룰", "이벤트/실행"], rows), ""]
    with open(os.path.join(R, "summary.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(L))
    print("\n".join(L[:40]))
    print(f"\n[evaluate] wrote {R}/summary.md, metrics.csv, detection_matrix.csv, alert_volume.csv, "
          f"window_sensitivity.csv, rule_hits.csv, per_run.csv, correlator/")

    if not a.no_figures:
        make_figures(os.path.join(R, "figures"), mets, matrix, volume,
                     ["baseline", "pcs_l1", "pcs_l1l2", "pcs_corr"], ["Baseline", "PCS L1", "PCS L1+L2", "PCS+Corr"])
    if a.slides:
        make_slides(os.path.join(R, "slides"), mets, matrix, volume, per_run, scen_order, a.window,
                    figures=not a.no_figures, mets_seen=mets_seen, mets_held=mets_held, n_held=n_held)


# 발표 본표 구성: 3개 구성만 사용
SLIDE_CFGS = ["baseline", "pcs_l1l2", "pcs_corr"]
SLIDE_NAMES = {"baseline": "Baseline", "pcs_l1l2": "PCS 룰", "pcs_corr": "PCS 룰 + 상관분석기"}
SLIDE_NAMES_EN = ["Baseline", "PCS rules", "PCS rules + correlator"]


def make_slides(SD, mets, matrix, volume, per_run, scen_order, window, figures=True,
                mets_seen=None, mets_held=None, n_held=0):
    os.makedirs(SD, exist_ok=True)
    mi = {c: 3 + CONFIGS.index(c) for c in CONFIGS}   # matrix 열 위치
    vi = {c: 2 + CONFIGS.index(c) for c in CONFIGS}   # volume 열 위치
    pct = lambda x: f"{x * 100:.0f}%"

    # --- 본표 (3개 구성) ---
    L = ["# 발표 본표 — Baseline / PCS 룰 / PCS 룰 + 상관분석기", "",
         f"상관분석기 판정: 등급 SUSPICIOUS 이상, 윈도우 {window:.0f}s. 6개 구성 전체 비교는 `../summary.md` (부록).", "",
         "## 표 1. 실행 단위 탐지 성능", "",
         md_table(["구성", "TP", "FP", "FN", "TN", "Precision", "Recall", "F1"],
                  [[SLIDE_NAMES[c], mets[c]["TP"], mets[c]["FP"], mets[c]["FN"], mets[c]["TN"],
                    f"{mets[c]['precision']:.2f}", f"{mets[c]['recall']:.2f}", f"{mets[c]['f1']:.2f}"] for c in SLIDE_CFGS]), "",
         "## 표 2. 시나리오별 탐지 (탐지된 실행 / 전체 실행)", "",
         md_table(["시나리오", "라벨"] + [SLIDE_NAMES[c] for c in SLIDE_CFGS] + ["상관분석 등급"],
                  [[r[0], r[1]] + [r[mi[c]] for c in SLIDE_CFGS] + [r[-1]] for r in matrix]), "",
         "## 표 3. 실행당 평균 알림 수", "",
         "상관분석기는 Pod 사건 단위로 센다.", "",
         md_table(["시나리오", "라벨"] + [SLIDE_NAMES[c] for c in SLIDE_CFGS],
                  [[r[0], r[1]] + [r[vi[c]] for c in SLIDE_CFGS] for r in volume]), ""]
    if mets_seen is not None and n_held:
        L += ["## 표 4. 설계 시 본 시나리오 vs 처음 본 시나리오 (held-out)", "",
              "held-out 은 룰 동결 후 추가한 공격 시나리오다 (rules_freeze.txt).", "",
              md_table(["구성", "seen Precision", "seen Recall", "seen F1", "held-out 탐지", "held-out Recall"],
                       [[SLIDE_NAMES[c], f"{mets_seen[c]['precision']:.2f}", f"{mets_seen[c]['recall']:.2f}",
                         f"{mets_seen[c]['f1']:.2f}", f"{mets_held[c]['TP']}/{n_held}", f"{mets_held[c]['recall']:.2f}"]
                        for c in SLIDE_CFGS]), ""]
    with open(os.path.join(SD, "main_table.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(L))
    with open(os.path.join(SD, "main_metrics.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f); w.writerow(["config", "TP", "FP", "FN", "TN", "precision", "recall", "f1"])
        for c in SLIDE_CFGS:
            m = mets[c]
            w.writerow([SLIDE_NAMES[c], m["TP"], m["FP"], m["FN"], m["TN"]] + [f"{m[k]:.3f}" for k in ("precision", "recall", "f1")])

    # --- lineage 슬라이드 (Layer 2 제거 비교) ---
    a, b = mets["pcs_l1"], mets["pcs_l1l2"]
    normals = [s for s in scen_order if any(r["scenario"] == s and r["label"] == "normal" for r in per_run)]
    rows, fig_rows = [], []
    for s in normals:
        rs = [r for r in per_run if r["scenario"] == s]
        n = len(rs)
        fp1, fp2 = sum(r["det"]["pcs_l1"] for r in rs), sum(r["det"]["pcs_l1l2"] for r in rs)
        al1 = sum(r["alerts"]["pcs_l1"] for r in rs) / n
        al2 = sum(r["alerts"]["pcs_l1l2"] for r in rs) / n
        rows.append([s, f"{fp1}/{n}", f"{fp2}/{n}", f"{al1:.1f}", f"{al2:.1f}"])
        fig_rows.append((s, al1, al2))
    n_norm = sum(r["label"] == "normal" for r in per_run)
    al_tot1 = sum(r["alerts"]["pcs_l1"] for r in per_run if r["label"] == "normal")
    al_tot2 = sum(r["alerts"]["pcs_l1l2"] for r in per_run if r["label"] == "normal")
    red = (1 - al_tot2 / al_tot1) if al_tot1 else 0.0
    L = ["# lineage(Layer 2)가 오탐을 얼마나 줄였나", "",
         "같은 PCS 룰에서 lineage 구분만 제거한 구성(L1 only: 앱 계열 자격증명 읽기도 경보)과 비교한다.", "",
         "## 핵심 수치", "",
         f"- 오탐 실행: **{a['FP']} → {b['FP']}** (정상 {n_norm}회 중), FPR {pct(a['fpr'])} → {pct(b['fpr'])}",
         f"- 정상 실행에서 나온 경보: **{al_tot1} → {al_tot2}건** ({pct(red)} 감소)",
         f"- Precision {a['precision']:.2f} → {b['precision']:.2f}, Recall {a['recall']:.2f} → {b['recall']:.2f} (공격 탐지 손실 여부)", "",
         "## 정상 시나리오별", "",
         md_table(["정상 시나리오", "FP 실행 (L1 only)", "FP 실행 (L1+L2)", "경보/실행 (L1 only)", "경보/실행 (L1+L2)"], rows), "",
         "## 해석 포인트", "",
         "- lineage 가 직접 줄이는 대상은 앱이 엔트리포인트에서 토큰을 읽는 패턴(normal_2)이다.",
         "- exec 로 들어온 운영자 디버깅(normal_3)은 lineage 로 구분되지 않는다. 이 오탐은 상관분석기(Layer 3)가 줄인다.",
         "- Recall 이 같다면 lineage 는 공격 탐지를 잃지 않고 오탐만 줄였다는 근거가 된다.", ""]
    with open(os.path.join(SD, "lineage_slide.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(L))

    if figures:
        fd = os.path.join(SD, "figures")
        make_figures(fd, mets, matrix, volume, SLIDE_CFGS, SLIDE_NAMES_EN)
        try:
            import matplotlib
            matplotlib.use("Agg")
            import matplotlib.pyplot as plt
            fig, ax = plt.subplots(figsize=(6.5, 3.4))
            xs = range(len(fig_rows))
            ax.bar([x - 0.18 for x in xs], [r[1] for r in fig_rows], 0.36, label="L1 only (no lineage)", color="#c0504d")
            ax.bar([x + 0.18 for x in xs], [r[2] for r in fig_rows], 0.36, label="L1 + L2 (lineage)", color="#4f81bd")
            ax.set_xticks(list(xs), [r[0] for r in fig_rows])
            ax.set_ylabel("alerts / normal run")
            ax.set_title(f"Lineage removes false alerts: {al_tot1} -> {al_tot2} on normal runs")
            ax.legend(frameon=False); ax.spines[["top", "right"]].set_visible(False)
            fig.tight_layout(); fig.savefig(os.path.join(fd, "lineage_ablation.png"), dpi=160); plt.close(fig)
        except ImportError:
            pass
    print(f"[evaluate] slides -> {SD}/main_table.md, lineage_slide.md, figures/")


def make_figures(fd, mets, matrix, volume, main_cfgs, names):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("[evaluate] matplotlib 없음: 그림 생략")
        return
    os.makedirs(fd, exist_ok=True)
    nc = len(main_cfgs)

    # 1) 지표 막대
    fig, ax = plt.subplots(figsize=(7, 3.6))
    keys = ["precision", "recall", "f1"]
    width = 0.25
    for i, k in enumerate(keys):
        ax.bar([x + (i - 1) * width for x in range(len(main_cfgs))], [mets[c][k] for c in main_cfgs], width, label=k)
    ax.set_xticks(range(len(main_cfgs)), names)
    ax.set_ylim(0, 1.05); ax.legend(frameon=False, ncol=3); ax.set_title("Run-level detection metrics")
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout(); fig.savefig(os.path.join(fd, "metrics_bar.png"), dpi=160); plt.close(fig)

    # 2) 혼동행렬
    fig, axes = plt.subplots(1, nc, figsize=(2.8 * nc, 2.8))
    for ax, c, n in zip(axes, main_cfgs, names):
        m = mets[c]
        grid = [[m["TP"], m["FN"]], [m["FP"], m["TN"]]]
        ax.imshow(grid, cmap="Blues", vmin=0)
        for (i, j), v in [((i, j), grid[i][j]) for i in range(2) for j in range(2)]:
            ax.text(j, i, v, ha="center", va="center", fontsize=12)
        ax.set_xticks([0, 1], ["detected", "missed"]); ax.set_yticks([0, 1], ["attack", "normal"])
        ax.set_title(n, fontsize=10)
    fig.tight_layout(); fig.savefig(os.path.join(fd, "confusion.png"), dpi=160); plt.close(fig)

    # 3) 시나리오 탐지율 히트맵
    import numpy as np
    idx = {c: 3 + CONFIGS.index(c) for c in main_cfgs}
    frac = lambda t: int(t.split("/")[0]) / max(int(t.split("/")[1]), 1)
    # 색은 '판정이 맞았는가' 기준: 공격 행은 탐지율, 정상 행은 (1 - 오탐률)
    data = np.array([[frac(row[idx[c]]) if row[1] == "attack" else 1 - frac(row[idx[c]]) for c in main_cfgs]
                     for row in matrix])
    fig, ax = plt.subplots(figsize=(6, 0.42 * len(matrix) + 1))
    ax.imshow(data, cmap="RdYlGn", vmin=0, vmax=1, aspect="auto")
    ax.set_xticks(range(len(main_cfgs)), names); ax.set_yticks(range(len(matrix)), [f"{r[0]} ({r[1]})" for r in matrix])
    for i in range(len(matrix)):
        for j in range(len(main_cfgs)):
            ax.text(j, i, matrix[i][idx[main_cfgs[j]]], ha="center", va="center", fontsize=8)
    ax.set_title("Alerted runs per scenario (green = correct, red = FN/FP)", fontsize=10)
    fig.tight_layout(); fig.savefig(os.path.join(fd, "scenario_matrix.png"), dpi=160); plt.close(fig)

    # 4) 알림 수
    fig, ax = plt.subplots(figsize=(8, 3.6))
    vidx = {c: 2 + CONFIGS.index(c) for c in main_cfgs}
    for i, c in enumerate(main_cfgs):
        bw = 0.8 / nc
        ax.bar([x + (i - (nc - 1) / 2) * bw for x in range(len(volume))], [float(r[vidx[c]]) for r in volume], bw, label=names[i])
    ax.set_xticks(range(len(volume)), [r[0] for r in volume], rotation=40, ha="right")
    ax.set_ylabel("alerts / run"); ax.legend(frameon=False, ncol=nc, fontsize=8)
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout(); fig.savefig(os.path.join(fd, "alert_volume.png"), dpi=160); plt.close(fig)
    print(f"[evaluate] figures -> {fd}")


if __name__ == "__main__":
    main()
