#!/usr/bin/env python3
"""PCS Layer 3 — Pod 단위 킬체인 상관분석기.

Falco JSON 출력(PCS_EVENT)을 Pod 별 슬라이딩 윈도우로 묶어 점수를 매기고
INFO / SUSPICIOUS / ATTACK 등급을 부여한다. 표준 라이브러리만 사용한다.

입력
  - 파일 경로 또는 '-'(stdin). `kubectl logs --prefix` 접두사가 붙은 줄과 비 JSON 줄은 자동 처리.
  - 스트림 모드(stdin, --follow)에서는 등급이 오를 때마다 즉시 알림을 출력한다.

점수 (윈도우 안의 이벤트 기준)
  score = Σ_rule  max(weight(rule) × lineage_factor(event))      # 같은 룰 반복은 한 번만
        + stage_bonus[서로 다른 단계 수]                          # 2단계 +3, 3단계 +6
  lineage_factor: exec 세션 1.0, 앱 계열 0.5 (엔트리포인트 초기화 등 정상 패턴 완화)
  등급: score < SUSPICIOUS_TH → INFO, < ATTACK_TH → SUSPICIOUS, 그 이상 ATTACK
        단, ATTACK 은 서로 다른 단계가 2개 이상일 때만 부여 (단일 행위 반복으로 ATTACK 이 되지 않게)

사용 예
  python3 correlator.py results/falco_raw.jsonl --window 60 --out-dir results/correlator
  kubectl logs -n falco -l app.kubernetes.io/name=falco -c falco -f | python3 correlator.py - --follow
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import sys
from collections import deque
from dataclasses import dataclass, field
from typing import Iterable, Iterator

STAGES = ("discovery", "credential_access", "execution")

# 룰별 가중치. 단독으로 애매한 행위(recon)는 낮게, 확실한 행위는 높게.
RULE_WEIGHTS = {
    "PCS Recon Command in App Container": 1,
    "PCS Environment Discovery": 2,
    "PCS Credential Path Probing": 2,
    "PCS Credential Search": 2,
    "PCS Credential File Read": 4,
    "PCS Credential File Read by App": 4,
    "PCS Chmod in Writable Path": 2,
    "PCS Exec From Writable Path": 4,
}
DEFAULT_WEIGHT = 1
STAGE_BONUS = {0: 0, 1: 0, 2: 3, 3: 6}
LINEAGE_FACTOR = {"exec": 1.0, "app": 0.5}
GRADES = ("INFO", "SUSPICIOUS", "ATTACK")

RUNTIME_PROCS = {
    "runc", "runc:[0:PARENT]", "runc:[1:CHILD]", "runc:[2:INIT]", "containerd-shim",
    "containerd-shim-runc-v2", "conmon", "crio", "docker-runc", "exe", "systemd",
}


# ---------------------------------------------------------------------------
# 파싱
# ---------------------------------------------------------------------------
@dataclass
class Event:
    ts: int                 # ns
    rule: str
    priority: str
    stage: str
    lineage: str            # exec | app
    pod: str
    ns: str
    container: str
    proc: str
    cmdline: str
    parent: str
    gparent: str
    target: str
    raw: dict = field(repr=False, default_factory=dict)

    @property
    def weight(self) -> float:
        return RULE_WEIGHTS.get(self.rule, DEFAULT_WEIGHT) * LINEAGE_FACTOR.get(self.lineage, 1.0)

    def brief(self) -> dict:
        return {
            "time": iso(self.ts), "rule": self.rule, "stage": self.stage, "lineage": self.lineage,
            "process": self.proc, "cmdline": self.cmdline[:200], "parent": self.parent,
            "gparent": self.gparent, "target": self.target, "container": self.container,
        }


def iso(ts_ns: int) -> str:
    import datetime as _dt
    return _dt.datetime.fromtimestamp(ts_ns / 1e9, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def parse_line(line: str) -> dict | None:
    """kubectl --prefix 접두사('[pod/x/falco] ')를 떼고 JSON 을 파싱."""
    line = line.strip()
    if not line:
        return None
    i = line.find("{")
    if i < 0:
        return None
    try:
        return json.loads(line[i:])
    except json.JSONDecodeError:
        return None


def falco_time_ns(rec: dict) -> int:
    of = rec.get("output_fields", {})
    if isinstance(of.get("evt.time"), int):
        return of["evt.time"]
    # "2026-10-10T13:02:24.495749991Z"
    import datetime as _dt
    t = rec.get("time", "")
    base, _, frac = t.rstrip("Z").partition(".")
    sec = _dt.datetime.strptime(base, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=_dt.timezone.utc).timestamp()
    return int(sec) * 1_000_000_000 + int((frac + "000000000")[:9])


def infer_lineage(rec: dict) -> str:
    tags = rec.get("tags") or []
    if "pcs_lineage_app" in tags:
        return "app"
    if "pcs_lineage_exec" in tags:
        return "exec"
    # execution 단계 룰은 lineage 조건이 없으므로 출력 필드로 직접 판정 (pcs-rules.yaml 의 매크로와 동일 로직)
    of = rec.get("output_fields", {})
    vpid, pvpid, pname = of.get("proc.vpid"), of.get("proc.pvpid"), of.get("proc.pname")
    if vpid == 1 or (pvpid == 1 and pname not in RUNTIME_PROCS):
        return "app"
    return "exec"


def to_event(rec: dict) -> Event | None:
    rule = rec.get("rule", "")
    if not rule.startswith("PCS "):
        return None
    tags = rec.get("tags") or []
    stage = next((t[len("pcs_stage_"):] for t in tags if t.startswith("pcs_stage_")), "")
    if stage not in STAGES:
        return None
    of = rec.get("output_fields", {})
    target = of.get("fd.name") or of.get("evt.arg.path") or of.get("evt.arg.filename") or of.get("proc.exepath") or ""
    return Event(
        ts=falco_time_ns(rec), rule=rule, priority=rec.get("priority", ""), stage=stage,
        lineage=infer_lineage(rec), pod=of.get("k8s.pod.name") or "?", ns=of.get("k8s.ns.name") or "?",
        container=of.get("container.name") or "", proc=of.get("proc.name") or "",
        cmdline=of.get("proc.cmdline") or "", parent=of.get("proc.pname") or "",
        gparent=of.get("proc.aname[2]") or "", target=str(target), raw=rec,
    )


def read_events(paths: Iterable[str]) -> Iterator[Event]:
    for p in paths:
        fh = sys.stdin if p == "-" else open(p, encoding="utf-8", errors="replace")
        try:
            for line in fh:
                rec = parse_line(line)
                if rec is None:
                    continue
                ev = to_event(rec)
                if ev is not None:
                    yield ev
        finally:
            if fh is not sys.stdin:
                fh.close()


# ---------------------------------------------------------------------------
# 상관분석
# ---------------------------------------------------------------------------
@dataclass
class Config:
    window_s: float = 300.0
    suspicious_th: float = 4.0
    attack_th: float = 8.0
    include_app_lineage: bool = True   # False 면 lineage=app 이벤트를 아예 버림


def score_window(events: Iterable[Event]) -> tuple[float, list[str]]:
    best: dict[str, float] = {}
    stages: set[str] = set()
    for e in events:
        best[e.rule] = max(best.get(e.rule, 0.0), e.weight)
        if e.weight >= 1.0:          # 가중치가 줄어든 앱 계열 약한 이벤트는 단계 보너스에 기여하지 않음
            stages.add(e.stage)
    score = sum(best.values()) + STAGE_BONUS[len(stages)]
    return score, sorted(stages, key=STAGES.index)


def grade_of(score: float, n_stages: int, cfg: Config) -> str:
    if score >= cfg.attack_th and n_stages >= 2:
        return "ATTACK"
    if score >= cfg.suspicious_th:
        return "SUSPICIOUS"
    return "INFO"


@dataclass
class Incident:
    pod: str
    ns: str
    first_ts: int
    last_ts: int = 0
    grade: str = "INFO"
    score: float = 0.0
    stages: list = field(default_factory=list)
    evidence: list = field(default_factory=list)   # Event
    escalations: list = field(default_factory=list)  # (ts, grade, score)

    def to_dict(self) -> dict:
        return {
            "pod": self.pod, "namespace": self.ns, "grade": self.grade, "max_score": self.score,
            "stages": self.stages, "first_seen": iso(self.first_ts), "last_seen": iso(self.last_ts),
            "first_ts_ns": self.first_ts, "last_ts_ns": self.last_ts,
            "escalations": [{"time": iso(t), "grade": g, "score": s} for t, g, s in self.escalations],
            "evidence": [e.brief() for e in self.evidence],
        }


class Correlator:
    """Pod 별 deque 를 유지하는 증분 상관분석기. 이벤트는 시간순으로 들어온다고 가정
    (여러 Falco Pod 로그를 합칠 때는 read 후 정렬해서 넣는다)."""

    def __init__(self, cfg: Config, on_escalate=None):
        self.cfg = cfg
        self.win: dict[str, deque] = {}
        self.open: dict[str, Incident] = {}
        self.closed: list[Incident] = []
        self.on_escalate = on_escalate
        self.point_scores: list[tuple[Event, float, str]] = []   # 이벤트 시점 점수 (평가용)

    def feed(self, e: Event) -> None:
        if e.lineage == "app" and not self.cfg.include_app_lineage:
            return
        key = f"{e.ns}/{e.pod}"
        w_ns = int(self.cfg.window_s * 1e9)
        dq = self.win.setdefault(key, deque())
        while dq and dq[0].ts <= e.ts - w_ns:
            dq.popleft()
        inc = self.open.get(key)
        if inc and not dq:               # 윈도우가 비면 이전 사건 종료
            self.closed.append(inc)
            inc = None
            del self.open[key]
        dq.append(e)
        score, stages = score_window(dq)
        grade = grade_of(score, len(stages), self.cfg)
        self.point_scores.append((e, score, grade))
        if inc is None:
            inc = Incident(pod=e.pod, ns=e.ns, first_ts=e.ts)
            self.open[key] = inc
        inc.last_ts = e.ts
        inc.evidence.append(e)
        if score > inc.score:
            inc.score = score
            inc.stages = stages
        if GRADES.index(grade) > GRADES.index(inc.grade):
            inc.grade = grade
            inc.escalations.append((e.ts, grade, score))
            if self.on_escalate:
                self.on_escalate(inc, e)

    def finish(self) -> list[Incident]:
        self.closed.extend(self.open.values())
        self.open.clear()
        return sorted(self.closed, key=lambda i: i.first_ts)


def run(events: Iterable[Event], cfg: Config, on_escalate=None) -> Correlator:
    c = Correlator(cfg, on_escalate)
    for e in sorted(events, key=lambda x: x.ts):
        c.feed(e)
    c.finish()
    return c


# ---------------------------------------------------------------------------
# 출력
# ---------------------------------------------------------------------------
def print_escalation(inc: Incident, e: Event) -> None:
    print(f"[{iso(e.ts)}] {inc.grade:<10} pod={inc.ns}/{inc.pod} score={inc.score:.1f} "
          f"stages={','.join(inc.stages)} trigger={e.rule} proc={e.proc} lineage={e.lineage}", flush=True)


def write_outputs(incidents: list[Incident], out_dir: str) -> None:
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "alerts.json"), "w", encoding="utf-8") as f:
        json.dump([i.to_dict() for i in incidents], f, ensure_ascii=False, indent=2)
    with open(os.path.join(out_dir, "alerts.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["pod", "namespace", "grade", "max_score", "stages", "first_seen", "last_seen",
                    "n_events", "rules"])
        for i in incidents:
            w.writerow([i.pod, i.ns, i.grade, f"{i.score:.1f}", ";".join(i.stages),
                        iso(i.first_ts), iso(i.last_ts), len(i.evidence),
                        ";".join(sorted({e.rule for e in i.evidence}))])


def summarize(incidents: list[Incident]) -> str:
    lines = [f"{'grade':<10} {'score':>5}  {'pod':<45} stages / evidence"]
    for i in incidents:
        lines.append(f"{i.grade:<10} {i.score:>5.1f}  {i.ns + '/' + i.pod:<45} {','.join(i.stages)}")
        for e in i.evidence[:12]:
            lines.append(f"{'':<18}- {iso(e.ts)} {e.rule} [{e.lineage}] {e.proc} <- {e.parent} <- {e.gparent}  {e.target}")
        if len(i.evidence) > 12:
            lines.append(f"{'':<18}  ... (+{len(i.evidence) - 12} events)")
    counts = {g: sum(1 for i in incidents if i.grade == g) for g in GRADES}
    lines.append("total incidents: " + ", ".join(f"{g}={n}" for g, n in counts.items()))
    return "\n".join(lines)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="PCS Pod 단위 킬체인 상관분석기")
    ap.add_argument("inputs", nargs="+", help="Falco JSON 로그 파일, '-' 는 stdin")
    ap.add_argument("--window", type=float, default=300.0, help="슬라이딩 윈도우 초 (기본 300)")
    ap.add_argument("--suspicious", type=float, default=4.0, help="SUSPICIOUS 임계 점수")
    ap.add_argument("--attack", type=float, default=8.0, help="ATTACK 임계 점수")
    ap.add_argument("--drop-app-lineage", action="store_true", help="lineage=app 이벤트를 무시")
    ap.add_argument("--follow", action="store_true", help="스트림 모드: 입력 순서대로 처리하며 즉시 알림")
    ap.add_argument("--out-dir", default=None, help="alerts.json / alerts.csv 저장 디렉터리")
    ap.add_argument("--min-grade", default="SUSPICIOUS", choices=GRADES, help="요약에 표시할 최소 등급")
    a = ap.parse_args(argv)

    cfg = Config(window_s=a.window, suspicious_th=a.suspicious, attack_th=a.attack,
                 include_app_lineage=not a.drop_app_lineage)
    if a.follow:
        c = Correlator(cfg, on_escalate=print_escalation)
        try:
            for e in read_events(a.inputs):
                c.feed(e)
        except KeyboardInterrupt:
            pass
        incidents = c.finish()
    else:
        incidents = run(read_events(a.inputs), cfg).closed
        incidents.sort(key=lambda i: i.first_ts)

    shown = [i for i in incidents if GRADES.index(i.grade) >= GRADES.index(a.min_grade)]
    print(summarize(shown))
    if a.out_dir:
        write_outputs(incidents, a.out_dir)
        print(f"[correlator] wrote {a.out_dir}/alerts.json, alerts.csv")
    return 0


if __name__ == "__main__":
    sys.exit(main())
