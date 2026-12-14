#!/usr/bin/env bash
# 모든 Falco Pod(DaemonSet) 로그에서 JSON 이벤트를 모아 OUT(기본 results/falco_raw.jsonl)로 저장한다.
# SINCE_TIME(RFC3339) 또는 SINCE(기간, 기본 4h) 로 범위를 제한한다.
#
# 로그 회전 감지
#  kubelet 은 컨테이너 로그를 20Mi 에서 회전하고 `kubectl logs` 는 현재 파일만 돌려준다.
#  수집 구간 중간에 회전이 일어나면 구간 앞부분이 사라진다. 이 클러스터의 Falco 는 httpd 헬스체크 소음 룰 때문에
#  노드마다 초당 수 건씩 이벤트를 내므로, 정상이라면 SINCE_TIME 직후 몇 초 안에 첫 줄이 있어야 한다.
#  첫 줄 시각 - SINCE_TIME 이 GAP_WARN_S(기본 20초)보다 크면 회전(유실) 의심으로 표시한다.
#  STATS_OUT 을 주면 Pod 별 통계를 JSON 한 줄로 그 파일에 추가한다.
set -euo pipefail
EVAL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RESULTS="${RESULTS:-$(cd "${EVAL_DIR}/.." && pwd)/results}"
FALCO_NS="${FALCO_NS:-falco}"
OUT="${OUT:-${RESULTS}/falco_raw.jsonl}"
GAP_WARN_S="${GAP_WARN_S:-20}"
mkdir -p "${RESULTS}" "$(dirname "${OUT}")"

if [[ -n "${SINCE_TIME:-}" ]]; then RANGE=(--since-time="${SINCE_TIME}"); else RANGE=(--since="${SINCE:-4h}"); fi

TMPD="$(mktemp -d)"
trap 'rm -rf "${TMPD}"' EXIT
for p in $(kubectl -n "${FALCO_NS}" get pods -l app.kubernetes.io/name=falco -o name); do
  kubectl -n "${FALCO_NS}" logs "${p}" -c falco --timestamps "${RANGE[@]}" >"${TMPD}/${p#pod/}.log" || true
done

# 공용 서버에서는 각 Falco 가 호스트 전체 syscall 을 보므로 다른 사용자 프로세스 이벤트가 섞일 수 있다.
# 실험 네임스페이스(NS, 기본 pbl-security) 이벤트만 남긴다. KEEP_ALL=1 이면 필터하지 않는다.
python3 - "${TMPD}" "${OUT}" "${NS:-pbl-security}" "${KEEP_ALL:-0}" "${SINCE_TIME:-}" "${GAP_WARN_S}" "${STATS_OUT:-}" <<'PY'
import datetime as dt, glob, json, os, sys
tmpd, out, ns, keep_all, since, gap_warn, stats_out = sys.argv[1:8]
keep_all, gap_warn = keep_all == "1", float(gap_warn)

def parse_ts(s):
    s = s.rstrip("Z")
    base, _, frac = s.partition(".")
    t = dt.datetime.strptime(base, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=dt.timezone.utc).timestamp()
    return t + (float("0." + frac) if frac else 0.0)

since_t = parse_ts(since) if since else None
lines, stats = set(), {"since": since, "pods": {}, "kept": 0, "dropped": 0}
for f in sorted(glob.glob(os.path.join(tmpd, "*.log"))):
    pod = os.path.basename(f)[:-4]
    first, n = None, 0
    for raw in open(f, encoding="utf-8", errors="replace"):
        ts, _, body = raw.partition(" ")
        if first is None:
            try:
                first = parse_ts(ts)
            except ValueError:
                pass
        if not body.startswith("{"):
            continue
        n += 1
        try:
            rec = json.loads(body)
        except json.JSONDecodeError:
            continue
        if keep_all or (rec.get("output_fields") or {}).get("k8s.ns.name") == ns:
            lines.add(body if body.endswith("\n") else body + "\n")
            stats["kept"] += 1
        else:
            stats["dropped"] += 1
    gap = (first - since_t) if (first is not None and since_t is not None) else None
    stats["pods"][pod] = {"events": n, "first_gap_s": None if gap is None else round(gap, 1),
                          "rotation_suspected": bool(gap is not None and gap > gap_warn) or (n == 0)}
stats["rotation_suspected"] = any(p["rotation_suspected"] for p in stats["pods"].values())
with open(out, "w", encoding="utf-8") as fh:
    fh.writelines(sorted(lines))
if stats_out:
    with open(stats_out, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(stats) + "\n")
msg = " ".join(f"{k}:{v['events']}ev/gap{v['first_gap_s']}s" for k, v in stats["pods"].items())
print(f"[collect] kept={stats['kept']} (ns={ns}) dropped={stats['dropped']} {msg}"
      + ("  !! 로그 회전(유실) 의심" if stats["rotation_suspected"] else ""), file=sys.stderr)
PY
echo "[collect] $(wc -l <"${OUT}") events -> ${OUT}"
