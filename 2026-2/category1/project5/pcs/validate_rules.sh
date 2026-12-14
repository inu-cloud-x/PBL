#!/usr/bin/env bash
# 클러스터에 올리기 전 룰 문법/필드 검증 (Docker 필요).
# 클러스터와 같은 Falco 이미지로 falco -V 를 돌린다. container 플러그인 필드(container.*, k8s.*)는
# 기본 falco.yaml 이 플러그인을 로드하므로 함께 검증된다.
set -euo pipefail
PCS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${PCS_DIR}/.." && pwd)"
FALCO_IMAGE="${FALCO_IMAGE:-falcosecurity/falco:0.45.2}"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT
cp "${PCS_DIR}/rules/pcs-rules.yaml" "${TMP}/pcs_rules.yaml"
# 원본 PBL 룰도 추출해서 같이 검증
python3 - "${ROOT_DIR}/category1/falco-values.yaml" "${TMP}/pbl_rules.yaml" <<'PY'
import sys
src, dst = sys.argv[1], sys.argv[2]
lines = open(src).read().splitlines()
out, on = [], False
for l in lines:
    if l.strip().startswith("pbl_rules.yaml:"):
        on = True; continue
    if on:
        out.append(l[4:] if l.startswith("    ") else l)
open(dst, "w").write("\n".join(out) + "\n")
PY
docker run --rm -v "${TMP}:/rules:ro" "${FALCO_IMAGE}" \
  falco -V /etc/falco/falco_rules.yaml -V /rules/pbl_rules.yaml -V /rules/pcs_rules.yaml
