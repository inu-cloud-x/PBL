#!/usr/bin/env bash
# rules/pcs-rules.yaml 을 Helm customRules 형식(falco-values-pcs.yaml)으로 변환한다.
# 원본 category1/falco-values.yaml 의 pbl_rules.yaml 키와 겹치지 않도록 pcs_rules.yaml 키를 쓴다.
# Helm 은 여러 --values 의 map 을 병합하므로 두 파일을 함께 넘기면 PBL + PCS 룰이 동시에 로드된다.
set -euo pipefail
PCS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="${PCS_DIR}/falco-values-pcs.yaml"
{
  echo "# 자동 생성 파일: pcs/build_values.sh 로 rules/pcs-rules.yaml 에서 만든다. 직접 수정하지 말 것."
  echo "customRules:"
  echo "  pcs_rules.yaml: |-"
  sed 's/^/    /' "${PCS_DIR}/rules/pcs-rules.yaml" | sed 's/^    $//'
} >"${OUT}"
echo "[build_values] wrote ${OUT}"
