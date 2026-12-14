#!/usr/bin/env bash
# Shared helpers for the scenario scripts.
NS="${NS:-pbl-security}"

pod_of() {           # pod_of <app>  -> current pod name
  kubectl -n "${NS}" get pod -l "app=$1" -o jsonpath='{.items[0].metadata.name}'
}

pod_ip_of() {        # pod_ip_of <app> -> current pod IP
  kubectl -n "${NS}" get pod -l "app=$1" -o jsonpath='{.items[0].status.podIP}'
}

stop_leftover_loops() {   # kill request loops left in the pods by an interrupted run
  local fe be
  fe="$(pod_of frontend)"; be="$(pod_of backend)"
  kubectl -n "${NS}" exec -c frontend "${fe}" -- pkill -f 'for w in' >/dev/null 2>&1 || true
  kubectl -n "${NS}" exec "${be}" -- pkill -f 'for w in' >/dev/null 2>&1 || true
}

wait_ready() {       # rollouts done, old pods gone, all pods Ready
  for d in frontend backend db; do
    kubectl -n "${NS}" rollout status "deployment/${d}" --timeout=180s >/dev/null
  done
  # old pods stay Terminating for up to 30 s; pod_of must not pick one
  local old p
  old="$(kubectl -n "${NS}" get pods -o go-template='{{range .items}}{{if .metadata.deletionTimestamp}}{{.metadata.name}}{{"\n"}}{{end}}{{end}}')"
  for p in ${old}; do
    kubectl -n "${NS}" wait --for=delete "pod/${p}" --timeout=120s >/dev/null 2>&1 || true
  done
  for d in frontend backend db; do   # exactly one pod per app
    [[ "$(kubectl -n "${NS}" get pod -l "app=${d}" --no-headers 2>/dev/null | wc -l)" -eq 1 ]] || return 1
  done
  kubectl -n "${NS}" wait --for=condition=Ready pod --all --timeout=180s >/dev/null
}
