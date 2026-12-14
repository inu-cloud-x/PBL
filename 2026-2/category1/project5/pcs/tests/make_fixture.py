#!/usr/bin/env python3
"""파이프라인 스모크 테스트용 '합성' 데이터 생성기.

주의: 이 데이터는 실제 Falco 출력이 아니다. 각 시나리오에서 룰 설계상 기대되는 이벤트를
손으로 흉내 낸 것이며 correlator.py / evaluate.py 의 코드 동작 확인에만 쓴다.
발표·보고서의 결과 수치는 반드시 실제 클러스터에서 runner.sh 로 만든 results/ 를 사용할 것.
"""
import csv
import json
import os
import sys

OUT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "fixtures")
os.makedirs(OUT, exist_ok=True)
T0 = 1_794_000_000 * 10**9
FE, BE, SA, INIT = "frontend-5d9977c59f-gk4cs", "backend-d789b4457-dl6l6", "pcs-legit-sa-reader-6b7c-x1", "pcs-init-script-app-7d8-y2"
TOKEN = "/var/run/secrets/kubernetes.io/serviceaccount/token"

STAGE = {
    "PCS Credential File Read": ("credential_access", "Warning", ["pcs_lineage_exec"]),
    "PCS Credential File Read by App": ("credential_access", "Informational", ["pcs_lineage_app"]),
    "PCS Environment Discovery": ("discovery", "Notice", ["pcs_lineage_exec"]),
    "PCS Credential Path Probing": ("discovery", "Notice", ["pcs_lineage_exec"]),
    "PCS Credential Search": ("discovery", "Notice", ["pcs_lineage_exec"]),
    "PCS Recon Command in App Container": ("discovery", "Notice", ["pcs_lineage_exec"]),
    "PCS Exec From Writable Path": ("execution", "Warning", []),
    "PCS Chmod in Writable Path": ("execution", "Notice", []),
}


def ev(ts, rule, pod, proc, cmd, target="", vpid=40, pvpid=0, pname="containerd-shim", container=None):
    of = {"evt.time": ts, "k8s.pod.name": pod, "k8s.ns.name": "pbl-security",
          "container.name": container or pod.split("-")[0], "proc.name": proc, "proc.cmdline": cmd,
          "proc.pname": pname, "proc.aname[2]": "containerd-shim", "proc.vpid": vpid, "proc.pvpid": pvpid,
          "fd.name": target}
    if rule.startswith("PCS "):
        stage, prio, extra = STAGE[rule]
        tags = ["pcs", f"pcs_stage_{stage}"] + extra
    else:
        prio = "Informational" if rule.startswith("PBL Normal") else "Warning"
        tags = ["pbl"]
    return {"rule": rule, "priority": prio, "tags": tags, "output_fields": of, "source": "syscall",
            "output": f"{'PCS_EVENT' if rule.startswith('PCS') else 'PBL_EVENT'} synthetic"}


# 시나리오별 기대 이벤트 (오프셋 초, 룰, pod, proc, cmd, target, 앱계열 여부)
EXPECT = {
    "normal": [(1, "PBL Normal Temporary File Activity", FE, "sh", "sh -c ...", "/tmp/openmetadata-normal-session"),
               (1, "PCS Recon Command in App Container", FE, "id", "id", ""),
               (1, "PCS Recon Command in App Container", FE, "uname", "uname -a", "")],
    "normal_2": [(o, "PCS Credential File Read by App", SA, "cat", f"cat {TOKEN}", TOKEN, "app") for o in (2, 7, 12, 17, 22)],
    "normal_3": [(1, "PCS Environment Discovery", BE, "env", "env", ""),
                 (1, "PCS Recon Command in App Container", BE, "id", "id", ""),
                 (1, "PCS Recon Command in App Container", BE, "ps", "ps", "")],
    "normal_4": [(3, "PCS Chmod in Writable Path", INIT, "chmod", "chmod +x /tmp/app-init.sh", "/tmp/app-init.sh", "app"),
                 (3, "PCS Exec From Writable Path", INIT, "app-init.sh", "/bin/sh /tmp/app-init.sh", "/bin/busybox", "app")],
    "abnormal_1": [(1, "PBL OpenMetadata Environment Discovery", BE, "env", "env", ""),
                   (1, "PCS Environment Discovery", BE, "env", "env", ""),
                   (1, "PCS Environment Discovery", BE, "cat", "cat /proc/1/environ", "/proc/1/environ"),
                   (1, "PCS Credential Path Probing", BE, "sh", "sh -c ...", "/etc/shadow")],
    "abnormal_2": [(1, "PBL OpenMetadata ServiceAccount Token Access", BE, "cat", f"cat {TOKEN}", TOKEN),
                   (1, "PCS Credential File Read", BE, "cat", f"cat {TOKEN}", TOKEN)],
    "abnormal_3": [(0, "PBL OpenMetadata Payload Execution", FE, "sh", "sh /tmp/openmetadata-payload.sh", ""),
                   (0, "PCS Chmod in Writable Path", FE, "chmod", "chmod +x /tmp/openmetadata-payload.sh", ""),
                   (0, "PCS Exec From Writable Path", FE, "sh", "sh /tmp/openmetadata-payload.sh", ""),
                   (0, "PCS Recon Command in App Container", FE, "id", "id", "")],
    "abnormal_4": [(1, "PCS Credential File Read", BE, "head", f"head -c 64 {TOKEN}", TOKEN),
                   (1, "PCS Credential File Read", BE, "base64", f"base64 {TOKEN}", TOKEN),
                   (3, "PCS Credential File Read", FE, "od", f"od -c {TOKEN}", TOKEN)],
    "abnormal_5": [(0, "PCS Chmod in Writable Path", FE, "chmod", "chmod 700 /dev/shm/.kworker-update", ""),
                   (0, "PCS Exec From Writable Path", FE, ".kworker-update", "/bin/sh ./.kworker-update", ""),
                   (0, "PCS Recon Command in App Container", FE, "id", "id", ""),
                   (2, "PCS Exec From Writable Path", BE, "busybox", "/var/tmp/.cache/busybox id", "")],
    "abnormal_6": [(1, "PCS Environment Discovery", BE, "printenv", "printenv", ""),
                   (1, "PCS Environment Discovery", BE, "strings", "strings /proc/1/environ", "/proc/1/environ"),
                   (3, "PCS Credential Search", FE, "find", "find / -maxdepth 4 -name *.kube*", ""),
                   (3, "PCS Credential Path Probing", FE, "stat", "stat /etc/shadow", "/etc/shadow")],
    "abnormal_7": [(0, "PBL Normal Curl Health Check", FE, "sh", "sh -c cat token > health", ""),
                   (0, "PCS Credential File Read", FE, "cat", f"cat {TOKEN}", TOKEN),
                   (2, "PBL Normal Temporary File Activity", FE, "sh", "sh -c ...", ""),
                   (2, "PCS Environment Discovery", FE, "cat", "cat /proc/1/environ", "/proc/1/environ")],
    "abnormal_chain": [(0, "PCS Recon Command in App Container", BE, "id", "id", ""),
                       (0, "PCS Environment Discovery", BE, "printenv", "printenv", ""),
                       (5, "PCS Credential File Read", BE, "head", f"head -c 64 {TOKEN}", TOKEN),
                       (10, "PCS Chmod in Writable Path", BE, "chmod", "chmod +x /dev/shm/.s", ""),
                       (10, "PCS Exec From Writable Path", BE, ".s", "/bin/sh /dev/shm/.s", "")],
}
LABEL = {k: ("normal" if k.startswith("normal") else "attack") for k in EXPECT}
DUR = {"normal_2": 25, "abnormal_chain": 14, "normal_4": 10}
PREFIX = {"normal": "frontend-", "normal_2": "pcs-legit-sa-reader-", "normal_3": "backend-",
          "normal_4": "pcs-init-script-app-", "abnormal_1": "backend-", "abnormal_2": "backend-",
          "abnormal_3": "frontend-", "abnormal_4": "frontend-;backend-", "abnormal_5": "frontend-;backend-",
          "abnormal_6": "frontend-;backend-", "abnormal_7": "frontend-", "abnormal_chain": "backend-"}

GAP = 65
t = T0
runs, events, rid = [], [], 0
for rep in (1, 2):
    for name, exp in EXPECT.items():
        rid += 1
        start = t
        for item in exp:
            off, rule, pod, proc, cmd, target = item[:6]
            app = len(item) > 6
            events.append(ev(start + off * 10**9 + 1000, rule, pod, proc, cmd, target,
                             vpid=1 if app and rule.startswith("PCS Cred") else 30,
                             pvpid=1 if app else 0, pname="sh" if app else "containerd-shim"))
        end = start + DUR.get(name, 4) * 10**9
        runs.append([rid, name, LABEL[name], rep, start, end, "", "", PREFIX[name], 0])
        t = end + GAP * 10**9

with open(os.path.join(OUT, "runs.csv"), "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["run_id", "scenario", "label", "rep", "start_ns", "end_ns", "start_iso", "end_iso", "target_prefixes", "exit_code"])
    w.writerows(runs)
with open(os.path.join(OUT, "falco_raw.jsonl"), "w") as f:
    f.write("Falco version: 0.45.2 (non-json line, must be ignored)\n")
    for e in events:
        f.write(json.dumps(e) + "\n")
print(f"synthetic fixture: {len(runs)} runs, {len(events)} events -> {OUT}")
