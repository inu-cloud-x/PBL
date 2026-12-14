#!/usr/bin/env bash
set -uo pipefail
source "$(dirname "$0")/env.sh"
mkdir -p results
{
 date -u --iso-8601=seconds
 uname -a
 cat /etc/os-release
 nproc
 free -h
 df -h .
 for command in docker kubectl kind java mvn go python3; do command -v "$command" || true; done
 docker version 2>&1 || true
 kubectl --context "$CG_CONTEXT" version -o json
 kubectl --context "$CG_CONTEXT" get nodes -o wide
 kubectl --context "$CG_CONTEXT" get ns
 kubectl --context "$CG_CONTEXT" get storageclass
 java -version 2>&1
 mvn -version
 go version
 python3 --version
} > results/environment_preflight.log
python3 - <<'PY'
import json,subprocess,platform,datetime,pathlib
def run(cmd):
 p=subprocess.run(cmd,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True);return {'command':cmd,'exit_code':p.returncode,'output':p.stdout}
x={'recorded_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'platform':platform.platform(),'tools':{k:run(v) for k,v in {'java':['java','-version'],'maven':['mvn','-version'],'go':['go','version'],'kubernetes':['kubectl','version','-o','json'],'sdk':['echo','2.2.26'],'fabric':['peer','version']}.items()}}
pathlib.Path('results/version_manifest.json').write_text(json.dumps(x,indent=2))
PY
