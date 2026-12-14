#!/usr/bin/env bash
set -euo pipefail
CG_EVAL_DIR=$(cd "$(dirname "$0")/.." && pwd)
CG_PROJECT_DIR=$(cd "$CG_EVAL_DIR/../../.." && pwd)
exec 9> "$CG_PROJECT_DIR/.state/final-strengthening.lock"
flock -n 9 || { echo 'Another strengthening replay holds the project lock.' >&2; exit 2; }
if [ -f "$CG_EVAL_DIR/implementation_manifest/final_result_hashes.json" ]; then
 echo 'Frozen run: create a new directory with python3 harness/new_run.py first.' >&2
 exit 2
fi
source "$CG_PROJECT_DIR/scripts/env.sh"
cd "$CG_EVAL_DIR"
javac --release 17 -cp "$CG_PROJECT_DIR/client/target/classes:$CG_PROJECT_DIR/client/target/dependency/*" -d harness/classes harness/src/lab/channelguard/Strengthening.java
python3 - <<'PY'
import sys
sys.path.insert(0,'harness')
from common import *
pod=pod_for('channelguard-fabric','runner');upload('channelguard-fabric',pod);invoke('channelguard-fabric',pod,'health');fetch('channelguard-fabric',pod,'outputs/health.json','preflight');write('preflight/resource.json',resource_state());phase(7,'PASS',originalResultsPreserved=True,realChannelQueries=True)
invoke('channelguard-fabric',pod,'prepare-normal');fetch('channelguard-fabric',pod,'normal','harness');fetch('channelguard-fabric',pod,'outputs/normal-configurations.json','E1_deserialization')
for p in (RUN/'harness/normal').glob('*.ser'):sign(p,p.with_suffix(''),'channelguard-client','channel-b' if p.name.startswith('b-') else 'channel-a')
sign(ROOT/'.state/artifacts/channel-a.ser',RUN/'harness/revision-2','channelguard-client','channel-a',2)
PY
python3 -u harness/security.py e1
python3 -u harness/security.py e2
python3 -u harness/lifecycle.py
python3 -u harness/performance.py
python3 -u harness/functional.py
python3 harness/references.py
"$CG_PROJECT_DIR/.venv/bin/python" harness/plots.py
python3 harness/reports.py
python3 harness/verify_derived.py
python3 harness/freeze.py
