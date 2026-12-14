import json,pathlib,copy
from kube import *
from deploy_client import spec,execute
NS='channelguard-fabric'
obj=spec(NS,'runner-b0')
# Keep uid and resources equal; omit B1's seccomp, capability and read-only-root restrictions.
s=obj['spec']['template']['spec'];s['securityContext']={'runAsUser':1000,'runAsGroup':1000};s['containers'][0].pop('securityContext');s['initContainers'][0].pop('securityContext')
apply(obj,'runner-b0');print(k('-n',NS,'rollout','status','deployment/runner-b0','--timeout=120s'))
for mode,dep in [('B0','runner-b0'),('B1','runner'),('B2','runner')]:
    log=k('-n',NS,'exec','deployment/'+dep,'-c','client','--','java','-Xms64m','-Xmx384m','-cp','/runtime/classes:/runtime/lib/*','lab.channelguard.Main','e1',mode)
    (ROOT/'evaluation/E1_deserialization/baseline'/f'{mode}.log').write_text(log)
    data=json.loads((ROOT/'.state/work'/f'e1-{mode}.json').read_text())
    for row in data['rows']:
        if row['input']=='benign-fixture':assert row['exception']==('java.io.InvalidClassException' if mode=='B2' else 'java.lang.ClassCastException')
    (ROOT/'evaluation/raw'/f'e1-{mode}.json').write_text(json.dumps(data,indent=2))
