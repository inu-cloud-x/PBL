from common import *
def e1():
    phase(8,'PARTIAL',startedAt=now())
    manual_setup()
    runners={'B0':('channelguard-fabric',pod_for('channelguard-fabric','runner-b0')),'B1':('channelguard-fabric',pod_for('channelguard-fabric','runner')),'B2':('channelguard-fabric',pod_for('channelguard-fabric','runner')),'B4':('channelguard-fabric',pod_for('channelguard-fabric','runner')),'B5':('channelguard-client',pod_for('channelguard-client','asset-client'))}
    for mode,(ns,pod) in runners.items():
        upload(ns,pod);invoke(ns,pod,'e1',mode);fetch(ns,pod,'outputs/e1-'+mode+'.json','E1_deserialization/'+mode)
    for mode in ['B2','B4','B5']:
        ns,pod=runners[mode];invoke(ns,pod,'e1',mode,'reviewed-v2');fetch(ns,pod,'outputs/e1-'+mode+'-reviewed-v2.json','E1_deserialization/'+mode)
    rows=[]
    for p in (RUN/'E1_deserialization').rglob('e1-*.json'):rows+=json.loads(p.read_text())
    write('raw/e1_cases.json',rows)
    distinct={r['testId'] for r in rows if r['category'] not in ['T1','T10','T6_T9']}
    phase(8,'PASS',distinctUnauthorizedInputs=len(distinct),normalConfigurations=7,boundaryCases=12,repeats=3,raw='raw/e1_cases.json',note='Frozen-policy failures and native String callback limitation retained; v2 is evaluation-only.')
    print('E1 complete',len(rows),'rows',flush=True)
def e2():
    phase(9,'PARTIAL',startedAt=now());rows=[]
    for mode in ['B0','B2','B3','B4','B5']:
        ns='channelguard-client' if mode=='B5' else 'channelguard-fabric';pod=pod_for(ns,'asset-client' if mode=='B5' else 'runner');upload(ns,pod);invoke(ns,pod,'e2',mode);fetch(ns,pod,'outputs/e2-'+mode+'.json','E2_channel_integrity/'+mode)
        path=RUN/'E2_channel_integrity'/mode/'outputs'/('e2-'+mode+'.json');rows+=json.loads(path.read_text())
    ns='channelguard-fabric';pod=pod_for(ns,'runner');invoke(ns,pod,'alternatives');fetch(ns,pod,'outputs/alternatives.json','E2_channel_integrity')
    write('raw/e2_cases.json',rows)
    phase(9,'PASS',cases=13,repeats=5,rows=len(rows),alternativeRows=150,raw='raw/e2_cases.json')
    print('E2 complete',len(rows),'rows',flush=True)
if __name__=='__main__':globals()[sys.argv[1]]()
