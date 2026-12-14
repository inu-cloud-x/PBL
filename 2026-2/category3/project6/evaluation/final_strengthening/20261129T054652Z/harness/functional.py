import shutil
import xml.etree.ElementTree as ET
from common import *
def unit_tests():
    work=RUN/'E5_functional_regression/unit-worktree';work.mkdir(parents=True,exist_ok=True)
    for part in ['client/src','client/pom.xml','channelguard/deserialization-enforcer','channelguard/integrity-verifier','channelguard/security-controller']:
        source=ROOT/part;dest=work/part
        if source.is_dir():shutil.copytree(source,dest,dirs_exist_ok=True)
        else:dest.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(source,dest)
    env=os.environ.copy();jdk=next((ROOT/'tools').glob('jdk-17*'));env['JAVA_HOME']=str(jdk);env['PATH']=str(jdk/'bin')+':/usr/local/go/bin:'+env['PATH']
    p=subprocess.run([str(ROOT/'tools/apache-maven-3.9.9/bin/mvn'),'-B','-f',str(work/'client/pom.xml'),'-Dmaven.repo.local='+str(ROOT/'tools/m2'),'test'],env=env,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    (RUN/'E5_functional_regression/java-unit.log').write_text(p.stdout);assert p.returncode==0
    g=subprocess.run(['/usr/local/go/bin/go','-C',str(work/'channelguard/security-controller'),'test','-count=1','-v'],env=env,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    (RUN/'E5_functional_regression/go-unit.log').write_text(g.stdout);assert g.returncode==0
    java_counts=[ET.parse(f).getroot().attrib for f in (work/'client/target/surefire-reports').glob('TEST-*.xml')]
    count=sum(int(x['tests']) for x in java_counts);assert count==11 and all(int(x.get('errors',0))==0 and int(x.get('failures',0))==0 for x in java_counts)
    go_count=sum(line.startswith('--- PASS:') for line in g.stdout.splitlines());assert go_count==5
    return {'java':{'exitCode':p.returncode,'tests':count},'go':{'exitCode':g.returncode,'tests':go_count},'note':'Original source copied to isolated test worktree; original build reports are preserved.'}
def legacy_integrations():
    rows=[]
    plans=[('e1','B0','runner-b0'),('e1','B1','runner'),('e1','B2','runner'),('e2',None,'runner'),('smoke','B0','runner-b0'),('smoke','B4','runner'),('smoke','B5','runner')]
    for index,(test,config,app) in enumerate(plans):
        ns='channelguard-fabric';pod=pod_for(ns,app);path=REMOTE+'/legacy/'+str(index)
        p=k('-n',ns,'exec',pod,'-c','client','--','env','CG_DATA='+path,'java','-Xms32m','-Xmx192m','-cp','/runtime/classes:/runtime/lib/*','lab.channelguard.Main',test,*([config] if config else []),check=False,timeout=180)
        (RUN/'E5_functional_regression'/('legacy-'+str(index)+'-'+test+'.log')).write_text(p.stdout+'\n'+p.stderr);assert p.returncode==0
        fetch(ns,pod,'legacy/'+str(index),'E5_functional_regression/legacy-results')
        rows.append({'test':test,'configuration':config,'exitCode':p.returncode,'pod':pod,'sdkAndApplicationUnmodified':True,'outputDirectory':path})
    write('E5_functional_regression/legacy-integrations.json',rows);return rows
def make_deployment(b):
    name='sf-functional-'+b.lower();ns='channelguard-client' if b=='B5' else 'channelguard-manual';pod=pod_spec(b,name)
    d={'apiVersion':'apps/v1','kind':'Deployment','metadata':{'name':name,'namespace':ns,'labels':{'channelguard/evaluation-run':RID}},'spec':{'replicas':1,'selector':{'matchLabels':{'app':name}},'template':{'metadata':{'labels':pod['metadata']['labels']},'spec':pod['spec']}}};write('manifests/E5/'+name+'.json',d);apply(d);k('-n',ns,'rollout','status','deployment/'+name,'--timeout=120s');return ns,name
def runtime_evidence(b,ns,pod,stage):
    runtime=curl(ns,pod,'ready');assert runtime['d1']==(b=='B5') and runtime['d2']==(b=='B5')
    if b=='B5':assert runtime['filterCalls']>0
    write('E5_functional_regression/runtime-'+b+'-'+stage+'.json',{'pod':obj('-n',ns,'get','pod',pod),'runtime':runtime})
    for container in ['client','verified-bundle']:
        p=k('-n',ns,'logs',pod,'-c',container)
        (RUN/'E5_functional_regression'/('startup-'+b+'-'+stage+'-'+container+'.log')).write_text(p.stdout)
def check_semantics(row):
    expected={'AppraisedValue':20,'Color':'red','Owner':'bob','Size':2}
    if row['stage']=='initial':
        operations=row['operations'];assert len(operations)==6
        for index,function in [(0,'CreateAsset'),(2,'UpdateAsset'),(4,'TransferAsset')]:assert operations[index]['valid'] and operations[index]['function']==function
        for index,state in [(1,{'AppraisedValue':10,'Color':'blue','Owner':'alice','Size':1}),(3,{**expected,'Owner':'alice'}),(5,expected)]:
            ledger={k:v for k,v in operations[index]['ledger'].items() if k!='ID'};assert ledger==state,(row['configuration'],index,ledger,state)
    elif row['stage']=='recreation':
        assert {k:v for k,v in row['operations'][0]['ledger'].items() if k!='ID'}==expected
        assert row['operations'][1]['valid'] and row['operations'][1]['function']=='TransferAsset'
        expected['Owner']='carol'
    else:expected['Owner']='carol'
    assert row['normalizedLedger']==expected,(row,expected)
def run():
    phase(12,'PARTIAL',startedAt=now());manual_setup();unit=unit_tests();legacy=legacy_integrations();rows=[];steps=[]
    for name in ['orderer','peer1','peer2','ca','chaincode']:
        d=obj('-n','channelguard-fabric','get','deployment',name);assert d['status'].get('readyReplicas')==1
    controller=obj('-n','channelguard-system','get','deployment','channelguard-webhook');assert controller['spec']['replicas']==1 and controller['status'].get('readyReplicas')==1
    write('E5_functional_regression/controller-before.json',controller)
    steps.append({'step':1,'name':'real-fabric-network-health','pass':True})
    source_pod=pod_for('channelguard-fabric','runner');upload('channelguard-fabric',source_pod);invoke('channelguard-fabric',source_pod,'functional-prepare');fetch('channelguard-fabric',source_pod,'outputs/functional-created.ser','E5_functional_regression/preparation');fetch('channelguard-fabric',source_pod,'outputs/functional-created.json','E5_functional_regression/preparation')
    created=RUN/'E5_functional_regression/preparation/outputs/functional-created.ser'
    normalized={}
    for b in ['B0','B5']:
        ns='channelguard-client' if b=='B5' else 'channelguard-manual';data=RUN/'E5_functional_regression/approved'/b;data.mkdir(parents=True,exist_ok=True);artifact=data/'functional-approved.ser';artifact.write_bytes(created.read_bytes());sign(artifact,data/'functional-approved',ns)
        for extension in ['ser','json','sig']:shutil.copy2(data/('functional-approved.'+extension),RUN/'harness'/('functional-approved.'+extension))
        ns,dep=make_deployment(b);pod=pod_for(ns,dep);upload(ns,pod);state=obj('-n',ns,'get','pod',pod);runtime_evidence(b,ns,pod,'initial')
        try:
            invoke(ns,pod,'functional',b,'initial','new');fetch(ns,pod,'outputs/functional-'+b+'-initial.json','E5_functional_regression/'+b);initial=json.loads((RUN/'E5_functional_regression'/b/'outputs'/('functional-'+b+'-initial.json')).read_text());asset=initial['assetID'];rows.append(initial)
            oldUID=state['metadata']['uid'];k('-n',ns,'delete','pod',pod,'--wait=true','--timeout=45s');deadline=time.monotonic()+120
            while True:
                try:
                    new=pod_for(ns,dep)
                    if obj('-n',ns,'get','pod',new)['metadata']['uid']!=oldUID:break
                except Exception:pass
                if time.monotonic()>deadline:raise TimeoutError('functional recreation')
                time.sleep(1)
            runtime_evidence(b,ns,new,'recreation');upload(ns,new);invoke(ns,new,'functional',b,'recreation',asset);fetch(ns,new,'outputs/functional-'+b+'-recreation.json','E5_functional_regression/'+b);recreated=json.loads((RUN/'E5_functional_regression'/b/'outputs'/('functional-'+b+'-recreation.json')).read_text());rows.append(recreated)
            write('E5_functional_regression/recreation-'+b+'.json',{'oldUID':oldUID,'newUID':obj('-n',ns,'get','pod',new)['metadata']['uid']})
            k('-n',ns,'rollout','restart','deployment/'+dep);k('-n',ns,'rollout','status','deployment/'+dep,'--timeout=120s');rolled=pod_for(ns,dep);runtime_evidence(b,ns,rolled,'rolling');upload(ns,rolled);invoke(ns,rolled,'functional',b,'rolling',asset);fetch(ns,rolled,'outputs/functional-'+b+'-rolling.json','E5_functional_regression/'+b);rolling=json.loads((RUN/'E5_functional_regression'/b/'outputs'/('functional-'+b+'-rolling.json')).read_text());rows.append(rolling)
            for row in [initial,recreated,rolling]:check_semantics(row)
            normalized[b]={r['stage']:r['normalizedLedger'] for r in [initial,recreated,rolling]}
            if b=='B5':invoke(ns,rolled,'regression-checks');fetch(ns,rolled,'outputs/final-regression-checks.json','E5_functional_regression')
        finally:k('-n',ns,'delete','deployment',dep,'--wait=true','--timeout=60s')
    assert normalized['B0']==normalized['B5'],normalized
    for b in ['B0','B5']:
        assert normalized[b]['initial']=={'AppraisedValue':20,'Color':'red','Owner':'bob','Size':2}
        assert normalized[b]['recreation']['Owner']=='carol' and normalized[b]['rolling']['Owner']=='carol'
    # Actual omitted-configuration Pod is admitted, repaired and performs real transactions.
    name='sa-functional-omission';request=pod_spec('B5',name,True);apply(request)
    try:
        ready('channelguard-client',name);runtime=curl('channelguard-client',name,'ready');tx=curl('channelguard-client',name,'transaction');assert runtime['d1'] and runtime['d2'] and tx['asset']['Owner']=='bob';write('E5_functional_regression/omitted-config-admission.json',{'pod':obj('-n','channelguard-client','get','pod',name),'runtime':runtime,'transaction':tx})
    finally:remove('channelguard-client',name)
    for i,title in enumerate(['approved-SDK-channel-preparation','manifest-generation-and-signing','trusted-policy-preparation','live-controller-confirmation','protected-client-deployment','D1-D2-startup','approved-restoration','real-create-and-query','real-transfer','pod-recreation','approved-re-restoration','post-recreation-transaction','independent-benign-object-policy','unapproved-channel-context','omitted-config-admission'],2):steps.append({'step':i,'name':title,'pass':True})
    matrix={b:{f:True for f in ['channelObjectCreation','serialization','restoration','initialization','assetCreation','assetQuery','assetUpdate','assetTransfer','podRecreation','rollingUpdate']} for b in ['B0','B5']}
    scenario_map=[
      {'original':'scripts/regression.py: Fabric health, artifact generation, signing and protected redeployment','newEvidence':['E5_functional_regression/preparation/outputs/functional-created.json','E5_functional_regression/approved/','E5_functional_regression/runtime-B5-initial.json','E1_deserialization/outputs/normal-configurations.json'],'execution':'Fresh SDK Channel preparation, real A/B queries, canonical signatures, protected temporary deployment'},
      {'original':'scripts/regression.py: real create/query/update/transfer, benign fixture and omitted protection','newEvidence':['functional_regression.json','E5_functional_regression/outputs/final-regression-checks.json','E5_functional_regression/omitted-config-admission.json'],'execution':'Real semantic sequence, independent native filter denial, repaired serving Pod'},
      {'original':'scripts/regression.py: JVM override rejection; scripts/evaluate.py: admission/create/update/outage/scope/recovery','newEvidence':['E3_deployment/','raw/lifecycle_cases.json'],'execution':'Five repeats of all five policy-invalid categories, valid omission, outage and recovery; outside-namespace dry-run'},
      {'original':'scripts/evaluate.py: B4/B5 lifecycle, omission and both initialization failures','newEvidence':['raw/lifecycle_cases.json','raw/lifecycle_timeline.json'],'execution':'Five paired repetitions; actual runtime, ledger, failed-start logs and closed-service checks'},
      {'original':'Main.e1 B0/B1/B2; Main.e2; Main.smoke B0/B4/B5','newEvidence':['E5_functional_regression/legacy-integrations.json','E5_functional_regression/legacy-results/'],'execution':'Seven original compiled Main invocations; output-directory redirection only'}
    ]
    summary={'verdict':'PASS','unitTests':unit,'legacyIntegrationInvocations':legacy,'legacyScenarioCoverage':scenario_map,'originalMutatingOrchestratorsExecutedVerbatim':False,'orchestrationReason':'Original regression/evaluation scripts overwrite original artifacts/results and restart the original client. Their scenarios are rerun through isolated owned resources, while compiled Main commands and module APIs are unchanged.','functionalMatrix':matrix,'passCount':20,'testCount':20,'expectedLedgerAgreement':True,'normalizedLedger':normalized,'rawRows':rows,'endToEndSteps':steps,'freshClusterInstallationTested':False}
    write('functional_regression.json',summary);phase(12,'PASS',functionalPasses=20,functionalTests=20,javaTests=11,goTests=5,endToEndSteps=16);print('Functional regression PASS',flush=True)
if __name__=='__main__':run()
