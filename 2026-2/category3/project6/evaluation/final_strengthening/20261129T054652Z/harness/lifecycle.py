import threading
from common import *
PREFIX='sl'
SELECT='channelguard/evaluation-run='+RID
records=[];timeline=[];seen=set();stop=threading.Event()
def pods(ns):return obj('-n',ns,'get','pods','-l',SELECT)['items']
def sample():
    while not stop.is_set():
        for ns in ['channelguard-manual','channelguard-client']:
            try:
                items=pods(ns);row={'at':now(),'namespace':ns,'pods':[]}
                for p in items:
                    seen.add(p['metadata']['uid']);row['pods'].append({'name':p['metadata']['name'],'uid':p['metadata']['uid'],'deleting':bool(p['metadata'].get('deletionTimestamp')),'phase':p['status']['phase'],'conditions':p['status'].get('conditions',[]),'containerStatuses':p['status'].get('containerStatuses',[])})
                timeline.append(row)
            except Exception as e:timeline.append({'at':now(),'namespace':ns,'error':str(e)})
        stop.wait(2)
def snapshot(b,scenario,repeat,recovery=None,deployment_success=True):
    ns='channelguard-client' if b=='B5' else 'channelguard-manual';rows=[];allpods=pods(ns)
    for p in allpods:
        seen.add(p['metadata']['uid'])
        if p['metadata'].get('deletionTimestamp') or p['status']['phase']!='Running':continue
        name=p['metadata']['name'];row={'name':name,'uid':p['metadata']['uid'],'phase':'Running','pod':p,'autoInjected':p['metadata'].get('annotations',{}).get('channelguard/protected-by')=='channelguard-v1','serving':False,'protected':False}
        try:
            runtime=curl(ns,name,'ready');asset=curl(ns,name,'asset');row.update(serving=True,runtime=runtime,actualLedger=asset,protected=bool(runtime['d1'] and runtime['d2'] and runtime['filterCalls']>0 and runtime['channel']=='channel-a'))
        except Exception as e:row['serviceProbeError']=str(e)
        log=k('-n',ns,'logs',name,'-c','client',check=False).stdout;row['startupLog']=log;rows.append(row)
    total=len(rows);protected=sum(x['protected'] for x in rows)
    result={'at':now(),'configuration':b,'scenario':scenario,'repeat':repeat,'cohortRunningPods':total,'protectedRunningPods':protected,'coverage':protected/total if total else None,'automaticallyProtectedPods':sum(x['protected'] and x['autoInjected'] for x in rows),'unprotectedRunningPods':total-protected,'unprotectedServingPods':sum(x['serving'] and not x['protected'] for x in rows),'normalDeploymentSuccess':deployment_success,'recoverySeconds':recovery,'pods':rows}
    records.append(result);write('E3_deployment/snapshot-'+b+'-'+scenario+'-'+str(repeat)+'.json',result)
    print(json.dumps({k:v for k,v in result.items() if k!='pods'}),flush=True);return result
def deployment(b,repeat):
    ns='channelguard-client' if b=='B5' else 'channelguard-manual';name='sl-'+b.lower()+'-'+str(repeat)
    pod=pod_spec(b,name);pod['spec']['readinessGates']=pod['spec'].get('readinessGates',[]) # no extra gate condition
    pod['spec'].pop('readinessGates',None)
    value={'apiVersion':'apps/v1','kind':'Deployment','metadata':{'name':name,'namespace':ns,'labels':{'channelguard/evaluation-run':RID}},'spec':{'replicas':1,'selector':{'matchLabels':{'app':name}},'template':{'metadata':{'labels':pod['metadata']['labels']},'spec':pod['spec']}}}
    write('manifests/E3/'+name+'.json',value);start=time.monotonic();apply(value);k('-n',ns,'rollout','status','deployment/'+name,'--timeout=120s');snapshot(b,'L1_initial',repeat,time.monotonic()-start)
    return ns,name
def normal_transaction(ns,dep,tag):
    name=pod_for(ns,dep);r=curl(ns,name,'transaction');assert r['asset']['Owner']=='bob';write('E3_deployment/transaction-'+tag+'.json',r)
def rejected_request(pod,label,repeat):
    start=time.monotonic();p=k('create','-f','-','--dry-run=server','-o','json',input=json.dumps(pod),check=False)
    row={'at':now(),'test':label,'repeat':repeat,'dryRun':True,'exitCode':p.returncode,'stdout':p.stdout,'stderr':p.stderr,'seconds':time.monotonic()-start};write('E3_deployment/admission-'+label+'-'+str(repeat)+'.json',row);return row
def create_temporary(b,name,omission=False):
    pod=pod_spec(b,name,False)
    if omission:
        pod['spec']['containers'][0]['command']=pod['spec']['containers'][0]['command'][:6]+['serve-baseline'];pod['spec']['containers'][0]['env']=[x for x in pod['spec']['containers'][0]['env'] if x['name'] not in ['CG_D1','CG_D2']]
    write('manifests/E3/'+name+'.json',pod);apply(pod);ready(pod['metadata']['namespace'],name);return pod['metadata']['namespace']
def startup_failure(b,kind,repeat):
    ns='channelguard-client' if b=='B5' else 'channelguard-manual';name='sf-'+b.lower()+'-'+kind+'-'+str(repeat);old=obj('-n',ns,'get','secret','runtime-policy');key='d1.json' if kind=='d1' else 'verification.der';bad=b'{"id":"invalid-evaluation-policy","classes":[]}' if kind=='d1' else b'invalid-evaluation-public-key'
    try:
        k('-n',ns,'patch','secret','runtime-policy','--type=merge','-p',json.dumps({'data':{key:base64.b64encode(bad).decode()}}));time.sleep(1)
        pod=pod_spec(b,name);apply(pod);deadline=time.monotonic()+60;log=''
        while time.monotonic()<deadline:
            log=k('-n',ns,'logs',name,'-c','client',check=False).stdout
            if 'Exception' in log:break
            time.sleep(1)
        assert 'Exception' in log,(name,log)
        assert ('policy' in log.lower()) if kind=='d1' else ('key' in log.lower()),(kind,log)
        result=snapshot(b,'L7_'+kind+'_initialization_failure',repeat);failed=next(x for x in result['pods'] if x['name']==name);assert not failed['serving'];return result
    finally:
        k('-n',ns,'patch','secret','runtime-policy','--type=merge','-p',json.dumps({'data':{key:old['data'][key]}}))
        k('-n',ns,'delete','pod',name,'--ignore-not-found','--wait=true','--timeout=45s')
def run():
    phase(10,'PARTIAL',startedAt=now());manual_setup();thread=threading.Thread(target=sample,daemon=True);thread.start()
    try:
        for repeat in range(1,6):
            ds={b:deployment(b,repeat) for b in ['B4','B5']}
            for b,(ns,name) in ds.items():
                normal_transaction(ns,name,b+'-initial-'+str(repeat));old=pod_for(ns,name);uid=obj('-n',ns,'get','pod',old)['metadata']['uid'];start=time.monotonic();k('-n',ns,'delete','pod',old,'--wait=true','--timeout=45s');deadline=time.monotonic()+120
                while True:
                    try:
                        replacement=pod_for(ns,name)
                        if obj('-n',ns,'get','pod',replacement)['metadata']['uid']!=uid:break
                    except Exception:pass
                    if time.monotonic()>deadline:raise TimeoutError('recreation')
                    time.sleep(1)
                snapshot(b,'L2_recreation',repeat,time.monotonic()-start);normal_transaction(ns,name,b+'-recreation-'+str(repeat))
                start=time.monotonic();k('-n',ns,'scale','deployment/'+name,'--replicas=2');k('-n',ns,'rollout','status','deployment/'+name,'--timeout=120s');snapshot(b,'L3_scale_out',repeat,time.monotonic()-start)
                start=time.monotonic();k('-n',ns,'scale','deployment/'+name,'--replicas=1');k('-n',ns,'rollout','status','deployment/'+name,'--timeout=120s')
                # Wait for deleting replicas before counting the live cohort.
                deadline=time.monotonic()+45
                while len([p for p in pods(ns) if p['metadata'].get('labels',{}).get('app')==name and not p['metadata'].get('deletionTimestamp')])!=1 and time.monotonic()<deadline:time.sleep(1)
                snapshot(b,'L4_scale_in',repeat,time.monotonic()-start)
                start=time.monotonic();k('-n',ns,'rollout','restart','deployment/'+name);k('-n',ns,'rollout','status','deployment/'+name,'--timeout=120s');snapshot(b,'L5_rolling_update',repeat,time.monotonic()-start);normal_transaction(ns,name,b+'-rolling-'+str(repeat))
                omitted='sl-'+b.lower()+'-omitted-'+str(repeat);create_temporary(b,omitted,True);r=snapshot(b,'L6_omitted_configuration',repeat);assert r['unprotectedServingPods']==(1 if b=='B4' else 0);remove(ns,omitted)
                for kind in ['d1','d2']:startup_failure(b,kind,repeat)
            # Existing clients stay running; new admissions in the selected scope fail closed.
            previous_logs=k('-n','channelguard-system','logs','deployment/channelguard-webhook','-c','webhook').stdout;(RUN/'E3_deployment'/('controller-before-outage-'+str(repeat)+'.log')).write_text(previous_logs)
            try:
                start=time.monotonic();k('-n','channelguard-system','scale','deployment/channelguard-webhook','--replicas=0');k('-n','channelguard-system','wait','--for=delete','pod','-l','app=channelguard-webhook','--timeout=60s')
                denial=rejected_request(pod_spec('B5','sa-outage-'+str(repeat)),'webhook-unavailable',repeat);assert denial['exitCode']!=0
                outside=pod_spec('B0','sa-outside-'+str(repeat));outside['metadata']['namespace']='default';outside['spec']={'containers':[{'name':'client','image':outside['spec']['containers'][0]['image'],'command':['/bin/sh','-c','exit 0']}]};allowed=rejected_request(outside,'outside-namespace-during-outage',repeat);assert allowed['exitCode']==0
                name='sl-b4-during-outage-'+str(repeat);create_temporary('B4',name);snapshot('B4','L8_controller_unavailable',repeat,time.monotonic()-start,True);snapshot('B5','L8_controller_unavailable',repeat,time.monotonic()-start,False);remove('channelguard-manual',name)
            finally:
                recovery=time.monotonic();k('-n','channelguard-system','scale','deployment/channelguard-webhook','--replicas=1');k('-n','channelguard-system','rollout','status','deployment/channelguard-webhook','--timeout=120s');recovery=time.monotonic()-recovery
            for b in ['B4','B5']:
                ns=ds[b][0];name='sl-'+b.lower()+'-recovered-'+str(repeat);start=time.monotonic();create_temporary(b,name);r=snapshot(b,'L9_controller_recovery',repeat,time.monotonic()-start,True);r['controllerRecoverySeconds']=recovery;write('E3_deployment/snapshot-'+b+'-L9_controller_recovery-'+str(repeat)+'.json',r);tx=curl(ns,name,'transaction');assert tx['asset']['Owner']=='bob';write('E3_deployment/recovery-transaction-'+b+'-'+str(repeat)+'.json',tx);remove(ns,name)
            # Repeat the six original negative/request categories, preserving the outage separately.
            for case in ['wrong-image','jvm-override','host-network','extra-container','image-update']:
                pod=pod_spec('B5','sa-negative-'+str(repeat))
                if case=='wrong-image':pod['spec']['containers'][0]['image']='alpine:3.21'
                if case=='jvm-override':pod['spec']['containers'][0]['env'].append({'name':'JAVA_TOOL_OPTIONS','value':'-Dguard.disabled=true'})
                if case=='host-network':pod['spec']['hostNetwork']=True
                if case=='extra-container':pod['spec']['containers'].append({'name':'extra','image':pod['spec']['containers'][0]['image']})
                if case=='image-update':
                    current=pod_for('channelguard-client',ds['B5'][1]);p=k('-n','channelguard-client','patch','pod',current,'--type=json','-p',json.dumps([{'op':'replace','path':'/spec/containers/0/image','value':'alpine:3.21'}]),'--dry-run=server',check=False);r={'test':case,'repeat':repeat,'exitCode':p.returncode,'stdout':p.stdout,'stderr':p.stderr};write('E3_deployment/admission-'+case+'-'+str(repeat)+'.json',r)
                else:r=rejected_request(pod,case,repeat)
                assert r['exitCode']!=0
            for ns,name in ds.values():
                old=obj('-n',ns,'get','deployment',name);assert old['metadata']['labels']['channelguard/evaluation-run']==RID;k('-n',ns,'delete','deployment',name,'--wait=true','--timeout=60s')
            # Give terminating cohort Pods time to finish before the next paired block.
            for ns,_ in ds.values():k('-n',ns,'wait','--for=delete','pod','-l',SELECT,'--timeout=45s')
            write('raw/lifecycle_cases.json',records);print('Completed lifecycle block',repeat,flush=True)
    finally:
        stop.set();thread.join(10)
        write('raw/lifecycle_cases.json',records);write('raw/lifecycle_timeline.json',timeline)
        for ns in ['channelguard-manual','channelguard-client']:
            events=obj('-n',ns,'get','events');events['items']=[e for e in events['items'] if e.get('involvedObject',{}).get('uid') in seen];write('E3_deployment/events-'+ns+'.json',events)
    phase(10,'PASS',repeats=5,scenarios=9,initializationSubcases=2,observations=len(records),statusSamplingSeconds=2,fullContinuousCoverageClaimed=False)
if __name__=='__main__':run()
