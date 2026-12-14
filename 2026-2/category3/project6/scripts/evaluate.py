"""Live project-only evaluations. JSON outputs contain observations, not predictions."""
import copy,datetime,json,pathlib,random,subprocess,sys,time
from kube import *
from deploy_client import spec,prepare,policy,execute
NS='channelguard-client';RAW=ROOT/'evaluation/raw';RAW.mkdir(exist_ok=True)
def save(name,obj): (RAW/(name+'.json')).write_text(json.dumps(obj,indent=2))
def http(route,pod=None):
    if pod is None:
        pods=json.loads(k('-n',NS,'get','pods','-l','app=asset-client','-o','json'))['items']
        ready=[p for p in pods if not p['metadata'].get('deletionTimestamp') and any(c.get('type')=='Ready' and c.get('status')=='True' for c in p['status'].get('conditions',[]))]
        if not ready:raise RuntimeError('no Ready service client pod')
        pod=ready[0]['metadata']['name']
    resource=f'pods/{pod}:8080'
    if route.startswith('benchmark?'):
        # Execute identical HTTP workload locally; API-server proxy query forwarding
        # returned 503 in this cluster while direct loopback requests succeeded.
        return json.loads(k('-n',NS,'exec',pod,'-c','client','--','curl','--fail-with-body','-sS','--max-time','120','http://127.0.0.1:8080/'+route))
    return json.loads(k('--request-timeout=120s','get','--raw',f'/api/v1/namespaces/{NS}/{resource}/proxy/{route}'))
def rollout(obj):
    apply(obj);print(k('-n',NS,'rollout','status','deployment/asset-client','--timeout=120s'),flush=True)
def deploy_mode(config):
    obj=spec(NS,'asset-client',True)
    if config!='B5':obj['spec']['template']['spec']['containers'][0]['command'][-1:]=['serve-mode',config]
    obj['spec']['template']['metadata']['annotations']['channelguard/evaluation-revision']=str(time.time_ns())
    start=time.monotonic();rollout(obj)
    pods=json.loads(k('-n',NS,'get','pods','-l','app=asset-client','-o','json'))['items'];active=[p for p in pods if not p['metadata'].get('deletionTimestamp')]
    p=active[0];ready=http('ready',p['metadata']['name'])
    save(f'startup-{config}-{time.time_ns()}',{'configuration':config,'requestToRolloutSeconds':time.monotonic()-start,'pod':p,'runtime':ready})
    born=datetime.datetime.fromisoformat(p['metadata']['creationTimestamp'].replace('Z','+00:00'))
    ready_at=next(c['lastTransitionTime'] for c in p['status']['conditions'] if c['type']=='Ready' and c['status']=='True')
    ready['podReadyMs']=(datetime.datetime.fromisoformat(ready_at.replace('Z','+00:00'))-born).total_seconds()*1000
    ready['requestToRolloutSeconds']=time.monotonic()-start
    return ready
def coverage(scenario,configuration):
    pods=json.loads(k('-n',NS,'get','pods','-o','json'))['items'];rows=[]
    for p in pods:
        if p['metadata'].get('deletionTimestamp') or p['status']['phase']!='Running':continue
        row={'pod':p['metadata']['name'],'uid':p['metadata']['uid'],'automaticallyInjected':p['metadata'].get('annotations',{}).get('channelguard/protected-by')=='channelguard-v1'}
        try:
            ready=http('ready',p['metadata']['name']);row['runtime']=ready;row['serving']=True;row['protected']=bool(ready['d1'] and ready['d2'] and ready['filterCalls']>0 and ready['channel']=='channel-a')
        except Exception as e:row.update(serving=False,protected=False,error=str(e))
        rows.append(row)
    protected=sum(r['protected'] for r in rows);total=len(rows)
    result={'scenario':scenario,'configuration':configuration,'runningTargetPods':total,'protectedPods':protected,'coverage':protected/total if total else None,'automaticallyProtectedPods':sum(r['protected'] and r['automaticallyInjected'] for r in rows),'unprotectedServingPods':sum(r['serving'] and not r['protected'] for r in rows),'rows':rows}
    save('coverage-'+configuration+'-'+scenario,result);print(json.dumps({k:v for k,v in result.items() if k!='rows'}),flush=True);return result
def lifecycle(config):
    if config=='B4':prepare(NS);service(NS,'asset-client',[8080]);deploy_mode(config)
    coverage('initial',config);transaction=http('transaction');assert transaction['asset']['Owner']=='bob';save('transaction-'+config+'-initial',transaction)
    old=json.loads(k('-n',NS,'get','pods','-l','app=asset-client','-o','json'))['items'];old=[p for p in old if not p['metadata'].get('deletionTimestamp')][0]
    start=time.monotonic();k('-n',NS,'delete','pod',old['metadata']['name'],'--wait=false');k('-n',NS,'rollout','status','deployment/asset-client','--timeout=120s')
    # rollout may see the terminating old pod first; wait for a different Ready uid.
    deadline=time.monotonic()+120
    while True:
        pods=json.loads(k('-n',NS,'get','pods','-l','app=asset-client','-o','json'))['items'];new=[p for p in pods if p['metadata']['uid']!=old['metadata']['uid'] and not p['metadata'].get('deletionTimestamp') and any(c.get('type')=='Ready' and c.get('status')=='True' for c in p['status'].get('conditions',[]))]
        if new:break
        if time.monotonic()>deadline:raise TimeoutError('pod recreation')
        time.sleep(1)
    save('recreation-'+config,{'oldUID':old['metadata']['uid'],'newUID':new[0]['metadata']['uid'],'recoverySeconds':time.monotonic()-start,'transaction':http('transaction')});coverage('recreation',config)
    start=time.monotonic();k('-n',NS,'scale','deployment/asset-client','--replicas=2');k('-n',NS,'rollout','status','deployment/asset-client','--timeout=120s');scale=coverage('scale-out',config);assert scale['protectedPods']==2;save('scale-'+config,{'recoverySeconds':time.monotonic()-start})
    k('-n',NS,'rollout','restart','deployment/asset-client');k('-n',NS,'rollout','status','deployment/asset-client','--timeout=120s');coverage('rolling-update',config);save('transaction-'+config+'-rolling',http('transaction'))
    k('-n',NS,'scale','deployment/asset-client','--replicas=1');k('-n',NS,'rollout','status','deployment/asset-client','--timeout=120s')
def omission_baseline():
    obj=spec(NS,'omitted-client',True);pod={'apiVersion':'v1','kind':'Pod','metadata':{'name':'manual-omission','namespace':NS,'labels':{'app':'omitted-client'}},'spec':obj['spec']['template']['spec']};pod['spec']['containers'][0]['command'][-1]='serve-baseline'
    apply(pod);k('-n',NS,'wait','--for=condition=Ready','pod/manual-omission','--timeout=120s');result=coverage('omitted-startup-configuration','B4');assert result['unprotectedServingPods']==1;k('-n',NS,'delete','pod','manual-omission','--wait=false')
def performance(configs):
    for repeat in range(1,4):
        order=list(configs);random.Random(41586+repeat).shuffle(order)
        for config in order:
            startup=deploy_mode(config)
            row=http('benchmark?repeat='+str(repeat));assert row['configuration']==config;assert row['txCount']==20;assert row['finalAsset']['Owner']=='alice'
            row['startup']=startup
            save(f'benchmark-{config}-{repeat}',row);print(json.dumps({'configuration':config,'repeat':repeat,'tps':row['tps']}),flush=True)
def bare(name='admission-probe'):
    image=json.loads((ROOT/'environment/kubernetes/images.lock.json').read_text())['java']
    return {'apiVersion':'v1','kind':'Pod','metadata':{'name':name,'namespace':NS,'labels':{'channelguard':'disabled'}},'spec':{'containers':[{'name':'client','image':image}]}}
def request(obj,dry=True):
    cmd=['kubectl','--context',CONTEXT,'create','-f','-','-o','json']+(['--dry-run=server'] if dry else [])
    start=time.monotonic();p=subprocess.run(cmd,input=json.dumps(obj),text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    return {'exitCode':p.returncode,'seconds':time.monotonic()-start,'stdout':p.stdout,'stderr':p.stderr,'dryRun':dry}
def admission():
    rows=[]
    for test in ['missing-config','wrong-image','jvm-override','host-network','extra-container']:
        obj=bare()
        if test=='wrong-image':obj['spec']['containers'][0]['image']='alpine:3.21'
        if test=='jvm-override':obj['spec']['containers'][0]['env']=[{'name':'JAVA_TOOL_OPTIONS','value':'-Dguard.disabled=true'}]
        if test=='host-network':obj['spec']['hostNetwork']=True
        if test=='extra-container':obj['spec']['containers'].append(copy.deepcopy(obj['spec']['containers'][0]));obj['spec']['containers'][1]['name']='extra'
        r=request(obj);r['test']=test;rows.append(r);assert (r['exitCode']==0)==(test=='missing-config'),r
    pod=bare('automatically-protected');r=request(pod,False);r['test']='actual-missing-config-pod';rows.append(r);assert r['exitCode']==0
    k('-n',NS,'wait','--for=condition=Ready','pod/automatically-protected','--timeout=120s');ready=http('ready','automatically-protected');assert ready['d1'] and ready['d2'];save('automatic-pod-runtime',{'ready':ready,'transaction':http('transaction','automatically-protected')});coverage('automatic-repair','B5');k('-n',NS,'delete','pod','automatically-protected','--wait=false')
    # Direct Pod image updates do not pass through the CREATE mutator; validation must still reject.
    current=json.loads(k('-n',NS,'get','pods','-l','app=asset-client','-o','json'))['items'];current=next(p for p in current if not p['metadata'].get('deletionTimestamp'))
    cmd=['kubectl','--context',CONTEXT,'-n',NS,'patch','pod',current['metadata']['name'],'--type=json','-p',json.dumps([{'op':'replace','path':'/spec/containers/0/image','value':'alpine:3.21'}]),'--dry-run=server']
    p=subprocess.run(cmd,capture_output=True,text=True);rows.append({'test':'image-update-validation','exitCode':p.returncode,'stdout':p.stdout,'stderr':p.stderr,'dryRun':True});assert p.returncode!=0
    # Outage is confined to project namespaces and is always recovered.
    (ROOT/'results/controller-before-outage.log').write_text(k('-n','channelguard-system','logs','deployment/channelguard-webhook','-c','webhook'))
    try:
        k('-n','channelguard-system','scale','deployment/channelguard-webhook','--replicas=0');k('-n','channelguard-system','wait','--for=delete','pod','-l','app=channelguard-webhook','--timeout=60s')
        r=request(bare());r['test']='webhook-unavailable';rows.append(r);assert r['exitCode']!=0
        outside=bare();outside['metadata']['namespace']='channelguard-manual';r=request(outside);r['test']='outside-namespace-during-outage';rows.append(r);assert r['exitCode']==0
    finally:k('-n','channelguard-system','scale','deployment/channelguard-webhook','--replicas=1');k('-n','channelguard-system','rollout','status','deployment/channelguard-webhook','--timeout=120s')
    save('admission-tests',rows)
    lat=[]
    for i in range(5+30):
        r=request(bare());assert r['exitCode']==0
        if i>=5:lat.append(r['seconds']*1000)
    save('admission-latency',{'warmup':5,'measured':30,'apiRoundtripMs':lat})
def init_failures():
    for kind in ['d1','d2']:
        old=json.loads(k('-n',NS,'get','secret','runtime-policy','-o','json'));bad=copy.deepcopy(old)
        import base64
        key='d1.json' if kind=='d1' else 'verification.der';content=b'{"id":"broken","classes":[]}' if kind=='d1' else b'invalid-public-key'
        bad['data'][key]=base64.b64encode(content).decode()
        try:
            k('-n',NS,'patch','secret','runtime-policy','--type=merge','-p',json.dumps({'data':{key:bad['data'][key]}}));result=request(bare('startup-failure-'+kind),False);assert result['exitCode']==0
            deadline=time.monotonic()+60;log=''
            while time.monotonic()<deadline:
                try:log=k('-n',NS,'logs','startup-failure-'+kind,'-c','client')
                except Exception:pass
                if 'Exception' in log:break
                time.sleep(1)
            assert 'Exception' in log
            p=json.loads(k('-n',NS,'get','pod','startup-failure-'+kind,'-o','json'))
            try:http('ready','startup-failure-'+kind);serving=True
            except Exception:serving=False
            assert not serving;save('startup-failure-'+kind,{'pod':p,'log':log,'serving':serving})
        finally:
            policy(NS);k('-n',NS,'delete','pod','startup-failure-'+kind,'--ignore-not-found','--wait=false')
if __name__=='__main__':
    if sys.argv[1]=='manual':lifecycle('B4');omission_baseline()
    elif sys.argv[1]=='full':lifecycle('B5');admission();init_failures()
    elif sys.argv[1]=='performance':performance(sys.argv[2:])
