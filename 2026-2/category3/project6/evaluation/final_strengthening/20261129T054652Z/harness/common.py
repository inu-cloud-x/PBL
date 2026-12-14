import base64,copy,datetime,hashlib,io,json,os,pathlib,subprocess,sys,tarfile,time
RUN=pathlib.Path(__file__).resolve().parents[1]
ROOT=RUN.parents[2]
assert ROOT.name=='ChannelGuard',ROOT
sys.path.insert(0,str(ROOT/'scripts'))
from kube import CONTEXT,OWNER
from deploy_client import spec as original_spec, identity
RID=RUN.name
REMOTE='/tmp/cg-strength-'+RID
def now():return datetime.datetime.now(datetime.timezone.utc).isoformat()
def write(path,value):
    p=RUN/path;p.parent.mkdir(parents=True,exist_ok=True)
    p.write_text(json.dumps(value,indent=2))
def command(args,input=None,check=True,timeout=180):
    start=time.monotonic();p=subprocess.run([str(x) for x in args],input=input,capture_output=True,text=True,timeout=timeout)
    record={'at':now(),'command':[str(x) for x in args],'exitCode':p.returncode,'seconds':time.monotonic()-start}
    with (RUN/'raw/commands.jsonl').open('a') as f:f.write(json.dumps(record)+'\n')
    if check and p.returncode:raise RuntimeError(str(args)+'\n'+p.stdout+'\n'+p.stderr)
    return p
def k(*args,**kw):return command(['kubectl','--context',CONTEXT,*args],**kw)
def obj(*args):return json.loads(k(*args,'-o','json').stdout)
def apply(value):return k('apply','-f','-',input=json.dumps(value)).stdout
def phase(number,status,**info):
    p=RUN/'reports/PHASE_STATUS.json';x=json.loads(p.read_text());x[str(number)]={'status':status,'updatedAt':now(),**info};p.write_text(json.dumps(x,indent=2))
def snapshot(label):
    for resource,name in [('pods','pods'),('nodes','nodes'),('pv','pv')]:write('preflight/'+name+'-'+label+'.json',obj('get',resource,*(['-A'] if resource=='pods' else [])))
def upload(ns,pod):
    contents=io.BytesIO()
    with tarfile.open(fileobj=contents,mode='w') as t:
        t.add(RUN/'harness/classes',arcname='classes')
        for name in ['normal','reviewed-policy-v2.json','revision-2.json','revision-2.sig','functional-approved.ser','functional-approved.json','functional-approved.sig']:
            path=RUN/'harness'/name
            if path.exists():t.add(path,arcname=name)
    p=subprocess.run(['kubectl','--context',CONTEXT,'-n',ns,'exec','-i',pod,'-c','client','--','sh','-ec','mkdir -p '+REMOTE+' && tar xf - -C '+REMOTE],input=contents.getvalue(),capture_output=True)
    if p.returncode:raise RuntimeError(p.stderr.decode())
def invoke(ns,pod,*args,timeout=600):
    p=k('-n',ns,'exec',pod,'-c','client','--','env','CG_STRENGTH_ROOT='+REMOTE,'java','-Xms32m','-Xmx192m','-cp',REMOTE+'/classes:/runtime/classes:/runtime/lib/*','lab.channelguard.Strengthening',*args,check=False,timeout=timeout)
    log=RUN/'raw'/('java-'+args[0]+'-'+pod+'-'+str(time.time_ns())+'.log');log.write_text(p.stdout+'\n'+p.stderr)
    if p.returncode:raise RuntimeError(str(log)+'\n'+p.stdout+'\n'+p.stderr)
    return p
def fetch(ns,pod,remote,local):
    p=subprocess.run(['kubectl','--context',CONTEXT,'-n',ns,'exec',pod,'-c','client','--','tar','cf','-','-C',REMOTE,remote],capture_output=True)
    if p.returncode:raise RuntimeError(p.stderr.decode())
    target=RUN/local;target.mkdir(parents=True,exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(p.stdout)) as t:t.extractall(target,filter='data')
def pod_for(ns,app):
    values=obj('-n',ns,'get','pods','-l','app='+app)['items'];return next(p['metadata']['name'] for p in values if not p['metadata'].get('deletionTimestamp') and any(x['type']=='Ready' and x['status']=='True' for x in p['status'].get('conditions',[])))
def sign(artifact,destination,namespace,channel='channel-a',revision=1):
    doc={'schemaVersion':1,'application':'asset-transfer-client','namespace':namespace,'channel':channel,'organization':'Org1MSP','sdkVersion':'2.2.26','revision':revision,'artifactHash':hashlib.sha256(artifact.read_bytes()).hexdigest()}
    destination.with_suffix('.json').write_text(json.dumps(doc,sort_keys=True,separators=(',',':')))
    command(['openssl','pkeyutl','-sign','-rawin','-keyform','DER','-inkey',ROOT/'results/private/signing.pk8','-in',destination.with_suffix('.json'),'-out',destination.with_suffix('.sig')])
def local_volume(ns,name,path):
    path=path.resolve();assert path.is_relative_to(RUN) or path==ROOT/'.state/bundle'
    path.mkdir(parents=True,exist_ok=True);pv=ns+'-'+name
    current=k('get','pv',pv,'-o','json',check=False)
    if current.returncode==0:
        existing=json.loads(current.stdout);assert existing['metadata'].get('labels',{}).get('app.kubernetes.io/part-of')==OWNER
        assert existing['spec']['local']['path']==str(path)
    apply({'apiVersion':'v1','kind':'PersistentVolume','metadata':{'name':pv,'labels':{'app.kubernetes.io/part-of':OWNER,'channelguard/evaluation-run':RID}},'spec':{'capacity':{'storage':'512Mi'},'accessModes':['ReadWriteOnce'],'persistentVolumeReclaimPolicy':'Retain','storageClassName':'','claimRef':{'namespace':ns,'name':name},'local':{'path':str(path)},'nodeAffinity':{'required':{'nodeSelectorTerms':[{'matchExpressions':[{'key':'kubernetes.io/hostname','operator':'In','values':['master']}]}]}}}})
    apply({'apiVersion':'v1','kind':'PersistentVolumeClaim','metadata':{'name':name,'namespace':ns,'labels':{'app.kubernetes.io/part-of':OWNER,'channelguard/evaluation-run':RID}},'spec':{'accessModes':['ReadWriteOnce'],'storageClassName':'','volumeName':pv,'resources':{'requests':{'storage':'512Mi'}}}})
def manual_setup():
    ns='channelguard-manual';existing=obj('get','ns',ns);assert existing['metadata']['labels']['app.kubernetes.io/part-of']==OWNER
    network=obj('-n','channelguard-client','get','networkpolicy','channelguard-project-isolation')
    apply({'apiVersion':'networking.k8s.io/v1','kind':'NetworkPolicy','metadata':{'name':'strengthening-native-isolation','namespace':ns,'labels':{'channelguard/evaluation-run':RID}},'spec':network['spec']})
    local_volume(ns,'bundle',ROOT/'.state/bundle');art=RUN/'raw/artifactsets/manual';art.mkdir(parents=True,exist_ok=True)
    for channel in ['channel-a','channel-b']:
        target=art/(channel+'.ser');target.write_bytes((ROOT/'.state/artifacts'/(channel+'.ser')).read_bytes());sign(target,art/channel,ns,channel)
    local_volume(ns,'strength-artifacts-'+RID.lower(),art);identity(ns)
    context=json.loads((ROOT/'policies/channel/context.json').read_text());context['namespace']=ns
    data={'bundle.sha256':(ROOT/'results/client-bundle.sha256').read_bytes(),'d1.json':(ROOT/'policies/deserialization/approved.json').read_bytes(),'context.json':json.dumps(context).encode(),'verification.der':(ROOT/'policies/channel/verification.der').read_bytes()}
    apply({'apiVersion':'v1','kind':'Secret','metadata':{'name':'runtime-policy','namespace':ns,'labels':{'app.kubernetes.io/part-of':OWNER,'channelguard/evaluation-run':RID}},'data':{k:base64.b64encode(v).decode() for k,v in data.items()}})
def pod_spec(config,name,omission=False):
    ns='channelguard-client' if config=='B5' else 'channelguard-manual'
    obj=original_spec(ns,name,True);ps=obj['spec']['template']['spec'];ps['terminationGracePeriodSeconds']=3
    if ns=='channelguard-manual':
        for v in ps['volumes']:
            if v['name']=='artifacts':v['persistentVolumeClaim']['claimName']='strength-artifacts-'+RID.lower()
    if config!='B5':ps['containers'][0]['command'][-1:]=['serve-mode','B0' if omission else config]
    labels={'app':name,'channelguard/evaluation-run':RID,'channelguard/evaluation-configuration':config}
    pod={'apiVersion':'v1','kind':'Pod','metadata':{'name':name,'namespace':ns,'labels':labels},'spec':ps}
    if config=='B5' and omission:
        pod['spec']={'terminationGracePeriodSeconds':3,'containers':[{'name':'client','image':ps['containers'][0]['image'],'command':['java','-cp','/runtime/classes:/runtime/lib/*','lab.channelguard.Main','serve-baseline']}]}
    return pod
def ready(ns,name,timeout=120):
    return k('-n',ns,'wait','--for=condition=Ready','pod/'+name,'--timeout='+str(timeout)+'s').stdout
def curl(ns,name,path):
    p=k('-n',ns,'exec',name,'-c','client','--','curl','--fail-with-body','-sS','--max-time','60','http://127.0.0.1:8080/'+path,check=False,timeout=75)
    if p.returncode:raise RuntimeError(p.stdout+p.stderr)
    return json.loads(p.stdout)
def remove(ns,name):
    assert name.startswith(('se-','sl-','sf-','sa-')),name
    p=obj('-n',ns,'get','pod',name);assert p['metadata'].get('labels',{}).get('channelguard/evaluation-run')==RID
    k('-n',ns,'delete','pod',name,'--wait=true','--timeout=45s')
def resource_state():
    mem={}
    for line in pathlib.Path('/proc/meminfo').read_text().splitlines():
        fields=line.split();mem[fields[0].rstrip(':')]=int(fields[1])
    return {'at':now(),'loadAverage':os.getloadavg(),'memAvailableKiB':mem['MemAvailable'],'diskAvailableBytes':os.statvfs(ROOT).f_bavail*os.statvfs(ROOT).f_frsize}
