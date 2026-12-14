"""Project-scoped Kubernetes helpers. Never changes the current context."""
import base64, json, pathlib, subprocess, time
ROOT=pathlib.Path(__file__).resolve().parents[1]
CONTEXT='kubernetes-admin@kubernetes'
OWNER='channelguard-lab'
def run(args, **kwargs):
    p=subprocess.run([str(a) for a in args],text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,**kwargs)
    if p.returncode: raise RuntimeError(f'{args}:\n{p.stdout}')
    return p.stdout
def k(*args, **kw): return run(['kubectl','--context',CONTEXT,*args],**kw)
def apply(obj, name=None):
    if name: (ROOT/'environment/kubernetes'/f'{name}.json').write_text(json.dumps(obj,indent=2))
    return k('apply','-f','-',input=json.dumps(obj))
def namespace(ns):
    assert ns in ['channelguard-fabric','channelguard-client','channelguard-system','channelguard-manual']
    p=subprocess.run(['kubectl','--context',CONTEXT,'get','ns',ns,'-o','json'],capture_output=True,text=True)
    if p.returncode==0:
        assert json.loads(p.stdout)['metadata']['labels'].get('app.kubernetes.io/part-of')==OWNER, 'Unowned namespace'
    else: apply({'apiVersion':'v1','kind':'Namespace','metadata':{'name':ns,'labels':{'app.kubernetes.io/part-of':OWNER,'istio-injection':'disabled'}}})
def cm(ns,name,data,secret=False):
    obj={'apiVersion':'v1','kind':'Secret' if secret else 'ConfigMap','metadata':{'name':name,'namespace':ns,'labels':{'app.kubernetes.io/part-of':OWNER}},'data':{a:base64.b64encode(b).decode() for a,b in data.items()} if secret else {a:b.decode() for a,b in data.items()}}
    return apply(obj)
def service(ns,name,ports):
    return apply({'apiVersion':'v1','kind':'Service','metadata':{'name':name,'namespace':ns},'spec':{'selector':{'app':name},'ports':[{'name':f'p{p}','port':p,'targetPort':p} for p in ports]}})
def deploy(ns,name,image,command,env=None,volumes=None,mounts=None,port=None,resources=None,init_containers=None):
    c={'name':'main','image':image,'command':command,'env':[{'name':a,'value':str(b)} for a,b in (env or {}).items()],'volumeMounts':mounts or [],'resources':resources or {'requests':{'cpu':'50m','memory':'96Mi'},'limits':{'cpu':'2','memory':'768Mi'}}}
    if port: c['readinessProbe']={'tcpSocket':{'port':port},'periodSeconds':2,'failureThreshold':60}
    obj={'apiVersion':'apps/v1','kind':'Deployment','metadata':{'name':name,'namespace':ns,'labels':{'app.kubernetes.io/part-of':OWNER}},'spec':{'replicas':1,'selector':{'matchLabels':{'app':name}},'template':{'metadata':{'labels':{'app':name}},'spec':{'automountServiceAccountToken':False,'containers':[c],'volumes':volumes or []}}}}
    if init_containers is not None:obj['spec']['template']['spec']['initContainers']=init_containers
    apply(obj,name)
def upload(ns,dep,path,target):
    with open(path,'rb') as f:
        p=subprocess.run(['kubectl','--context',CONTEXT,'-n',ns,'exec','-i','deployment/'+dep,'--','sh','-c',f'cat > {target}.tmp && chmod 755 {target}.tmp && mv {target}.tmp {target}'],stdin=f,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    if p.returncode: raise RuntimeError(p.stderr.decode())
def resolve_image(repo,tag):
    import urllib.request
    token=json.load(urllib.request.urlopen('https://auth.docker.io/token?service=registry.docker.io&scope=repository:'+repo+':pull'))['token']
    req=urllib.request.Request(f'https://registry-1.docker.io/v2/{repo}/manifests/{tag}',headers={'Authorization':'Bearer '+token,'Accept':'application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json'})
    with urllib.request.urlopen(req) as r: digest=r.headers['Docker-Content-Digest']
    return repo+'@'+digest
def local_volume(ns,claim,path):
    path=pathlib.Path(path).resolve();assert path.is_relative_to(ROOT/'.state')
    path.mkdir(parents=True,exist_ok=True)
    name=ns+'-'+claim
    p=subprocess.run(['kubectl','--context',CONTEXT,'get','pv',name,'-o','json'],capture_output=True,text=True)
    if p.returncode==0:
        existing=json.loads(p.stdout);assert existing['metadata']['labels'].get('app.kubernetes.io/part-of')==OWNER
        if existing.get('status',{}).get('phase')=='Released':k('patch','pv',name,'--type=json','-p',json.dumps([{'op':'replace','path':'/spec/claimRef','value':{'namespace':ns,'name':claim}}]))
    apply({'apiVersion':'v1','kind':'PersistentVolume','metadata':{'name':name,'labels':{'app.kubernetes.io/part-of':OWNER}},'spec':{'capacity':{'storage':'512Mi'},'accessModes':['ReadWriteOnce'],'persistentVolumeReclaimPolicy':'Retain','storageClassName':'','claimRef':{'namespace':ns,'name':claim},'local':{'path':str(path)},'nodeAffinity':{'required':{'nodeSelectorTerms':[{'matchExpressions':[{'key':'kubernetes.io/hostname','operator':'In','values':['master']}]}]}}}})
    apply({'apiVersion':'v1','kind':'PersistentVolumeClaim','metadata':{'name':claim,'namespace':ns,'labels':{'app.kubernetes.io/part-of':OWNER}},'spec':{'accessModes':['ReadWriteOnce'],'storageClassName':'','volumeName':name,'resources':{'requests':{'storage':'512Mi'}}}})
def on_master(obj):
    s=obj['spec']['template']['spec'];s['nodeSelector']={'kubernetes.io/hostname':'master'};s['tolerations']=[{'key':'node-role.kubernetes.io/control-plane','operator':'Exists','effect':'NoSchedule'}]
    return obj
