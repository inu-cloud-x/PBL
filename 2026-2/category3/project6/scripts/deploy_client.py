import hashlib, json, os, pathlib, shutil, sys, tarfile
from kube import *
NS='channelguard-fabric'
def bundle():
    p=ROOT/'.state/bundle';p.mkdir(parents=True,exist_ok=True)
    with tarfile.open(p/'client.new.tgz','w:gz') as t:
        t.add(ROOT/'client/target/classes',arcname='classes');t.add(ROOT/'client/target/dependency',arcname='lib')
    (p/'client.new.tgz').replace(p/'client.tgz')
    digest=hashlib.sha256((p/'client.tgz').read_bytes()).hexdigest()
    (ROOT/'results/client-bundle.sha256').write_text(digest+'  client.tgz\n')
    return digest
def policy(ns):
    data={'bundle.sha256':(ROOT/'results/client-bundle.sha256').read_bytes()}
    for key,path in [('d1.json',ROOT/'policies/deserialization/approved.json'),('context.json',ROOT/'policies/channel/context.json'),('verification.der',ROOT/'policies/channel/verification.der')]:
        if path.exists():data[key]=path.read_bytes()
    # DER is binary, so use a Secret; it contains no signing key.
    cm(ns,'runtime-policy',data,secret=True)
def identity(ns):
    p=ROOT/'environment/fabric/generated/crypto'
    user=p/'peerOrganizations/org1.example.com/users/User1@org1.example.com/msp'
    data={'cert.pem':next((user/'signcerts').glob('*')).read_bytes(),'key.pem':next((user/'keystore').glob('*')).read_bytes()}
    for i in [1,2]:data[f'peer{i}-ca.pem']=(p/f'peerOrganizations/org{i}.example.com/peers/peer0.org{i}.example.com/tls/ca.crt').read_bytes()
    data['orderer-ca.pem']=(p/'ordererOrganizations/example.com/orderers/orderer.example.com/tls/ca.crt').read_bytes()
    cm(ns,'client-identity',data,secret=True)
def spec(ns,name,serve=False):
    image=json.loads((ROOT/'environment/kubernetes/images.lock.json').read_text())['java']
    env=[{'name':'CG_DATA','value':'/tmp' if serve else '/work'},{'name':'CG_ARTIFACT_DIR','value':'/artifacts'},{'name':'CG_POLICY_DIR','value':'/policy'},{'name':'CG_D1','value':'true'},{'name':'CG_D2','value':'true'},{'name':'OTEL_SDK_DISABLED','value':'true'},{'name':'OTEL_TRACES_EXPORTER','value':'none'},{'name':'OTEL_METRICS_EXPORTER','value':'none'},{'name':'OTEL_LOGS_EXPORTER','value':'none'},{'name':'POD_NAMESPACE','valueFrom':{'fieldRef':{'fieldPath':'metadata.namespace'}}}]
    security={'runAsUser':1000,'runAsGroup':1000,'runAsNonRoot':True,'seccompProfile':{'type':'RuntimeDefault'}}
    cs={'allowPrivilegeEscalation':False,'capabilities':{'drop':['ALL']},'readOnlyRootFilesystem':True}
    volumes=[{'name':'bundle','persistentVolumeClaim':{'claimName':'bundle','readOnly':True}},{'name':'artifacts','persistentVolumeClaim':{'claimName':'artifacts','readOnly':serve}},{'name':'runtime','emptyDir':{}},{'name':'tmp','emptyDir':{}},{'name':'policy','secret':{'secretName':'runtime-policy'}},{'name':'identity','secret':{'secretName':'client-identity'}}]
    mounts=[{'name':'runtime','mountPath':'/runtime','readOnly':True},{'name':'artifacts','mountPath':'/artifacts','readOnly':serve},{'name':'policy','mountPath':'/policy','readOnly':True},{'name':'identity','mountPath':'/identity','readOnly':True},{'name':'tmp','mountPath':'/tmp'}]
    if not serve:
        volumes.append({'name':'work','persistentVolumeClaim':{'claimName':'work'}});mounts.append({'name':'work','mountPath':'/work'})
    init={'name':'verified-bundle','image':image,'command':['/bin/sh','-ec'],'args':['cd /bundle && sha256sum -c /policy/bundle.sha256 && tar xzf client.tgz -C /runtime'],'securityContext':cs,'volumeMounts':[{'name':'bundle','mountPath':'/bundle','readOnly':True},{'name':'policy','mountPath':'/policy','readOnly':True},{'name':'runtime','mountPath':'/runtime'}],'resources':{'requests':{'cpu':'50m','memory':'32Mi'},'limits':{'cpu':'1','memory':'128Mi'}}}
    c={'name':'client','image':image,'command':['java','-Xms64m','-Xmx384m','-cp','/runtime/classes:/runtime/lib/*','lab.channelguard.Main','serve'] if serve else ['/bin/sh','-c','exec sleep infinity'],'env':env,'securityContext':cs,'volumeMounts':mounts,'resources':{'requests':{'cpu':'100m','memory':'128Mi'},'limits':{'cpu':'1','memory':'512Mi'}}}
    if serve:c['readinessProbe']={'httpGet':{'path':'/ready','port':8080},'periodSeconds':2,'failureThreshold':30}
    obj={'apiVersion':'apps/v1','kind':'Deployment','metadata':{'name':name,'namespace':ns,'labels':{'app.kubernetes.io/part-of':OWNER}},'spec':{'replicas':1,'selector':{'matchLabels':{'app':name}},'template':{'metadata':{'labels':{'app':name},'annotations':{'channelguard/bundle-sha256':(ROOT/'results/client-bundle.sha256').read_text().split()[0]}},'spec':{'automountServiceAccountToken':False,'securityContext':security,'containers':[c],'initContainers':[init],'volumes':volumes}}}}
    return on_master(obj)
def prepare(ns):
    for claim in ['bundle','artifacts']:local_volume(ns,claim,ROOT/'.state'/claim)
    identity(ns);policy(ns)
def runner():
    bundle();prepare(NS);local_volume(NS,'work',ROOT/'.state/work')
    apply(spec(NS,'runner'),'runner');print(k('-n',NS,'rollout','status','deployment/runner','--timeout=180s'))
def execute(*args):return k('-n',NS,'exec','deployment/runner','-c','client','--','java','-Xms64m','-Xmx384m','-cp','/runtime/classes:/runtime/lib/*','lab.channelguard.Main',*args)
def protected(ns='channelguard-client'):
    prepare(ns);apply(spec(ns,'asset-client',True),'asset-client');service(ns,'asset-client',[8080]);print(k('-n',ns,'rollout','status','deployment/asset-client','--timeout=120s'))
if __name__=='__main__':
    if sys.argv[1]=='exec':print(execute(*sys.argv[2:]))
    else:globals()[sys.argv[1]](*sys.argv[2:])
