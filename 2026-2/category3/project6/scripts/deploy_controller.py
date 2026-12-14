import base64,hashlib,json,pathlib,shutil,subprocess,sys
from kube import *
from deploy_client import spec
NS='channelguard-system';SVC='channelguard-webhook';TLS=ROOT/'results/private/tls'
def certs():
    TLS.mkdir(parents=True,exist_ok=True)
    valid=(TLS/'tls.crt').exists() and subprocess.run(['openssl','x509','-checkend','86400','-noout','-in',str(TLS/'tls.crt')],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0
    if not valid:
        cmds=[['openssl','req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-nodes','-days','30','-subj','/CN=ChannelGuard test CA','-keyout',str(TLS/'ca.key'),'-out',str(TLS/'ca.crt'),'-addext','basicConstraints=critical,CA:TRUE'],['openssl','req','-new','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-nodes','-subj','/CN='+SVC+'.'+NS+'.svc','-keyout',str(TLS/'tls.key'),'-out',str(TLS/'tls.csr')]]
        for cmd in cmds:run(cmd)
        (TLS/'extensions').write_text(f'subjectAltName=DNS:{SVC}.{NS}.svc,DNS:{SVC}.{NS}.svc.cluster.local\nextendedKeyUsage=serverAuth\nbasicConstraints=critical,CA:FALSE\n')
        run(['openssl','x509','-req','-in',TLS/'tls.csr','-CA',TLS/'ca.crt','-CAkey',TLS/'ca.key','-CAcreateserial','-days','30','-out',TLS/'tls.crt','-extfile',TLS/'extensions'])
    for p in TLS.glob('*.key'):p.chmod(0o600)
def install():
    certs();cm(NS,'webhook-tls',{'tls.crt':(TLS/'tls.crt').read_bytes(),'tls.key':(TLS/'tls.key').read_bytes()},True)
    approved=spec('channelguard-client','asset-client',True)['spec']['template']['spec']
    policy={'namespace':'channelguard-client','image':approved['containers'][0]['image'],'spec':approved}
    (ROOT/'policies/deployment/approved.json').write_text(json.dumps(policy,indent=2));cm(NS,'webhook-policy',{'policy.json':json.dumps(policy).encode()})
    target=ROOT/'.state/controller';target.mkdir(exist_ok=True);shutil.copy2(ROOT/'.state/controller-server',target/'server.new');(target/'server.new').replace(target/'server')
    local_volume(NS,'controller',target)
    image=json.loads((ROOT/'environment/kubernetes/images.lock.json').read_text())['alpine']
    obj={'apiVersion':'apps/v1','kind':'Deployment','metadata':{'name':SVC,'namespace':NS,'labels':{'app.kubernetes.io/part-of':OWNER}},'spec':{'replicas':1,'selector':{'matchLabels':{'app':SVC}},'template':{'metadata':{'labels':{'app':SVC}},'spec':{'automountServiceAccountToken':False,'securityContext':{'runAsUser':1000,'runAsGroup':1000,'runAsNonRoot':True,'seccompProfile':{'type':'RuntimeDefault'}},'containers':[{'name':'webhook','image':image,'command':['/app/server'],'securityContext':{'readOnlyRootFilesystem':True,'allowPrivilegeEscalation':False,'capabilities':{'drop':['ALL']}},'volumeMounts':[{'name':'app','mountPath':'/app','readOnly':True},{'name':'tls','mountPath':'/tls','readOnly':True},{'name':'policy','mountPath':'/policy','readOnly':True}],'readinessProbe':{'httpGet':{'path':'/health','port':8443,'scheme':'HTTPS'},'periodSeconds':2},'resources':{'requests':{'cpu':'50m','memory':'32Mi'},'limits':{'cpu':'1','memory':'96Mi'}}}],'volumes':[{'name':'app','persistentVolumeClaim':{'claimName':'controller','readOnly':True}},{'name':'tls','secret':{'secretName':'webhook-tls'}},{'name':'policy','configMap':{'name':'webhook-policy'}}]}}}}
    obj['spec']['template']['metadata']['annotations']={'channelguard/policy-sha256':hashlib.sha256(json.dumps(policy,sort_keys=True).encode()).hexdigest(),'channelguard/controller-sha256':hashlib.sha256((target/'server').read_bytes()).hexdigest(),'channelguard/tls-sha256':hashlib.sha256((TLS/'tls.crt').read_bytes()).hexdigest()}
    apply(on_master(obj),'security-controller');service(NS,SVC,[8443]);print(k('-n',NS,'rollout','status','deployment/'+SVC,'--timeout=120s'))
def register():
    for kind,path,operations in [('MutatingWebhookConfiguration','mutate',['CREATE']),('ValidatingWebhookConfiguration','validate',['CREATE','UPDATE'])]:
        obj={'apiVersion':'admissionregistration.k8s.io/v1','kind':kind,'metadata':{'name':'channelguard-'+path,'labels':{'app.kubernetes.io/part-of':OWNER}},'webhooks':[{'name':path+'.channelguard.lab','admissionReviewVersions':['v1'],'sideEffects':'None','failurePolicy':'Fail','timeoutSeconds':5,'namespaceSelector':{'matchLabels':{'kubernetes.io/metadata.name':'channelguard-client'}},'clientConfig':{'service':{'namespace':NS,'name':SVC,'port':8443,'path':'/'+path},'caBundle':base64.b64encode((TLS/'ca.crt').read_bytes()).decode()},'rules':[{'operations':operations,'apiGroups':[''],'apiVersions':['v1'],'resources':['pods'] if path=='mutate' else ['pods','pods/ephemeralcontainers'],'scope':'Namespaced'}]}]}
        if path=='mutate':obj['webhooks'][0]['reinvocationPolicy']='IfNeeded'
        print(apply(obj,'webhook-'+path))
if __name__=='__main__':globals()[sys.argv[1]]()
