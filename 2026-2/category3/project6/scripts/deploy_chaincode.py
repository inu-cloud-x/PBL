import hashlib, io, json, pathlib, shutil, sys, tarfile, time
from deploy_fabric import GEN,BIN,NS,forwarded,peerenv
from kube import *
def package():
    p=GEN/'basic.tgz'
    if not p.exists():
        connection=json.dumps({'address':'chaincode:9999','dial_timeout':'10s','tls_required':False}).encode()
        code=io.BytesIO()
        with tarfile.open(fileobj=code,mode='w:gz') as t:
            info=tarfile.TarInfo('connection.json');info.size=len(connection);t.addfile(info,io.BytesIO(connection))
        with tarfile.open(p,'w:gz') as t:
            for name,data in [('metadata.json',b'{"type":"ccaas","label":"basic_1"}'),('code.tar.gz',code.getvalue())]:
                info=tarfile.TarInfo(name);info.size=len(data);t.addfile(info,io.BytesIO(data))
    return p,'basic_1:'+hashlib.sha256(p.read_bytes()).hexdigest()
def main():
    pkg,ccid=package();state=ROOT/'.state/chaincode';state.mkdir(parents=True,exist_ok=True);shutil.copy2(GEN/'chaincode-server',state/'server.new');(state/'server.new').replace(state/'server')
    local_volume(NS,'chaincode',state);image=json.loads((ROOT/'environment/kubernetes/images.lock.json').read_text())['alpine']
    obj={'apiVersion':'apps/v1','kind':'Deployment','metadata':{'name':'chaincode','namespace':NS,'labels':{'app.kubernetes.io/part-of':OWNER}},'spec':{'replicas':1,'selector':{'matchLabels':{'app':'chaincode'}},'template':{'metadata':{'labels':{'app':'chaincode'}},'spec':{'automountServiceAccountToken':False,'securityContext':{'runAsUser':1000,'runAsGroup':1000,'runAsNonRoot':True},'containers':[{'name':'main','image':image,'command':['/app/server'],'env':[{'name':'CHAINCODE_ID','value':ccid}],'securityContext':{'allowPrivilegeEscalation':False,'capabilities':{'drop':['ALL']}},'volumeMounts':[{'name':'app','mountPath':'/app','readOnly':True}],'readinessProbe':{'tcpSocket':{'port':9999},'periodSeconds':2},'resources':{'requests':{'cpu':'50m','memory':'64Mi'},'limits':{'cpu':'1','memory':'256Mi'}}}],'volumes':[{'name':'app','persistentVolumeClaim':{'claimName':'chaincode','readOnly':True}}]}}}}
    apply(on_master(obj),'chaincode');service(NS,'chaincode',[9999]);print(k('-n',NS,'rollout','status','deployment/chaincode','--timeout=120s'))
    ps=forwarded()
    try:
        for i in [1,2]:
            env=peerenv(i)
            if ccid not in run([BIN/'peer','lifecycle','chaincode','queryinstalled'],env=env):print(run([BIN/'peer','lifecycle','chaincode','install',pkg],env=env))
        order=['-o','localhost:17050','--tls','--cafile',str(GEN/'crypto/ordererOrganizations/example.com/orderers/orderer.example.com/tls/ca.crt'),'--ordererTLSHostnameOverride','orderer']
        for ch in ['channel-a','channel-b']:
            try:
                print(run([BIN/'peer','lifecycle','chaincode','querycommitted','--channelID',ch,'--name','basic'],env=peerenv(1)));continue
            except RuntimeError:pass
            for i in [1,2]:
                print(run([BIN/'peer','lifecycle','chaincode','approveformyorg',*order,'--channelID',ch,'--name','basic','--version','1.0','--package-id',ccid,'--sequence','1','--signature-policy',"OR('Org1MSP.peer','Org2MSP.peer')"],env=peerenv(i)))
            peers=[]
            for i in [1,2]:peers+=['--peerAddresses',f'localhost:{17051 if i==1 else 27051}','--tlsRootCertFiles',str(GEN/f'crypto/peerOrganizations/org{i}.example.com/peers/peer0.org{i}.example.com/tls/ca.crt')]
            try:print(run([BIN/'peer','lifecycle','chaincode','querycommitted','--channelID',ch,'--name','basic'],env=peerenv(1)))
            except RuntimeError:print(run([BIN/'peer','lifecycle','chaincode','commit',*order,*peers,'--channelID',ch,'--name','basic','--version','1.0','--sequence','1','--signature-policy',"OR('Org1MSP.peer','Org2MSP.peer')"],env=peerenv(1)))
        (ROOT/'results/chaincode-package.json').write_text(json.dumps({'packageID':ccid,'binarySHA256':hashlib.sha256((state/'server').read_bytes()).hexdigest()},indent=2))
    finally:
        for p in ps:p.terminate()
if __name__=='__main__':main()
