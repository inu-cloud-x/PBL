import io, json, os, pathlib, shutil, subprocess, sys, tarfile, time
import yaml
from kube import *
from kube import deploy as deploy_obj
NS='channelguard-fabric'
GEN=ROOT/'environment/fabric/generated'
BIN=ROOT/'tools/fabric/bin'
SAMPLES=ROOT/'environment/fabric/fabric-samples'
def setup():
    GEN.mkdir(exist_ok=True); os.chmod(GEN,0o700)
    for ns in [NS,'channelguard-client','channelguard-system','channelguard-manual']: namespace(ns)
    if not (GEN/'crypto').exists():
        cfg={'OrdererOrgs':[{'Name':'Orderer','Domain':'example.com','EnableNodeOUs':True,'Specs':[{'Hostname':'orderer','SANS':['orderer','orderer.channelguard-fabric.svc.cluster.local','localhost']}]}], 'PeerOrgs':[{'Name':f'Org{i}','Domain':f'org{i}.example.com','EnableNodeOUs':True,'Template':{'Count':1,'SANS':[f'peer{i}',f'peer{i}.channelguard-fabric.svc.cluster.local','localhost']},'Users':{'Count':1}} for i in [1,2]]}
        (GEN/'crypto.yaml').write_text(yaml.safe_dump(cfg))
        print(run([BIN/'cryptogen','generate','--config',GEN/'crypto.yaml','--output',GEN/'crypto']))
    cfg=yaml.safe_load((SAMPLES/'test-network/configtx/configtx.yaml').read_text())
    orgs=cfg['Organizations']
    for org,path in zip(orgs,['ordererOrganizations/example.com/msp','peerOrganizations/org1.example.com/msp','peerOrganizations/org2.example.com/msp']):org['MSPDir']=str(GEN/'crypto'/path)
    orgs[0]['OrdererEndpoints']=['orderer:7050']
    order=cfg['Orderer'];order['OrdererType']='etcdraft';order['Addresses']=['orderer:7050'];order['Organizations']=[orgs[0]]
    tls=GEN/'crypto/ordererOrganizations/example.com/orderers/orderer.example.com/tls/server.crt'
    order['EtcdRaft']={'Consenters':[{'Host':'orderer','Port':7050,'ClientTLSCert':str(tls),'ServerTLSCert':str(tls)}]}
    order['BatchTimeout']='200ms';order['Capabilities']={'V2_0':True}
    app=cfg['Application'];app['Organizations']=orgs[1:];app['Capabilities']={'V2_0':True}
    channel=cfg['Channel'];channel['Orderer']=order;channel['Application']=app;channel['Capabilities']={'V2_0':True}
    cfg['Profiles']={'ChannelGuard':channel}
    (GEN/'configtx.yaml').write_text(yaml.safe_dump(cfg))
    for ch in ['channel-a','channel-b']:
        if not (GEN/f'{ch}.block').exists():print(run([BIN/'configtxgen','-configPath',GEN,'-profile','ChannelGuard','-channelID',ch,'-outputBlock',GEN/f'{ch}.block']))
    core=yaml.safe_load((ROOT/'tools/fabric/config/core.yaml').read_text())
    (GEN/'core.yaml').write_text(yaml.safe_dump(core))
    image_lock=ROOT/'environment/kubernetes/images.lock.json'
    if not image_lock.exists():
        images={name:resolve_image(repo,tag) for name,repo,tag in [('peer','hyperledger/fabric-peer','2.5.12'),('orderer','hyperledger/fabric-orderer','2.5.12'),('ca','hyperledger/fabric-ca','1.5.15'),('java','library/eclipse-temurin','17-jre'),('alpine','library/alpine','3.21')]}
        image_lock.write_text(json.dumps(images,indent=2))
def secret_tree(name,path):
    # Tar files retain directories; extraction occurs in a project emptyDir.
    buf=io.BytesIO()
    with tarfile.open(fileobj=buf,mode='w:gz') as t:t.add(path,arcname='.')
    cm(NS,name,{'tree.tgz':buf.getvalue()},True)
def deploy():
    images=json.loads((ROOT/'environment/kubernetes/images.lock.json').read_text())
    cm(NS,'core',{'core.yaml':(GEN/'core.yaml').read_bytes()})
    for name,path,kind in [('orderer',GEN/'crypto/ordererOrganizations/example.com/orderers/orderer.example.com','orderer'),('peer1',GEN/'crypto/peerOrganizations/org1.example.com/peers/peer0.org1.example.com','peer'),('peer2',GEN/'crypto/peerOrganizations/org2.example.com/peers/peer0.org2.example.com','peer')]:
        secret_tree(name+'-identity',path)
        vols=[{'name':'identity-archive','secret':{'secretName':name+'-identity'}},{'name':'identity','emptyDir':{}},{'name':'data','emptyDir':{}},{'name':'config','configMap':{'name':'core'}}]
        mounts=[{'name':'identity','mountPath':'/identity'},{'name':'data','mountPath':'/data'},{'name':'config','mountPath':'/config','readOnly':True}]
        if kind=='peer':
            i=name[-1];env={'FABRIC_CFG_PATH':'/config','FABRIC_LOGGING_SPEC':'WARN','CORE_PEER_ID':name,'CORE_PEER_ADDRESS':f'{name}:7051','CORE_PEER_LISTENADDRESS':'0.0.0.0:7051','CORE_PEER_CHAINCODELISTENADDRESS':'0.0.0.0:7052','CORE_PEER_CHAINCODEADDRESS':f'{name}:7052','CORE_PEER_GOSSIP_EXTERNALENDPOINT':f'{name}:7051','CORE_PEER_LOCALMSPID':f'Org{i}MSP','CORE_PEER_MSPCONFIGPATH':'/identity/msp','CORE_PEER_TLS_ENABLED':'true','CORE_PEER_TLS_CERT_FILE':'/identity/tls/server.crt','CORE_PEER_TLS_KEY_FILE':'/identity/tls/server.key','CORE_PEER_TLS_ROOTCERT_FILE':'/identity/tls/ca.crt','CORE_PEER_FILESYSTEMPATH':'/data/production','CORE_LEDGER_SNAPSHOTS_ROOTDIR':'/data/snapshots','CORE_OPERATIONS_LISTENADDRESS':'0.0.0.0:9443'}
            command=['peer','node','start'];ports=[7051,7052,9443]
        else:
            env={'FABRIC_LOGGING_SPEC':'WARN','ORDERER_GENERAL_LISTENADDRESS':'0.0.0.0','ORDERER_GENERAL_LISTENPORT':'7050','ORDERER_GENERAL_LOCALMSPID':'OrdererMSP','ORDERER_GENERAL_LOCALMSPDIR':'/identity/msp','ORDERER_GENERAL_BOOTSTRAPMETHOD':'none','ORDERER_CHANNELPARTICIPATION_ENABLED':'true','ORDERER_FILELEDGER_LOCATION':'/data/ledger','ORDERER_CONSENSUS_WALDIR':'/data/etcdraft/wal','ORDERER_CONSENSUS_SNAPDIR':'/data/etcdraft/snapshot','ORDERER_GENERAL_TLS_ENABLED':'true','ORDERER_GENERAL_TLS_PRIVATEKEY':'/identity/tls/server.key','ORDERER_GENERAL_TLS_CERTIFICATE':'/identity/tls/server.crt','ORDERER_GENERAL_TLS_ROOTCAS':'[/identity/tls/ca.crt]','ORDERER_ADMIN_LISTENADDRESS':'0.0.0.0:7053','ORDERER_ADMIN_TLS_ENABLED':'true','ORDERER_ADMIN_TLS_PRIVATEKEY':'/identity/tls/server.key','ORDERER_ADMIN_TLS_CERTIFICATE':'/identity/tls/server.crt','ORDERER_ADMIN_TLS_CLIENTROOTCAS':'[/identity/tls/ca.crt]'}
            command=['orderer'];ports=[7050,7053]
        init=[{'name':'identity','image':images['alpine'],'command':['sh','-c','tar xzf /archive/tree.tgz -C /identity'],'volumeMounts':[{'name':'identity-archive','mountPath':'/archive','readOnly':True},{'name':'identity','mountPath':'/identity'}],'resources':{'requests':{'cpu':'10m','memory':'16Mi'},'limits':{'cpu':'100m','memory':'32Mi'}}}]
        deploy_obj(ns=NS,name=name,image=images[kind],command=command,env=env,volumes=vols,mounts=mounts,port=ports[0],init_containers=init)
        service(NS,name,ports)
    deploy_obj(NS,'ca',images['ca'],['fabric-ca-server','start','-b','cg-admin:cg-test-only'],env={'FABRIC_CA_HOME':'/data'},volumes=[{'name':'data','emptyDir':{}}],mounts=[{'name':'data','mountPath':'/data'}],port=7054)
    service(NS,'ca',[7054])
    for name in ['orderer','peer1','peer2','ca']:print(k('-n',NS,'rollout','status','deployment/'+name,'--timeout=180s'))
def forwarded():
    ps=[]
    for svc,ports in [('orderer',['17050:7050','17053:7053']),('peer1',['17051:7051']),('peer2',['27051:7051'])]:
        log=open(ROOT/f'results/portforward-{svc}.log','a');p=subprocess.Popen(['kubectl','--context',CONTEXT,'-n',NS,'port-forward','svc/'+svc,*ports],stdout=log,stderr=log);ps.append(p)
    time.sleep(2)
    return ps
def peerenv(i):
    env=os.environ.copy();env.update({'FABRIC_CFG_PATH':str(ROOT/'tools/fabric/config'),'CORE_PEER_ADDRESS':f'localhost:{17051 if i==1 else 27051}','CORE_PEER_LOCALMSPID':f'Org{i}MSP','CORE_PEER_MSPCONFIGPATH':str(GEN/f'crypto/peerOrganizations/org{i}.example.com/users/Admin@org{i}.example.com/msp'),'CORE_PEER_TLS_ENABLED':'true','CORE_PEER_TLS_ROOTCERT_FILE':str(GEN/f'crypto/peerOrganizations/org{i}.example.com/peers/peer0.org{i}.example.com/tls/ca.crt')})
    return env
def channels():
    ps=forwarded()
    try:
        tls=GEN/'crypto/ordererOrganizations/example.com/orderers/orderer.example.com/tls'
        for ch in ['channel-a','channel-b']:
            result=run([BIN/'osnadmin','channel','list','-o','localhost:17053','--ca-file',tls/'ca.crt','--client-cert',tls/'server.crt','--client-key',tls/'server.key'])
            if ch not in result:print(run([BIN/'osnadmin','channel','join','--channelID',ch,'--config-block',GEN/f'{ch}.block','-o','localhost:17053','--ca-file',tls/'ca.crt','--client-cert',tls/'server.crt','--client-key',tls/'server.key']))
            for i in [1,2]:
                env=peerenv(i)
                if ch not in run([BIN/'peer','channel','list'],env=env):print(run([BIN/'peer','channel','join','-b',GEN/f'{ch}.block'],env=env))
    finally:
        for p in ps:p.terminate()
if __name__=='__main__':globals()[sys.argv[1]]()
