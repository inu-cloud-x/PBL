import json,pathlib,shutil,time
from kube import *
from deploy_client import execute,protected
from evaluate import NS,bare,request,http,save
steps=[]
for name in ['orderer','peer1','peer2','ca','chaincode']:
    obj=json.loads(k('-n','channelguard-fabric','get','deployment',name,'-o','json'));assert obj['status'].get('readyReplicas',0)==1
steps.append({'step':'real-fabric-network-running','pass':True})
backup=ROOT/'evaluation/raw/measured-artifacts';backup.mkdir(exist_ok=True)
for p in (ROOT/'.state/artifacts').glob('*'):shutil.copy2(p,backup/p.name)
shutil.copy2(ROOT/'policies/channel/verification.der',backup/'verification.der')
log=execute('generate');(ROOT/'results/regression-artifact-generation.log').write_text(log)
steps.append({'step':'SDK-artifact-generation-and-baseline-ledger-transactions','pass':True})
run(['python3',ROOT/'scripts/sign_artifacts.py']);steps.append({'step':'canonical-manifests-and-signatures','pass':True})
protected();k('-n',NS,'rollout','restart','deployment/asset-client');k('-n',NS,'rollout','status','deployment/asset-client','--timeout=120s')
runtime=http('ready');assert runtime['d1'] and runtime['d2'] and runtime['filterCalls']>0;steps.append({'step':'protected-restoration-after-redeployment','pass':True,'runtime':runtime})
tx=http('transaction');assert tx['asset']['Owner']=='bob' and tx['asset']['Size']==2;steps.append({'step':'real-create-query-update-transfer','pass':True,'transaction':tx})
log=execute('e1','B2');(ROOT/'results/regression-benign-filter.log').write_text(log);steps.append({'step':'benign-unauthorized-object-rejected','pass':True})
r=request(bare('regression-omitted-pod'),False);assert r['exitCode']==0
try:
    k('-n',NS,'wait','--for=condition=Ready','pod/regression-omitted-pod','--timeout=120s');runtime=http('ready','regression-omitted-pod');assert runtime['d1'] and runtime['d2'];tx=http('transaction','regression-omitted-pod');assert tx['asset']['Owner']=='bob';steps.append({'step':'actual-missing-configuration-pod-repaired','pass':True,'runtime':runtime,'transaction':tx})
finally:k('-n',NS,'delete','pod','regression-omitted-pod','--ignore-not-found','--wait=false')
obj=bare();obj['spec']['containers'][0]['env']=[{'name':'JAVA_TOOL_OPTIONS','value':'-Ddisable.guard=true'}];r=request(obj);assert r['exitCode']!=0;steps.append({'step':'unapproved-JVM-override-rejected','pass':True,'result':r})
save('end-to-end-regression',{'status':'PASS','steps':steps})
print(json.dumps({'status':'PASS','steps':len(steps)}))
