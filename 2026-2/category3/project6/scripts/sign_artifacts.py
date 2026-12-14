import hashlib,json,pathlib,shutil,subprocess
from kube import ROOT
ART=ROOT/'.state/artifacts';KEY=ROOT/'results/private/signing.pk8'
assert KEY.exists(),'Generate a dedicated Ed25519 test key first'
def sign(name,artifact,**changes):
    doc={'schemaVersion':1,'application':'asset-transfer-client','namespace':'channelguard-client','channel':'channel-a','organization':'Org1MSP','sdkVersion':'2.2.26','revision':1,'artifactHash':hashlib.sha256(artifact).hexdigest()};doc.update(changes)
    path=ART/(name+'.json');path.write_bytes(json.dumps(doc,sort_keys=True,separators=(',',':')).encode())
    subprocess.run(['openssl','pkeyutl','-sign','-rawin','-keyform','DER','-inkey',str(KEY),'-in',str(path),'-out',str(ART/(name+'.sig'))],check=True)
for ch in ['channel-a','channel-b']:sign(ch,(ART/(ch+'.ser')).read_bytes(),channel=ch)
for name,change in [('revision',{'revision':2}),('application',{'application':'different-client'}),('namespace',{'namespace':'other-namespace'})]:sign(name,(ART/'channel-a.ser').read_bytes(),**change)
# A valid signature cannot substitute for the post-restoration channel identifier check.
shutil.copy2(ART/'channel-b.ser',ART/'name-mismatch.ser');sign('name-mismatch',(ART/'name-mismatch.ser').read_bytes())
shutil.copy2(ROOT/'results/private/verification.der',ROOT/'policies/channel/verification.der')
print('Signed project test artifacts; private key remains outside all runtime mounts.')
