"""Install pinned tools in this project only; verify preserved upstream archive hashes."""
import hashlib,json,pathlib,subprocess,tarfile,urllib.request
ROOT=pathlib.Path(__file__).resolve().parents[1];TOOLS=ROOT/'tools';TOOLS.mkdir(exist_ok=True)
lock=json.loads((ROOT/'results/version_manifest.json').read_text())
jdk=json.loads((ROOT/'sources/jdk-release.json').read_text())[0]['binaries'][0]['package']['link']
downloads={'jdk.tar.gz':(jdk,TOOLS),'maven.tar.gz':('https://repo.maven.apache.org/maven2/org/apache/maven/apache-maven/3.9.9/apache-maven-3.9.9-bin.tar.gz',TOOLS),'fabric.tar.gz':('https://github.com/hyperledger/fabric/releases/download/v2.5.12/hyperledger-fabric-linux-amd64-2.5.12.tar.gz',TOOLS/'fabric')}
for name,(url,dest) in downloads.items():
    path=TOOLS/name
    if not path.exists():
        with urllib.request.urlopen(url,timeout=180) as src,path.open('wb') as out:
            while b:=src.read(1048576):out.write(b)
    assert hashlib.sha256(path.read_bytes()).hexdigest()==lock['archives'][name],'archive SHA mismatch: '+name
    dest.mkdir(exist_ok=True)
    with tarfile.open(path) as t:t.extractall(dest,filter='data')
samples=ROOT/'environment/fabric/fabric-samples'
if not samples.exists():
    subprocess.run(['git','clone','--filter=blob:none','--sparse','https://github.com/hyperledger/fabric-samples.git',str(samples)],check=True)
    subprocess.run(['git','-C',str(samples),'checkout',lock['fabric_samples_commit']],check=True)
    subprocess.run(['git','-C',str(samples),'sparse-checkout','set','test-network-k8s','test-network/configtx','asset-transfer-basic/chaincode-go'],check=True)
print('Pinned user-local tools and official source checkout ready.')
