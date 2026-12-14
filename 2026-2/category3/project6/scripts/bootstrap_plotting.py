import hashlib,json,os,pathlib,subprocess,urllib.request,venv
ROOT=pathlib.Path(__file__).resolve().parents[1]
venv.EnvBuilder(with_pip=False).create(ROOT/'.venv')
meta=json.load(urllib.request.urlopen('https://pypi.org/pypi/pip/25.3/json'));item=next(x for x in meta['urls'] if x['filename'].endswith('.whl'));data=urllib.request.urlopen(item['url']).read();assert hashlib.sha256(data).hexdigest()==item['digests']['sha256']
wheel=ROOT/'tools/pip.whl';wheel.write_bytes(data);env=os.environ.copy();env['PYTHONPATH']=str(wheel)
subprocess.run([str(ROOT/'.venv/bin/python'),'-m','pip','install','matplotlib==3.10.7'],env=env,check=True)
