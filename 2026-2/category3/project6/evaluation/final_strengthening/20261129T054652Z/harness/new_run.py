"""Create a separate experiment directory. Never overwrites a completed run."""
import datetime,hashlib,json,pathlib,re,shutil,subprocess,tarfile,sys
BASE=pathlib.Path(__file__).resolve().parents[1];ROOT=BASE.parents[2]
rid=datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ');dest=BASE.parent/rid
if dest.exists():raise SystemExit('Run directory already exists')
# Refuse concurrent experiment ownership; the original non-evaluation service is kept.
p=json.loads(subprocess.check_output(['kubectl','--context','kubernetes-admin@kubernetes','get','pods','-A','-o','json'],text=True))
active=[(x['metadata']['namespace'],x['metadata']['name']) for x in p['items'] if x['metadata'].get('labels',{}).get('channelguard/evaluation-run') and not x['metadata'].get('deletionTimestamp')]
if active:raise SystemExit('An evaluation is active; wait for it to finish: '+str(active))
for d in ['preflight','implementation_manifest','E1_deserialization','E2_channel_integrity','E3_deployment','E4_performance','E5_functional_regression','related_work','raw','figures','tables','reports','manifests']: (dest/d).mkdir(parents=True)
shutil.copytree(BASE/'harness',dest/'harness',ignore=shutil.ignore_patterns('__pycache__','outputs'))
java_source=dest/'harness/src/lab/channelguard/Strengthening.java'
text,count=re.subn(r'static final String RUN="[^"]+";',lambda _: 'static final String RUN="'+rid+'";',java_source.read_text());assert count==1
java_source.write_text(text)
shutil.copytree(BASE/'related_work',dest/'related_work',dirs_exist_ok=True)
shutil.copy2(BASE/'REQUEST.md',dest/'REQUEST.md')
for name in ['baseline_source_and_results.tgz','security_harness_v1.tgz']:
    shutil.copy2(BASE/'implementation_manifest'/name,dest/'implementation_manifest'/name)
shutil.copy2(BASE/'preflight/IMPLEMENTATION_AUDIT.md',dest/'preflight/IMPLEMENTATION_AUDIT.md')
(dest/'preflight/INHERITED_AUDIT.md').write_text('The source audit and baseline archives are inherited from '+BASE.name+'. Original-file hash equality is rechecked before execution; live network, lifecycle and functional tests run again. The original seven-figure replay was performed in that baseline run, not falsely counted as a new replay here.\n')
original=json.loads((BASE/'implementation_manifest/baseline_hashes.json').read_text());changes=[name for name,sha in original['files'].items() if not (ROOT/name).exists() or hashlib.sha256((ROOT/name).read_bytes()).hexdigest()!=sha]
if changes:raise SystemExit('Frozen original inputs differ; new run created but not executed: '+str(changes))
original.update(run_id=rid,recorded_at=datetime.datetime.now(datetime.timezone.utc).isoformat());(dest/'implementation_manifest/baseline_hashes.json').write_text(json.dumps(original,indent=2));shutil.copy2(BASE/'implementation_manifest/frozen_client.tgz',dest/'implementation_manifest/frozen_client.tgz')
artifacts={str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in (ROOT/'.state/artifacts').glob('*') if p.is_file()};(dest/'implementation_manifest/artifact_hashes_before_performance.json').write_text(json.dumps({'recordedAt':datetime.datetime.now(datetime.timezone.utc).isoformat(),'files':artifacts},indent=2))
for resource,name in [('pods','pods'),('nodes','nodes'),('pv','pv')]:
 args=['kubectl','--context','kubernetes-admin@kubernetes','get',resource]+(['-A'] if resource=='pods' else [])+['-o','json'];(dest/'preflight'/(name+'-before.json')).write_text(subprocess.check_output(args,text=True))
(dest/'README.md').write_text('# Independent ChannelGuard strengthening replay\n\nCreated from '+str(BASE)+'. Run `bash harness/replay_experiment.sh` here. This directory is independent; the original frozen results are preserved. See inherited baseline audit notes and the regenerated reports after completion.\n')
(dest/'reports/PHASE_STATUS.json').write_text(json.dumps({str(i):'NOT TESTED' for i in range(7,16)},indent=2));print(dest)
