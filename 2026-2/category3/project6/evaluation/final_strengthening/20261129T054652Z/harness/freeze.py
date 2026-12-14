"""Final evidence audit and hash freeze; no cluster teardown or original-file writes."""
import re
from common import *
def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def run():
    baseline=json.loads((RUN/'implementation_manifest/baseline_hashes.json').read_text());changed=[];missing=[]
    for name,digest in baseline['files'].items():
        path=ROOT/name
        if not path.exists():missing.append(name)
        elif sha(path)!=digest:changed.append(name)
    assert not missing and not changed,{'missing':missing,'changed':changed}
    artifact_snapshot=json.loads((RUN/'implementation_manifest/artifact_hashes_before_performance.json').read_text());assert artifact_snapshot['files']
    assert all(sha(ROOT/name)==digest for name,digest in artifact_snapshot['files'].items())
    binding={}
    with tarfile.open(RUN/'implementation_manifest/frozen_client.tgz','r|gz') as archive:
        for member in archive:
            name=member.name.removeprefix('./')
            if member.isfile() and (name.startswith('classes/lab/channelguard/') or name.endswith('fabric-sdk-java-2.2.26.jar')):
                digest=hashlib.sha256(archive.extractfile(member).read()).hexdigest()
                original=ROOT/'client/target'/name if name.startswith('classes/') else ROOT/'client/target/dependency'/pathlib.Path(name).name
                row={'bundleSha256':digest,'originalCompiledFile':str(original.relative_to(ROOT)),'originalFileSha256':sha(original)}
                assert row['originalFileSha256']==digest
                if name.startswith('classes/'):
                    row['isolatedRebuildSha256']=sha(RUN/'E5_functional_regression/unit-worktree/client/target'/name)
                    row['isolatedRebuildMatchesFrozenBundle']=row['isolatedRebuildSha256']==digest
                    assert row['isolatedRebuildMatchesFrozenBundle']
                binding[name]=row
    assert len(binding)==11
    write('implementation_manifest/bundle_compiled_binding.json',binding)
    s=json.loads((RUN/'evaluation_summary.json').read_text());cases=json.loads((RUN/'raw/e2_cases.json').read_text());life=json.loads((RUN/'raw/lifecycle_cases.json').read_text());fn=json.loads((RUN/'functional_regression.json').read_text())
    raw=[]
    for p in (RUN/'E4_performance').rglob('performance-*.json'):
        if '/outputs/' in str(p):raw.append(json.loads(p.read_text()))
    assert len(raw)==74 and len({r['pod']['podUID'] for r in raw})==74 and len({r['measurementJVM']['startTimeMs'] for r in raw})==74
    assert all(r['committedTransactions']==50 and r['measuredQueries']==50 and not r['failures'] for r in raw)
    assert all(q['expectedOwnerAgreement'] for r in raw for q in r['queries'])
    commits=[t for r in raw for t in r['transactions']];assert len(commits)==3700 and all(t['valid'] for t in commits) and len({t['txid'] for t in commits})==3700
    for r in raw:
        expected={q['ledger']['ID']:q['expectedOwner'] for q in sorted(r['queries'],key=lambda q:q['request'])}
        assert len(r['finalLedgerQueries'])==r['concurrency']
        assert all(q['ledger']['Owner']==expected[q['ledger']['ID']] for q in r['finalLedgerQueries'])
    assert all(x['sameVerifiedArray'] for r in raw for x in r['restorations'])
    assert len(cases)==325 and len(life)==100 and fn['verdict']=='PASS'
    states=json.loads((RUN/'reports/PHASE_STATUS.json').read_text());assert all(states[str(i)]['status']=='PASS' for i in range(7,15))
    replay=json.loads((RUN/'raw/aggregation_replay_verification.json').read_text());assert replay['exitCode']==0 and replay['aggregateResultsIdenticalExcludingGeneratedAt'] and replay['pngFiguresChecked']==18 and all(replay['csvAndPngHashMatches'].values())
    assert all(r['unprotectedServingPods']==0 for r in life if r['configuration']=='B5')
    assert not any((RUN/'harness/classes/lab/channelguard'/name).exists() for name in ['Main.class','Enforcer.class','Integrity.class'])
    before=json.loads((RUN/'preflight/pods-before.json').read_text())['items'];after=obj('get','pods','-A')['items'];aftermap={p['metadata']['uid']:p for p in after};other=[p for p in before if not p['metadata']['namespace'].startswith('channelguard-')]
    absent=[p['metadata']['namespace']+'/'+p['metadata']['name'] for p in other if p['metadata']['uid'] not in aftermap];phase_changes=[p['metadata']['namespace']+'/'+p['metadata']['name'] for p in other if p['metadata']['uid'] in aftermap and aftermap[p['metadata']['uid']]['status']['phase']!=p['status']['phase']]
    write('preflight/pods-after.json',{'apiVersion':'v1','kind':'List','items':after});write('preflight/isolation_comparison.json',{'nonProjectPodsBefore':len(other),'missingOriginalNonProjectUIDs':absent,'phaseChanges':phase_changes,'intentionalProjectControllerRecreations':5})
    # Check the retained original protected service and controller recovered.
    control=obj('-n','channelguard-system','get','deployment','channelguard-webhook');assert control['spec']['replicas']==1 and control['status'].get('readyReplicas')==1
    original=pod_for('channelguard-client','asset-client');ready_data=curl('channelguard-client',original,'ready');assert ready_data['d1'] and ready_data['d2'] and ready_data['filterCalls']>0
    final_transaction=curl('channelguard-client',original,'transaction');assert final_transaction['asset']['Owner']=='bob' and final_transaction['asset']['Size']==2
    write('preflight/final_runtime.json',{'originalProtectedClient':obj('-n','channelguard-client','get','pod',original),'runtime':ready_data,'controller':control,'finalOriginalServiceTransaction':final_transaction,'transactionIncludedInMeasuredPerformanceCount':False})
    nodes=obj('get','nodes');assert all(any(c['type']=='Ready' and c['status']=='True' for c in n['status']['conditions']) for n in nodes['items'])
    write('preflight/nodes-after.json',nodes);write('preflight/resources-after.json',resource_state())
    policy_checks={}
    for ns in ['channelguard-client','channelguard-manual']:
        secret=obj('-n',ns,'get','secret','runtime-policy');data={k:base64.b64decode(v) for k,v in secret['data'].items()}
        assert data['d1.json']==(ROOT/'policies/deserialization/approved.json').read_bytes()
        assert data['verification.der']==(ROOT/'policies/channel/verification.der').read_bytes()
        expected=json.loads((ROOT/'policies/channel/context.json').read_text());expected['namespace']=ns
        assert json.loads(data['context.json'])==expected
        policy_checks[ns]={'frozenD1PolicyRestored':True,'frozenVerificationKeyRestored':True,'expectedContextRestored':True,'liveDataSha256':{name:hashlib.sha256(value).hexdigest() for name,value in data.items()}}
    write('preflight/runtime_policy_final.json',policy_checks)
    for ns in ['channelguard-manual','channelguard-client']:
        leftovers=obj('-n',ns,'get','pods','-l','channelguard/evaluation-run='+RID)['items'];assert all(p['metadata'].get('deletionTimestamp') for p in leftovers),leftovers
        assert not obj('-n',ns,'get','deployments','-l','channelguard/evaluation-run='+RID)['items']
    components={
      'sdkJar':{'path':'client/target/dependency/fabric-sdk-java-2.2.26.jar','sha256':sha(ROOT/'client/target/dependency/fabric-sdk-java-2.2.26.jar')},
      'approvedPolicy':{'path':'policies/deserialization/approved.json','sha256':sha(ROOT/'policies/deserialization/approved.json')},
      'applicationBundle':{'path':'.state/bundle/client.tgz','sha256':sha(ROOT/'.state/bundle/client.tgz')},
      'controllerBinary':{'path':'.state/controller/server','sha256':sha(ROOT/'.state/controller/server')},
      'imageDigests':json.loads((ROOT/'environment/kubernetes/images.lock.json').read_text())}
    source_files={name:digest for name,digest in baseline['files'].items() if name.startswith(('client/src/','channelguard/','policies/','scripts/'))}
    source_composite=hashlib.sha256(json.dumps(source_files,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    implementation={'recordedAt':now(),'originalFilesChecked':len(baseline['files']),'changedOriginalFiles':changed,'missingOriginalFiles':missing,'originalSourceCompositeSha256':source_composite,'finalSourceCompositeSha256':source_composite,'sourceCompositeDefinition':'sorted original path-to-SHA256 map for client/src, channelguard, policies and original scripts','productionImplementationChanged':False,'evaluationOnlyVariantDeployed':False,'components':components,'frozenOriginalArtifactBytesPreserved':True,'unrelatedPodsPreservedBySnapshot':not absent and not phase_changes,'freshClusterInstallationTested':False}
    implementation.update(isolatedJavaRebuildMatchesFrozenBundle=True,independentlyRebuiltApplicationProtectionClasses=10,bundledSDKMatchesFrozenOriginal=True)
    write('implementation_hashes.json',implementation)
    phase(15,'PASS',originalFilesPreserved=len(baseline['files']),productionSourceChanged=False,uniqueMeasurementPods=74,rawTransfers=3700,freshClusterInstallationTested=False)
    # Resolve the previously provisional phase-15 status in its new run report only.
    report=RUN/'reports/FINAL_IMPLEMENTATION_STATUS.md';report.write_text(report.read_text().replace('PENDING FINAL HASH VERIFICATION','PASS'))
    required=['FINAL_STRENGTHENING_VERDICT.md','FINAL_IMPLEMENTATION_STATUS.md','FINAL_SECURITY_EVALUATION.md','FINAL_PERFORMANCE_EVALUATION.md','FINAL_FUNCTIONAL_VALIDATION.md','FINAL_RELATED_WORK.md','FINAL_LIMITATIONS.md','CLAIM_VALIDATION_MATRIX.md','PRESENTATION_SUMMARY.md','REPRODUCIBILITY.md']
    assert all((RUN/'reports'/x).exists() for x in required)
    assert all((RUN/name).exists() for name in ['evaluation_summary.json','test_case_results.csv','performance_summary.csv','performance_run_level.csv','lifecycle_summary.csv','functional_regression.json','claim_validation.json','implementation_hashes.json'])
    assert len(list((RUN/'figures').glob('*.png')))==18 and len(list((RUN/'figures').glob('*.svg')))==18
    # Preserve one compact package of final evaluation source without private test keys.
    with tarfile.open(RUN/'implementation_manifest/final_evaluation_source.tgz','w:gz') as t:
        for name in ['harness','manifests','E1_deserialization/REVIEWED_POLICY_VARIANT.md']:
            for p in sorted((RUN/name).rglob('*')) if (RUN/name).is_dir() else [RUN/name]:
                if p.is_file() and '__pycache__' not in p.parts:t.add(p,arcname=str(p.relative_to(RUN)),recursive=False)
    inventory={str(p.relative_to(RUN)):sha(p) for p in sorted(RUN.rglob('*')) if p.is_file() and '__pycache__' not in p.parts and p.name not in ['final_result_hashes.json','freeze.log']}
    write('implementation_manifest/final_result_hashes.json',{'frozenAt':now(),'files':inventory,'filesCount':len(inventory),'privateSigningKeyIncluded':False,'originalFilesChecked':len(baseline['files'])})
    print(json.dumps({'verdict':'PASS','originalFilesPreserved':len(baseline['files']),'measurementPods':74,'measuredTransfers':3700,'figures':18,'resultFiles':len(inventory),'run':str(RUN)}))
if __name__=='__main__':run()
