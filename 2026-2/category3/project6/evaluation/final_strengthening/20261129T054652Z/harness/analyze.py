import csv,math,statistics,collections
from common import *
def describe(values):
    v=sorted(float(x) for x in values)
    if not v:return {'n':0,'mean':None,'median':None,'sd':None,'p95':None,'p99':None,'min':None,'max':None}
    def q(p):
        x=(len(v)-1)*p;i=int(x);return v[i]+(v[min(i+1,len(v)-1)]-v[i])*(x-i)
    return {'n':len(v),'mean':statistics.mean(v),'median':statistics.median(v),'sd':statistics.stdev(v) if len(v)>1 else 0,'p95':q(.95),'p99':q(.99),'min':v[0],'max':v[-1]}
def independent(values):
    s=describe(values);n=s['n'];critical={2:12.706205,3:4.302653,4:3.182446,5:2.776445,6:2.570582,7:2.446912,8:2.364624,9:2.306004,10:2.262157}
    if n>1:
        half=critical.get(n,1.96)*s['sd']/math.sqrt(n);s['ci95RunMean']=[s['mean']-half,s['mean']+half]
    else:s['ci95RunMean']=None
    return s
def csvfile(path,rows):
    if not rows:return
    names=list(dict.fromkeys(k for row in rows for k in row));p=RUN/path;p.parent.mkdir(parents=True,exist_ok=True)
    with p.open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=names);w.writeheader();w.writerows(rows)
def e1_summary():
    rows=[];summary={}
    for file in (RUN/'E1_deserialization').rglob('e1-*.json'):
        variant='reviewed-v2' if 'reviewed-v2' in file.name else 'frozen-v1'
        for r in json.loads(file.read_text()):
            catalog={'model-Person':'T2','model-Device':'T2','model-EndpointModel':'T2','model-Flags':'T2','model-Coordinates':'T2','model-AuditRecord':'T2','model-Settings':'T4','model-Batch':'T4','model-Matrix':'T4','model-BinaryRecord':'T4','model-ArrayRecord':'T4','model-MixedModel':'T4','model-TreeNode':'T4'}
            category=catalog.get(r['testId'],'T3') if r['category']=='T2_T3_T4' else {'depth':'T6','references':'T7','array':'T8','input':'T9'}.get(r.get('dimension'),r['category']) if r['category']=='T6_T9' else r['category']
            attribution='exploratory-boundary; primary claims use separate actual-module confirmation' if r['category']=='T6_T9' else 'actual SDK / frozen module invocation'
            if r['category']=='T6_T9' and r.get('dimension')=='input' and r.get('offset')==-1:attribution='initial harness precheck shortcut; not an actual Enforcer call; retained and superseded'
            rows.append({**r,'originalHarnessCategory':r['category'],'category':category,'policyVariant':variant,'rawFile':str(file.relative_to(RUN)),'measurementAttribution':attribution})
    for variant in ['frozen-v1','reviewed-v2']:
        summary[variant]={}
        for config in ['B0','B1','B2','B4','B5']:
            x=[r for r in rows if r['configuration']==config and r['policyVariant']==variant]
            if not x:continue
            normal=[r for r in x if r['category']=='T1'];unauth=[r for r in x if r['category'] not in ['T1','T10','T6','T7','T8','T9']]
            summary[variant][config]={'normalAttempts':len(normal),'normalSuccess':sum(r['actualOutcome']=='RESTORED' for r in normal),'normalDistinctConfigurations':len({r['testId'] for r in normal}),'normalFalseRejections':sum(r['actualOutcome']!='RESTORED' for r in normal),'unauthorizedAttempts':len(unauth),'distinctUnauthorizedInputs':len({r['testId'] for r in unauth}),'nativeFilterRejections':sum(r['actualOutcome']=='NATIVE_FILTER_REJECTED' for r in unauth),'postReadTypeErrors':sum(r['actualOutcome']=='POST_READ_TYPE_ERROR' for r in unauth),'unauthorizedChannelsReturned':sum(r['restorationCompleted'] for r in unauth),'nativeRejectionRate':sum(r['actualOutcome']=='NATIVE_FILTER_REJECTED' for r in unauth)/len(unauth) if unauth else None,'normalFilterCalls':describe([r['filter']['calls'] for r in normal if r['actualOutcome']=='RESTORED']),'normalCommittedTransactions':sum(bool(r.get('transaction',{}).get('result',{}).get('valid')) for r in normal),'rejectionReasons':dict(collections.Counter(d['reason'] for r in x for d in r['filter']['decisions']))}
    boundary=json.loads((RUN/'E1_deserialization/outputs/boundary-confirmation.json').read_text())
    assert len(boundary)==36 and all(r['actualOutcome']==r['expectedOutcome'] and r['enforcerInvoked'] for r in boundary)
    summary['boundaryConfirmation']={'distinctConditions':12,'repeats':3,'passed':36,'attempts':36,'sdkNotEnteredInputSizeCases':sum(not r['sdkInvoked'] for r in boundary),'rawFile':'E1_deserialization/outputs/boundary-confirmation.json'}
    csvrows=[]
    for r in rows+[{**r,'category':{'depth':'T6','references':'T7','array':'T8','input':'T9'}[r['dimension']],'policyVariant':'frozen-v1-confirmation','rawFile':'E1_deserialization/outputs/boundary-confirmation.json'} for r in boundary]:
        decision=';'.join(sorted({d['decision']+':'+d['reason'] for d in r['filter']['decisions']})) if r['filter']['decisions'] else 'NO_REJECTION_RECORDED' if r['filter']['calls'] else 'NO_CALLBACK'
        tx=r.get('transaction',{});csvrows.append({'evaluation':'E1','configuration':r['configuration'],'testId':r['testId'],'category':r['category'],'policyVariant':r['policyVariant'],'repeat':r['repeat'],'expectedOutcome':r['expectedOutcome'],'actualOutcome':r['actualOutcome'],'sdkInvoked':r.get('sdkInvoked'),'enforcerInvoked':r.get('enforcerInvoked'),'filterInvoked':r.get('filterInvoked'),'filterCalls':r['filter']['calls'],'filterRejects':r['filter']['rejects'],'filterDecision':decision,'exception':r.get('exception'),'restorationCompleted':r.get('restorationCompleted'),'restoredChannel':r.get('restoredChannel'),'transactionResult':'VALID_COMMIT' if tx.get('result',{}).get('valid') else 'NO_TRANSACTION_RESULT_RECORDED','measurementAttribution':r.get('measurementAttribution','actual frozen Enforcer boundary confirmation'),'rawFile':r['rawFile']})
        if r.get('dimension'):csvrows[-1].update(boundaryDimension=r['dimension'],limitOffset=r.get('offset'),policyLimit=r.get('policyLimit',r.get('limit')),boundaryLimitScope='evaluation-only limit variant around one approved-stream maximum')
    catalog=[]
    for r in rows:
        if r['configuration']=='B0' and r['repeat']==1 and r['category'] not in ['T1','T10','T6','T7','T8','T9']:
            catalog.append({'testId':r['testId'],'category':r['category'],'rootClass':r.get('fixtureClass'),'description':'Concrete String native-filter special case' if r['testId']=='concrete-string-special-case' else 'Approved container graph with a data-only unlisted child' if r['category']=='T5' else 'Distinct data-only Serializable model; no custom serialization hook','customSerializableModel':str(r.get('fixtureClass','')).startswith('lab.channelguard.Strengthening$')})
    csvfile('E1_deserialization/corpus_catalog.csv',catalog)
    return summary,csvrows,rows,boundary
def e2_summary():
    rows=json.loads((RUN/'raw/e2_cases.json').read_text());summary={};csvrows=[]
    positive={'approved-a','approved-revision-2','approved-channel-b'}
    for b in ['B0','B2','B3','B4','B5']:
        x=[r for r in rows if r['configuration']==b];auth=[r for r in x if r['testId'] in positive];negative=[r for r in x if r['testId'] not in positive]
        summary[b]={'authorizedSuccess':sum(r['actualOutcome']=='RESTORED' for r in auth),'authorizedAttempts':len(auth),'unauthorizedRestorations':sum(r['actualOutcome']=='RESTORED' for r in negative),'unauthorizedAttempts':len(negative),'distinctNegativeCases':len({r['testId'] for r in negative}),'rejectionStages':dict(collections.Counter(r.get('rejectionStage') for r in x if r['actualOutcome']=='REJECTED')),'wrongChannelLedgerAccess':sum(r.get('ledgerAccess',{}).get('success',False) for r in x if r['testId']=='wrong-channel-b'),'wrongChannelAttempts':sum(r['testId']=='wrong-channel-b' for r in x),'authorizedCommittedTransactions':sum(len(r.get('transaction',{}).get('commits',[])) for r in auth),'expectedLedgerAgreementOnApproved':all(r.get('expectedLedgerAgreement',False) for r in auth)}
    for r in rows:csvrows.append({'evaluation':'E2','configuration':r['configuration'],'testId':r['testId'],'repeat':r['repeat'],'expectedOutcome':r['expectedOutcome'],'actualOutcome':r['actualOutcome'],'sdkInvoked':r['sdkInvoked'],'filterCalls':r['filter']['calls'],'exception':r.get('exception'),'restorationCompleted':r['restorationCompleted'],'deserializationCompleted':r['actualOutcome']=='RESTORED' or r.get('rejectionStage')=='POST_RESTORATION_IDENTITY','rejectionStage':r.get('rejectionStage'),'ledgerAccess':r.get('ledgerAccess',{}).get('success',False),'expectedLedgerAgreement':r.get('expectedLedgerAgreement'),'rawFile':'raw/e2_cases.json'})
    alternatives=json.loads((RUN/'E2_channel_integrity/outputs/alternatives.json').read_text());summary['alternatives']={b:{case:sum(r['outcome']=='RESTORED' for r in alternatives if r['alternative']==b and r['testId']==case) for case in sorted({r['testId'] for r in alternatives})} for b in ['NAME_ONLY','HASH_PIN_ONLY','FULL_D2']}
    return summary,csvrows
def e3_summary():
    rows=json.loads((RUN/'raw/lifecycle_cases.json').read_text());summary={};flat=[]
    for b in ['B4','B5']:
        summary[b]={}
        for scenario in sorted({r['scenario'] for r in rows}):
            x=[r for r in rows if r['configuration']==b and r['scenario']==scenario]
            summary[b][scenario]={'repeats':len(x),'protectedRunningPodObservations':sum(r['protectedRunningPods'] for r in x),'runningPodObservations':sum(r['cohortRunningPods'] for r in x),'coverage':sum(r['protectedRunningPods'] for r in x)/sum(r['cohortRunningPods'] for r in x) if sum(r['cohortRunningPods'] for r in x) else None,'automaticallyProtectedPodObservations':sum(r['automaticallyProtectedPods'] for r in x),'unprotectedServingPodObservations':sum(r['unprotectedServingPods'] for r in x),'coverageSnapshots':describe([r['coverage'] for r in x if r['coverage'] is not None]),'recoverySeconds':independent([r['recoverySeconds'] for r in x if r['recoverySeconds'] is not None]),'deploymentAttemptSuccesses':None if scenario.startswith('L7') else sum(r['normalDeploymentSuccess'] for r in x),'controllerRecoverySeconds':describe([r['controllerRecoverySeconds'] for r in x if 'controllerRecoverySeconds' in r])}
    for r in rows:flat.append({k:v for k,v in r.items() if k!='pods'})
    csvfile('lifecycle_summary.csv',flat)
    admission=[json.loads(p.read_text()) for p in (RUN/'E3_deployment').glob('admission-*.json')]
    summary['admission']={case:{'attempts':len([r for r in admission if r['test']==case]),'rejected':sum(r['exitCode']!=0 for r in admission if r['test']==case)} for case in sorted({r['test'] for r in admission})}
    summary['statusTimelineSamples']=len(json.loads((RUN/'raw/lifecycle_timeline.json').read_text()));summary['continuousCoverageClaimed']=False
    return summary
def performance_summary():
    allrows=[];runrows=[];summary={'sequential':{},'concurrent':{},'admission':{},'controller':{}}
    for kind in ['sequential','concurrent']:
        files=list((RUN/'E4_performance'/kind).rglob('performance-*.json'))
        for p in files:
            r=json.loads(p.read_text());r['rawFile']=str(p.relative_to(RUN));r['workloadKind']=kind;allrows.append(r)
    for r in allrows:
        tx=[x['latencyMs'] for x in r['transactions']];query=[x['latencyMs'] for x in r['queries']];measured=[x for x in r['restorations'] if not x['warmup']];samples=[x for x in r['resourceSamples'] if x['phase']=='transactions'];mem=[x['memoryBytes'] for x in samples]
        x={'configuration':r['configuration'],'kind':r['workloadKind'],'tag':r['runTag'],'concurrency':r['concurrency'],'podUID':r['pod']['podUID'],'measurementJVMStartMs':r['measurementJVM']['startTimeMs'],'node':r['pod']['node'],'namespace':r['pod']['namespace'],'transactions':len(tx),'queries':len(query),'restorations':len(measured),'failures':len(r['failures']),'offeredRequests':r['offeredRequests'],'offeredRate':r['offeredRequestRate'],'tps':r['committedTPS'],'txMeanMs':statistics.mean(tx),'txMedianMs':statistics.median(tx),'txP95Ms':describe(tx)['p95'],'txP99Ms':describe(tx)['p99'],'queryMeanMs':statistics.mean(query),'cpuCores':r['processCpuCores'],'containerCpuCores':r['containerCpuCores'],'memoryMeanSampledBytes':statistics.mean(mem) if mem else r['memoryEndBytes'],'memoryPeakSampledBytes':max(mem) if mem else r['memoryEndBytes'],'memoryEndBytes':r['memoryEndBytes'],'kernelContainerMemoryPeakBytes':int(r['kernelContainerMemoryPeakBytes']),'heapMeanSampledBytes':statistics.mean([v['heapUsedBytes'] for v in samples]) if samples else None,'throttledUsec':r['cpuAfter'].get('throttled_usec',0)-r['cpuBefore'].get('throttled_usec',0),'throttledPeriods':r['cpuAfter'].get('nr_throttled',0)-r['cpuBefore'].get('nr_throttled',0),'podReadyMs':r['pod']['podReadyMs'],'applicationStartupMs':r['pod']['runtime']['startupMs'],'deploymentWallSeconds':r['pod']['requestToReadySeconds'],'apiCreateSeconds':r['pod']['apiCreateSeconds'],'rawFile':r['rawFile']}
        for field in ['completeRestoreMs','sdkRestoreMs','artifactReadingMs','manifestVerificationMs','filterCallbackMs','diagnosticSha256Ms','diagnosticEd25519Ms','diagnosticCompleteManifestMs','postIdentityMs']:
            x[field+'Mean']=statistics.mean([v[field] for v in measured]) if measured else None
        x['protectionInitMs']=r['protectionInitMs'];runrows.append(x)
    metrics=['tps','txMeanMs','txMedianMs','txP95Ms','txP99Ms','queryMeanMs','cpuCores','containerCpuCores','memoryMeanSampledBytes','memoryPeakSampledBytes','memoryEndBytes','kernelContainerMemoryPeakBytes','heapMeanSampledBytes','throttledUsec','throttledPeriods','podReadyMs','applicationStartupMs','deploymentWallSeconds','apiCreateSeconds','protectionInitMs']
    restored_fields=['completeRestoreMs','sdkRestoreMs','artifactReadingMs','manifestVerificationMs','filterCallbackMs','diagnosticSha256Ms','diagnosticEd25519Ms','diagnosticCompleteManifestMs','postIdentityMs']
    for b in ['B0','B2','B3','B4','B5']:
        rs=[r for r in runrows if r['kind']=='sequential' and r['configuration']==b];raw=[r for r in allrows if r['workloadKind']=='sequential' and r['configuration']==b];assert len(rs)==10,(b,len(rs))
        cell={'independentRuns':len(rs),'runLevel':{m:independent([r[m] for r in rs if r[m] is not None]) for m in metrics},'committedTransactions':sum(r['transactions'] for r in rs),'queries':sum(r['queries'] for r in rs),'primaryRestorations':sum(r['restorations'] for r in rs),'transactionPooled':describe([v['latencyMs'] for r in raw for v in r['transactions']]),'queryPooled':describe([v['latencyMs'] for r in raw for v in r['queries']]),'restorationPooled':{m:describe([v[m] for r in raw for v in r['restorations']]) for m in restored_fields}}
        cell['restorationRunMeans']={m:independent([r[m+'Mean'] for r in rs]) for m in restored_fields};summary['sequential'][b]=cell
    for b in ['B0','B5']:
        summary['concurrent'][b]={}
        for level in [1,2,4,8]:
            rs=[r for r in runrows if r['kind']=='concurrent' and r['configuration']==b and r['concurrency']==level];raw=[r for r in allrows if r['workloadKind']=='concurrent' and r['configuration']==b and r['concurrency']==level];assert len(rs)==3,(b,level,len(rs))
            summary['concurrent'][b][str(level)]={'independentRuns':len(rs),'runLevel':{m:independent([r[m] for r in rs if r[m] is not None]) for m in metrics},'committedTransactions':sum(r['transactions'] for r in rs),'queries':sum(r['queries'] for r in rs),'failures':sum(r['failures'] for r in rs),'offeredRequests':sum(r['offeredRequests'] for r in rs),'transactionPooled':describe([v['latencyMs'] for r in raw for v in r['transactions']])}
    baseline=summary['sequential']['B0'];effects={}
    for b in ['B2','B3','B4','B5']:
        r=summary['sequential'][b];effects[b]={'completeRestorationOverheadPct':(r['restorationRunMeans']['completeRestoreMs']['mean']/baseline['restorationRunMeans']['completeRestoreMs']['mean']-1)*100,'restorationAdditionalMs':r['restorationRunMeans']['completeRestoreMs']['mean']-baseline['restorationRunMeans']['completeRestoreMs']['mean'],'transactionMeanOverheadPct':(r['runLevel']['txMeanMs']['mean']/baseline['runLevel']['txMeanMs']['mean']-1)*100,'throughputReductionPct':(1-r['runLevel']['tps']['mean']/baseline['runLevel']['tps']['mean'])*100}
        paired=[]
        for i in range(1,11):
            a=next(x for x in runrows if x['kind']=='sequential' and x['configuration']=='B0' and x['tag']=='r'+str(i));z=next(x for x in runrows if x['kind']=='sequential' and x['configuration']==b and x['tag']=='r'+str(i));paired.append(z['txMeanMs']-a['txMeanMs'])
        effects[b]['pairedBlockTransactionDeltaMs']=independent(paired)
    concurrent_effects={}
    for level in [1,2,4,8]:
        a=summary['concurrent']['B0'][str(level)];b=summary['concurrent']['B5'][str(level)]
        paired=[]
        for i in range(1,4):
            x=next(r for r in runrows if r['kind']=='concurrent' and r['configuration']=='B0' and r['tag']=='c'+str(level)+'r'+str(i));y=next(r for r in runrows if r['kind']=='concurrent' and r['configuration']=='B5' and r['tag']=='c'+str(level)+'r'+str(i));paired.append(y['txMeanMs']-x['txMeanMs'])
        concurrent_effects[str(level)]={'transactionMeanOverheadPct':(b['runLevel']['txMeanMs']['mean']/a['runLevel']['txMeanMs']['mean']-1)*100,'throughputReductionPct':(1-b['runLevel']['tps']['mean']/a['runLevel']['tps']['mean'])*100,'pairedBlockTransactionDeltaMs':independent(paired)}
    summary['effectsWithinNewProtocol']=effects;summary['concurrentB5versusB0']=concurrent_effects
    for b in ['B0','B2','B3','B4','B5']:
        a=json.loads((RUN/'E4_performance'/('admission-'+b+'.json')).read_text());measured=[r for r in a if not r['warmup']];summary['admission'][b]={'validRequests':len(measured),'successes':sum(r['exitCode']==0 for r in measured),'apiRoundtripMs':describe([r['seconds']*1000 for r in measured])}
    handler=[]
    for line in (RUN/'E4_performance/controller-handler.log').read_text().splitlines():
        try:handler.append(json.loads(line[line.index('{'):]))
        except (ValueError,json.JSONDecodeError):pass
    for mode in ['mutate','validate']:summary['admission'][mode+'HandlerMs']=describe([r['handlerMs'] for r in handler if r['mode']==mode and r['allowed'] and r['dryRun']])
    cs=json.loads((RUN/'raw/controller_resource_samples.json').read_text());valid=[r for r in cs if r['exitCode']==0];cpu=[]
    for a,b in zip(valid,valid[1:]):
        dt=b['monotonic']-a['monotonic'];delta=b['cpu'].get('usage_usec',0)-a['cpu'].get('usage_usec',0)
        if dt>0 and delta>=0:cpu.append(delta/1e6/dt)
    summary['controller']={'samples':len(valid),'cpuCoresAcrossSampleIntervals':describe(cpu),'memoryCurrentBytes':describe([r['memoryCurrentBytes'] for r in valid]),'rssBytes':describe([r['processRSSBytes'] for r in valid]),'sampledMemoryPeakBytes':max(r['memoryCurrentBytes'] for r in valid),'kernelPeakBytes':max(r['kernelMemoryPeakBytes'] for r in valid),'samplingIntervalSeconds':5,'costIncludesSmallExecProbeCost':True}
    csvfile('performance_run_level.csv',runrows);agg=[]
    for b,cell in summary['sequential'].items():
        for metric,values in {**cell['runLevel'],**cell['restorationRunMeans']}.items():agg.append({'kind':'sequential','configuration':b,'metric':metric,'independentRuns':10,**{k:json.dumps(v) if isinstance(v,list) else v for k,v in values.items()}})
    for b,levels in summary['concurrent'].items():
        for level,cell in levels.items():
            for metric,values in cell['runLevel'].items():agg.append({'kind':'concurrent','configuration':b,'concurrency':level,'metric':metric,'independentRuns':3,**{k:json.dumps(v) if isinstance(v,list) else v for k,v in values.items()}})
    csvfile('performance_summary.csv',agg);return summary,runrows,allrows
def run():
    e1,rows1,raw1,bound=e1_summary();e2,rows2=e2_summary();e3=e3_summary();e4,runrows,allrows=performance_summary();functional=json.loads((RUN/'functional_regression.json').read_text())
    summary={'runID':RID,'generatedAt':now(),'previousEvaluationPreserved':True,'E1':e1,'E2':e2,'E3':e3,'E4':e4,'E5':{k:v for k,v in functional.items() if k not in ['rawRows','endToEndSteps']},'sampleUnits':{'sequentialIndependentPodJVMRuns':50,'concurrentIndependentPodJVMRuns':24,'primaryMeasuredRestorations':sum(r['restorations'] for r in runrows),'committedMeasuredTransfers':sum(r['transactions'] for r in runrows),'measuredLedgerQueries':sum(r['queries'] for r in runrows),'admissionMeasuredRequests':500,'noRawOutliersRemoved':True},'comparisonWithPrevious':{'previousRestorations':450,'previousTransfers':300,'previousQueries':300,'previousIndependentRuns':15,'directPerformanceImprovementClaimed':False,'reason':'New warm-up/sample protocol, cached policy/key timing, evaluation measurement JVM heap 192 MiB, stage instrumentation and blocked namespaces differ from the original in-service JVM benchmark.'}}
    write('evaluation_summary.json',summary);csvfile('test_case_results.csv',rows1+rows2)
    write('raw/e1_enriched_cases.json',raw1);write('raw/analysis_provenance.json',{'script':str(pathlib.Path(__file__).relative_to(RUN)),'rawOutlierPolicy':'retain all valid measurements; failed attempts retained separately','confidenceIntervals':'Student t intervals on independent run means; paired block differences for B0-versus-protected transaction mean deltas; no IID treatment of per-JVM samples'})
    return summary,runrows,allrows
if __name__=='__main__':run();print('Aggregated actual strengthening observations.')
