"""Generate only data-backed figures; abort if any required measurement is absent."""
import csv,datetime,json,pathlib,statistics,sys
ROOT=pathlib.Path(__file__).resolve().parents[1];RAW=ROOT/'evaluation/raw';OUT=ROOT/'evaluation/figures';OUT.mkdir(exist_ok=True)
def read(name):return json.loads((RAW/(name+'.json')).read_text())
def stats(values):
    v=sorted(float(x) for x in values)
    def q(p):
        i=(len(v)-1)*p;lo=int(i);hi=min(lo+1,len(v)-1);return v[lo]+(v[hi]-v[lo])*(i-lo)
    return {'n':len(v),'mean':statistics.mean(v),'median':statistics.median(v),'sd':statistics.stdev(v) if len(v)>1 else 0,'p50':q(.5),'p95':q(.95),'p99':q(.99),'min':v[0],'max':v[-1]}
def make_summary():
    result={'recordedAt':datetime.datetime.now(datetime.timezone.utc).isoformat(),'E1':{},'E2':{},'E3':{},'E4':{}}
    for b in ['B0','B1','B2']:
        x=read('e1-'+b);normal=[r for r in x['rows'] if r['input'].startswith('channel-')];fixture=next(r for r in x['rows'] if r['input']=='benign-fixture')
        result['E1'][b]={'normalSuccess':sum(r['outcome']=='RESTORED' for r in normal),'normalCount':len(normal),'unauthorizedFilterRejects':int(fixture['filter']['rejects']>0),'unauthorizedCount':1,'fixtureException':fixture['exception'],'normalFilterCalls':[r['filter']['calls'] for r in normal]}
    e2=read('e2')
    for b in ['B0','B2','B3','B4']:
        rows=[r for r in e2 if r['configuration']==b];neg=[r for r in rows if r['test']!='approved-a'];wrong=next(r for r in rows if r['test']=='wrong-channel-b')
        result['E2'][b]={'authorizedSuccess':sum(r['outcome']=='RESTORED' for r in rows if r['test']=='approved-a'),'authorizedCount':1,'unauthorizedRestored':sum(r['outcome']=='RESTORED' for r in neg),'unauthorizedCount':len(neg),'wrongChannelOutcome':wrong['outcome'],'wrongChannelActual':wrong.get('channel'),'wrongChannelLedger':wrong.get('ledger')}
    for p in RAW.glob('coverage-*.json'):
        x=json.loads(p.read_text());result['E3'][x['configuration']+'-'+x['scenario']]={k:v for k,v in x.items() if k!='rows'}
    startup=[json.loads(p.read_text()) for p in RAW.glob('startup-*.json')]
    rows=[]
    for b in ['B0','B2','B3','B4','B5']:
        runs=[read(f'benchmark-{b}-{i}') for i in range(1,4)]
        assert all(x['txCount']==20 for x in runs)
        # Reconstruct the measured Pod Ready duration from saved Kubernetes timestamps
        # when an early run predates the extra convenience field.
        for run in runs:
            if 'podReadyMs' not in run['startup']:
                match=next(s for s in startup if s['configuration']==b and s['runtime']['startupMs']==run['startup']['startupMs'])
                p=match['pod'];ready=next(c['lastTransitionTime'] for c in p['status']['conditions'] if c['type']=='Ready' and c['status']=='True');parse=lambda d:datetime.datetime.fromisoformat(d.replace('Z','+00:00'))
                run['startup']['podReadyMs']=(parse(ready)-parse(p['metadata']['creationTimestamp'])).total_seconds()*1000
        metrics={name:stats([v for r in runs for v in r[name]]) for name in ['restoreMs','signatureOnlyMs','manifestVerifyMs','filterCallbackMs','txMs','queryMs']}
        metrics.update({name:stats([r[name] for r in runs]) for name in ['tps','cpuCores','heapUsedBytes']})
        metrics['containerMemoryBytes']=stats([int(r['cgroupMemoryCurrent']) for r in runs]);metrics['podReadyMs']=stats([r['startup']['podReadyMs'] for r in runs]);metrics['applicationStartupMs']=stats([r['startup']['startupMs'] for r in runs]);metrics['deploymentWallSeconds']=stats([r['startup']['requestToRolloutSeconds'] for r in runs]);metrics['repeats']=3;metrics['committedMeasuredTransactions']=60
        result['E4'][b]=metrics
        for metric,s in metrics.items():
            if isinstance(s,dict):rows.append({'configuration':b,'metric':metric,**s})
    base=result['E4']['B0']
    for b,m in result['E4'].items():m['overheadPct']={name:(m[name]['mean']-base[name]['mean'])/base[name]['mean']*100 for name in ['restoreMs','podReadyMs','txMs','cpuCores','containerMemoryBytes']};m['throughputReductionPct']=(base['tps']['mean']-m['tps']['mean'])/base['tps']['mean']*100
    result['admission']={'baselineApiMs':stats(read('admission-baseline-latency')['apiRoundtripMs']),'protectedApiMs':stats(read('admission-latency')['apiRoundtripMs'])}
    handler=[]
    log=ROOT/'results/controller-admission.log'
    if log.exists():
        for line in log.read_text().splitlines():
            if '{' in line:
                try:handler.append(json.loads(line[line.index('{'):]))
                except json.JSONDecodeError:pass
    for mode in ['mutate','validate']:
        values=[r['handlerMs'] for r in handler if r['mode']==mode and r['allowed'] and r['dryRun']]
        if values:result['admission'][mode+'HandlerMs']=stats(values)
    (ROOT/'results/evaluation_summary.json').write_text(json.dumps(result,indent=2))
    with (OUT/'performance_summary.csv').open('w') as f:
        writer=csv.DictWriter(f,fieldnames=list(rows[0]));writer.writeheader();writer.writerows(rows)
    return result
def figures(s):
    import matplotlib;matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    plt.rcParams.update({'font.size':10,'axes.spines.top':False,'axes.spines.right':False,'figure.dpi':160})
    def finish(fig,name):
        fig.tight_layout();fig.savefig(OUT/(name+'.png'));fig.savefig(OUT/(name+'.svg'));plt.close(fig)
    fig,ax=plt.subplots(figsize=(7,4));bs=['B0','B1','B2'];x=list(range(3));ax.bar([i-.18 for i in x],[s['E1'][b]['unauthorizedFilterRejects']*100 for b in bs],width=.36,label='Fixture rejected by native filter (n=1)');ax.bar([i+.18 for i in x],[s['E1'][b]['normalSuccess']/s['E1'][b]['normalCount']*100 for b in bs],width=.36,label='Normal channel restoration (n=2)');ax.set(xticks=x,xticklabels=bs,ylabel='Observed rate (%)',ylim=(0,115),title='E1: Benign object policy enforcement');ax.legend(fontsize=8);finish(fig,'E1_deserialization')
    fig,ax=plt.subplots(figsize=(7,4));bs=['B0','B2','B3','B4'];ax.bar(bs,[s['E2'][b]['unauthorizedRestored']/s['E2'][b]['unauthorizedCount']*100 for b in bs],color=['#c45555','#c45555','#39807b','#39807b']);ax.set(ylabel='Negative cases restored (%)',ylim=(0,110),title='E2: Nine explicit negative cases per configuration');finish(fig,'E2_integrity')
    fig,ax=plt.subplots(figsize=(8,4));scenarios=['initial','recreation','scale-out','rolling-update','omitted-startup-configuration'];labels=['Initial','Recreate','Scale to 2','Roll update','Omitted config'];
    for b,color in [('B4','#bf694b'),('B5','#357f86')]:
        values=[]
        for name in scenarios:
            key=b+'-'+('automatic-repair' if b=='B5' and name=='omitted-startup-configuration' else name);values.append(s['E3'][key]['coverage']*100)
        ax.plot(labels,values,'o-',label=b,color=color)
    ax.set(ylabel='Runtime-confirmed coverage (%)',ylim=(0,110),title='E3: Coverage among running, non-terminating target Pods');ax.legend();finish(fig,'E3_lifecycle')
    bs=['B0','B2','B3','B4','B5']
    distributions=[[v for i in range(1,4) for v in read(f'benchmark-{b}-{i}')['restoreMs']] for b in bs]
    fig,ax=plt.subplots(figsize=(8,4));box=ax.boxplot(distributions,tick_labels=bs,showmeans=True,patch_artist=True,flierprops={'markersize':3,'alpha':.6});
    for patch in box['boxes']:patch.set_facecolor('#94c5c3')
    ax.set(ylabel='Restoration API path (ms)',title='E4: 90 restores/config; box=IQR, line=median, triangle=mean',ylim=(0,None));finish(fig,'E4_restoration')
    with (OUT/'restoration_samples.csv').open('w') as f:
        writer=csv.writer(f);writer.writerow(['configuration','sample','latencyMs'])
        for b,values in zip(bs,distributions):writer.writerows((b,i,v) for i,v in enumerate(values,1))
    fig,ax=plt.subplots(figsize=(7,4));ax.bar(bs,[s['E4'][b]['podReadyMs']['mean']/1000 for b in bs],yerr=[s['E4'][b]['podReadyMs']['sd']/1000 for b in bs],capsize=3,color='#647da6');ax.set(ylabel='Pod creation to Ready (seconds)',title='E5: Three fresh Pods per configuration; error bars = SD');finish(fig,'E5_startup')
    fig,(a,bax)=plt.subplots(1,2,figsize=(10,4));
    for q,marker in [('p50','o'),('p95','s'),('p99','^')]:a.plot(bs,[s['E4'][b]['txMs'][q] for b in bs],marker+'-',label=q)
    a.set(ylabel='Submit to valid commit (ms)',title='60 measured transfers/config');a.legend();bax.bar(bs,[s['E4'][b]['tps']['mean'] for b in bs],yerr=[s['E4'][b]['tps']['sd'] for b in bs],capsize=3,color='#39807b');bax.set(ylabel='Committed transfers/s',title='Sequential transfer + query workload');finish(fig,'E6_transactions')
    fig,(a,bax)=plt.subplots(1,2,figsize=(10,4));a.bar(bs,[s['E4'][b]['cpuCores']['mean'] for b in bs],yerr=[s['E4'][b]['cpuCores']['sd'] for b in bs],capsize=3);a.set(ylabel='Mean CPU cores during transaction workload');bax.bar(bs,[s['E4'][b]['containerMemoryBytes']['mean']/1048576 for b in bs],yerr=[s['E4'][b]['containerMemoryBytes']['sd']/1048576 for b in bs],capsize=3,color='#a57a55');bax.set(ylabel='End-of-workload container memory (MiB)');fig.suptitle('E7: Measured process CPU and cgroup memory; error bars = SD');finish(fig,'E7_resources')
if __name__=='__main__':figures(make_summary())
