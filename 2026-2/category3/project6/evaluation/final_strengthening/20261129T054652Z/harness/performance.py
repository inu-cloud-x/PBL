import random,threading
from common import *
samples=[];stop=threading.Event()
def controller_sample():
    while not stop.is_set():
        start=time.monotonic()
        p=k('-n','channelguard-system','exec','deployment/channelguard-webhook','-c','webhook','--','cat','/sys/fs/cgroup/cpu.stat','/sys/fs/cgroup/memory.current','/sys/fs/cgroup/memory.peak','/proc/1/status',check=False,timeout=20)
        row={'at':now(),'monotonic':time.monotonic(),'probeSeconds':time.monotonic()-start,'exitCode':p.returncode,'raw':p.stdout,'stderr':p.stderr}
        if p.returncode==0:
            cpu={};numbers=[];rss=None;hwm=None
            for line in p.stdout.splitlines():
                fields=line.split()
                if len(fields)==2 and fields[0] in ['usage_usec','user_usec','system_usec','nr_periods','nr_throttled','throttled_usec']:cpu[fields[0]]=int(fields[1])
                elif len(fields)==1 and fields[0].isdigit():numbers.append(int(fields[0]))
                elif fields and fields[0]=='VmRSS:':rss=int(fields[1])*1024
                elif fields and fields[0]=='VmHWM:':hwm=int(fields[1])*1024
            row.update(cpu=cpu,memoryCurrentBytes=numbers[0] if numbers else None,kernelMemoryPeakBytes=numbers[1] if len(numbers)>1 else None,processRSSBytes=rss,processHighWaterBytes=hwm)
        samples.append(row);stop.wait(5)
def budget():
    state=resource_state()
    if state['memAvailableKiB']<3*1024*1024 or state['diskAvailableBytes']<4*1024**3:raise RuntimeError('Resource safety budget: '+json.dumps(state))
    return state
def create(config,name):
    ns='channelguard-client' if config=='B5' else 'channelguard-manual';request=pod_spec(config,name);write('manifests/E4/'+name+'.json',request);before=budget();t=time.monotonic();response=k('create','-f','-','-o','json',input=json.dumps(request));admission=time.monotonic()-t;created=json.loads(response.stdout)
    ready(ns,name);state=obj('-n',ns,'get','pod',name);runtime=curl(ns,name,'ready');assert runtime['d1']==d1(config) and runtime['d2']==d2(config),(config,runtime)
    if d1(config):assert runtime['filterCalls']>0
    initialLog=k('-n',ns,'logs',name,'-c','client').stdout;initLog=k('-n',ns,'logs',name,'-c','verified-bundle').stdout
    assert 'OK' in initLog
    ready_at=next(c['lastTransitionTime'] for c in state['status']['conditions'] if c['type']=='Ready' and c['status']=='True');parse=lambda x:datetime.datetime.fromisoformat(x.replace('Z','+00:00'))
    metadata={'request':request,'admittedPod':created,'readyPod':state,'runtime':runtime,'applicationStartupLog':initialLog,'bundleVerificationLog':initLog,'apiCreateSeconds':admission,'requestToReadySeconds':time.monotonic()-t,'podReadyMs':(parse(ready_at)-parse(created['metadata']['creationTimestamp'])).total_seconds()*1000,'hostBefore':before,'namespace':ns,'podUID':state['metadata']['uid'],'node':state['spec']['nodeName'],'measurementProcedure':'fresh Pod and separate fresh measurement JVM; same idle service JVM in each configuration','datasetNamespaceDifference':'manual versus protected namespace requires equivalent signed namespace contexts; artifact bytes and key are identical'}
    return ns,metadata
def d1(b):return b in ['B2','B4','B5']
def d2(b):return b in ['B3','B4','B5']
def trial(config,tag,concurrency=1,micro=True):
    name='se-'+config.lower()+'-'+tag.lower();ns=None;started=now()
    try:
        ns,meta=create(config,name);upload(ns,name);invoke(ns,name,'performance',config,tag,str(concurrency),str(micro).lower(),timeout=600)
        target='E4_performance/sequential' if micro else 'E4_performance/concurrent'
        fetch(ns,name,'outputs/performance-'+config+'-'+tag+'.json',target+'/'+name)
        path=RUN/target/name/'outputs'/('performance-'+config+'-'+tag+'.json');row=json.loads(path.read_text());row['pod']=meta;row['hostAfter']=resource_state();row['startedAt']=started;row['finishedAt']=now()
        write(str(path.relative_to(RUN)),row)
        assert row['committedTransactions']==50 and row['measuredQueries']==50 and not row['failures'],str(path)
        assert all(q['expectedOwnerAgreement'] for q in row['queries']),str(path)
        if micro:assert len(row['restorations'])==50 and len(row['warmupRestorations'])==10
        print(json.dumps({'configuration':config,'tag':tag,'podUID':meta['podUID'],'concurrency':concurrency,'commits':50,'tps':row['committedTPS']}),flush=True)
    except Exception as e:
        write('E4_performance/failed-attempts/'+name+'.json',{'configuration':config,'tag':tag,'concurrency':concurrency,'startedAt':started,'error':str(e)});raise
    finally:
        if ns:
            last=k('-n',ns,'logs',name,'-c','client',check=False).stdout;(RUN/'E4_performance'/('service-log-'+name+'.log')).write_text(last)
            remove(ns,name)
def admission():
    for config in ['B0','B2','B3','B4','B5']:
        rows=[]
        for i in range(110):
            request=pod_spec(config,'sa-perf-'+config.lower());start=time.monotonic();p=k('create','-f','-','--dry-run=server','-o','json',input=json.dumps(request),check=False)
            rows.append({'configuration':config,'request':i,'warmup':i<10,'seconds':time.monotonic()-start,'exitCode':p.returncode,'responseUID':json.loads(p.stdout).get('metadata',{}).get('uid') if p.returncode==0 else None,'error':p.stderr})
            assert p.returncode==0
        write('E4_performance/admission-'+config+'.json',rows)
        print('Admission measurements',config,100,flush=True)
def run():
    pod=pod_for('channelguard-fabric','runner');upload('channelguard-fabric',pod);invoke('channelguard-fabric',pod,'boundary-confirmation');fetch('channelguard-fabric',pod,'outputs/boundary-confirmation.json','E1_deserialization')
    phase(11,'PARTIAL',startedAt=now());manual_setup();thread=threading.Thread(target=controller_sample,daemon=True);thread.start()
    try:
        plan=[]
        for repeat in range(1,11):
            order=['B0','B2','B3','B4','B5'];random.Random(41586+repeat).shuffle(order)
            for config in order:plan.append({'configuration':config,'tag':'r'+str(repeat),'concurrency':1,'micro':True,'block':repeat})
        for repeat in range(1,4):
            combinations=[(b,c) for b in ['B0','B5'] for c in [1,2,4,8]];random.Random(91586+repeat).shuffle(combinations)
            for config,level in combinations:plan.append({'configuration':config,'tag':'c'+str(level)+'r'+str(repeat),'concurrency':level,'micro':False,'block':repeat})
        write('E4_performance/execution_plan.json',plan)
        for index,item in enumerate(plan):
            if index==0 or item['block']!=plan[index-1]['block'] or item['micro']!=plan[index-1]['micro']:
                write('preflight/workloads-before-'+('sequential' if item['micro'] else 'concurrent')+'-block-'+str(item['block'])+'.json',obj('get','pods','-A'))
            trial(item['configuration'],item['tag'],item['concurrency'],item['micro'])
        admission()
    finally:
        stop.set();thread.join(20);write('raw/controller_resource_samples.json',samples)
        log=k('-n','channelguard-system','logs','deployment/channelguard-webhook','-c','webhook',check=False).stdout;(RUN/'E4_performance/controller-handler.log').write_text(log)
    phase(11,'PASS',sequentialIndependentRuns=50,concurrentIndependentRuns=24,measuredSequentialRestorations=2500,measuredSequentialTransfers=2500,measuredSequentialQueries=2500,measuredConcurrentTransfers=1200,admissionMeasurements=500)
if __name__=='__main__':run()
