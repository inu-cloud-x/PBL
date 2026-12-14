import datetime,hashlib,ipaddress,json,re
from .manifest import Hold,need
from .manifest import canonical as canon
sha=lambda b: hashlib.sha256(b).hexdigest()
SOURCE_PINS = {'attribute': '14a45106e6f6c848e98a23ad0b2c5af114aac80d4b23da3f0f9e54efb7564a9f', 'mixed': '302ae1196cf2722e6cdd89548b107f206dba66fc86fc47559eed466a27f9f013'}

PORTS = (22, 443, 2379, 10250, 3306, 6379)

def integer(x, lo=0, hi=2**63-1): return type(x) is int and lo <= x <= hi

def snapshot_check(s):
    need(s['namespace'] == 'pbl-security', 'original namespace only')
    need(isinstance(s['context'],str) and re.fullmatch(r'[a-zA-Z0-9_.:-]{1,128}',s['context']), 'explicit context')
    need(set(s['pods']) == {'frontend', 'backend', 'db'}, 'three original roles')
    ids, ips = set(), set()
    for role,p in s['pods'].items():
        need(re.fullmatch(r'[a-z0-9][a-z0-9.-]{0,252}', p['name']) is not None, 'Pod name')
        need(isinstance(p['uid'],str) and p['uid'] and p['uid'] not in ids, 'unique Pod UID')
        ip = ipaddress.IPv4Address(p['ip']); need(ip.is_private and not ip.is_loopback and str(ip) not in ips, 'private unique Pod IP')
        ids.add(p['uid']); ips.add(str(ip))
        need(isinstance(p['container'],str) and re.fullmatch(r'[a-z0-9][a-z0-9-]*',p['container']), 'container')
    need(s['pods']['frontend']['container'] == 'frontend', 'original frontend container')
    need(1 <= len(s['node_ips']) <= 8 and len(set(s['node_ips'])) == len(s['node_ips']), 'bounded original nodes')
    for a in s['node_ips']: need(ipaddress.IPv4Address(a).is_private and not ipaddress.IPv4Address(a).is_loopback,'private owned node IP')
    need(integer(s['valid_from_unix_ns']) and integer(s['valid_to_unix_ns']) and s['valid_from_unix_ns'] < s['valid_to_unix_ns'], 'snapshot interval')

    seen = {}
    for a in s['aliases']:
        ipaddress.IPv4Address(a['ip']); need(a['role'] in ('frontend','backend','db','kubernetes','node','dns'), 'alias role')
        need(integer(a['port'],1,65535) and a['protocol'] in ('TCP','UDP'), 'alias port/protocol')
        key=(a['ip'],a['protocol'],a['port']); need(key not in seen or seen[key]==a['role'],'conflicting alias')
        seen[key]=a['role']

    for r,p in s['pods'].items(): need(seen.get((p['ip'],'TCP',80)) == r, 'Pod port80 mapping')
    return s

def strict_json(data):
    def pairs(items):
        out={}
        for k,v in items:
            need(k not in out,'duplicate JSON key');out[k]=v
        return out
    return json.loads(data,object_pairs_hook=pairs,parse_constant=lambda x: (_ for _ in ()).throw(Hold('nonfinite JSON')))

def timestamp(x):
    need(isinstance(x,str),'event timestamp')
    m=re.fullmatch(r'(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?Z',x)
    need(m is not None,'UTC RFC3339 nanoseconds required')
    dt=datetime.datetime.strptime(m[1],'%Y-%m-%dT%H:%M:%S').replace(tzinfo=datetime.timezone.utc)
    return int(dt.timestamp())*10**9+int((m[2] or '').ljust(9,'0'))

def inventory_role(ip,proto,port,s):
    found={x['role'] for x in s['aliases'] if (x['ip'],x['protocol'],x['port'])==(ip,proto,port)}
    need(len(found)==1,'destination mapping missing/ambiguous')
    return next(iter(found))

def source_role(endpoint,ip,s):
    roles=[r for r,p in s['pods'].items() if p['ip']==ip and p['name']==endpoint.get('pod_name') and endpoint.get('namespace')==s['namespace']]
    need(len(roles)==1,'source incarnation mapping unavailable')
    return roles[0]

def flow_behavior(envelope,s):
    f=envelope.get('flow');need(type(f) is dict,'non-flow/loss/parse barrier')
    t=timestamp(f.get('time',envelope.get('time')))
    if 'time' in f and 'time' in envelope: need(timestamp(envelope['time'])==t,'envelope event time conflict')
    need(s['valid_from_unix_ns']<=t<s['valid_to_unix_ns'],'outside frozen identity lifetime')
    need(f.get('traffic_direction') in ('INGRESS','EGRESS'),'direction missing')
    ip=f['IP']; src=ipaddress.IPv4Address(ip['source']); dst=ipaddress.IPv4Address(ip['destination'])
    l4=f['l4']; kinds=[k for k in ('TCP','UDP') if k in l4];need(len(kinds)==1,'unsupported/ambiguous transport')
    proto=kinds[0]; transport=l4[proto]; sp=transport['source_port'];dp=transport['destination_port']
    need(integer(sp,1,65535) and integer(dp,1,65535),'port scalar type/range')
    reply=f.get('is_reply',f.get('reply'))
    if 'is_reply' in f and 'reply' in f: need(type(f['reply']) is bool and f['reply']==f['is_reply'],'reply conflict')

    flags=transport.get('flags',{})
    if reply is None:
        need(proto=='TCP' and flags.get('SYN') is True and flags.get('ACK',False) is False,'reply direction unavailable')
        reply=False
    need(type(reply) is bool,'reply type')
    if reply:
        src,dst=dst,src;sp,dp=dp,sp;endpoint=f['destination']
    else:endpoint=f['source']
    role=source_role(endpoint,str(src),s)
    target=inventory_role(str(dst),proto,dp,s)

    y=0;behavior='observed_non_target_behavior'
    if proto=='TCP':
        if (role,target,dp) in (('frontend','backend',80),('backend','db',80)):
            behavior='allowed_original_service_path'
        elif role=='frontend' and dp==80 and target in ('frontend','db','kubernetes'):
            y=1;behavior='prescribed_non_normal_target_access'
        elif role=='frontend' and dp in PORTS and target in ('backend','db','node'):
            y=1;behavior='prescribed_non_normal_port_access'
    elif proto=='UDP' and target=='dns' and dp==53:behavior='original_dns'
    return {'event_unix_ns':t,'y_event':y,'event_behavior':behavior,'actor_role':role,
            'target_role':target,'target_ip':str(dst),'target_port':dp,'protocol':proto,
            'response_observation':reply}

def candidate_tasks(row,ledger,s):
    candidates=[]; err=s['clock_error_ns'];need(integer(err,0,5_000_000_000),'measured clock error bound required')
    for rec in ledger:
        if rec.get('event')!='command_end':continue
        need(rec.get('run_id')==row['run_id'],'cross-run ledger record')
        c=rec['command'];lo=rec['lo'];hi=rec['hi']
        need(all(integer(x) for x in (lo['wall_ns'],hi['wall_ns'],lo['mono_ns'],hi['mono_ns'])),'command clock type')
        need(lo['wall_ns']<=hi['wall_ns'] and lo['mono_ns']<=hi['mono_ns'],'command reversed bracket')
        need(rec['class'] in ('NORMAL','A1','A2','A3'),'class')
        p=s['pods'][c['role']];need(rec['pod_uid']==p['uid'] and rec['pod_ip']==p['ip'],'command identity conflict')
        if c['role']!=row['actor_role'] or c['port']!=row['target_port']:continue

        target=c['target'];target_role={'backend':'backend','db':'db','frontend':'frontend','kubernetes.default.svc':'kubernetes'}.get(target)
        if target_role is None:
            if target!=row['target_ip']: continue
        elif target_role!=row['target_role']:continue
        if lo['wall_ns']-err<=row['event_unix_ns']<=hi['wall_ns']+err:
            candidates.append((rec['task_id'],rec['class']))
    return sorted(set(candidates))

def label(raw_bytes,ledger,s,run_id,split):
    snapshot_check(s);need(split in ('train','val','sealed_test','preparation'),'split')
    if split=='preparation':need(run_id=='preparation-01','preparation separate from corpus')
    else:
        need(re.fullmatch(r'run-\d\d',run_id) is not None,'run id')
        index=int(run_id[-2:]);need(1<=index<=20,'run bound')
        need(split==('train' if index<=14 else ('val' if index<=18 else 'sealed_test')),'14/4/2 split')
    starts=[x for x in ledger if x.get('event')=='run_start' and x.get('run_id')==run_id]
    ends=[x for x in ledger if x.get('event')=='run_end' and x.get('run_id')==run_id]
    bounds=None
    if len(starts)==len(ends)==1:
        a,b=starts[0]['clock'],ends[0]['clock']
        need(all(integer(x) for x in (a['wall_ns'],b['wall_ns'],a['mono_ns'],b['mono_ns'])),'run clock types')
        need(a['wall_ns']<b['wall_ns'] and a['mono_ns']<b['mono_ns'],'run chronology')
        bounds=(a['wall_ns'],b['wall_ns'])
    provenance={'raw_file_sha256':sha(raw_bytes),'snapshot_sha256':sha(canon(s)),'ledger_sha256':sha(canon(ledger))}
    rows=[]
    for i,line in enumerate(raw_bytes.splitlines(keepends=True),1):
        r={'schema':'pbl.behavior-row.v1','run_id':run_id,'split':split,'raw_index':i,'raw_sha256':sha(line),
           'event_unix_ns':None,'y_event':None,'score_exclusion':None,'event_behavior':None,
           'candidate_task_ids':[],'verified_origin_type':'UNKNOWN','abnormal_subtype':'UNKNOWN',
           'exact_attempt_match':False,'runtime_admission':False,'run_interval_verified':bounds is not None,'provenance':provenance}
        try:
            envelope=strict_json(line);need(type(envelope) is dict,'envelope object')
            f=envelope.get('flow')
            if type(f) is dict:
                r['event_unix_ns']=timestamp(f.get('time',envelope.get('time')))
                if 'time' in f and 'time' in envelope:need(timestamp(f['time'])==timestamp(envelope['time']),'envelope event time conflict')
            r.update(flow_behavior(envelope,s))
            need(bounds is not None,'actual run start/end evidence missing')
            need(bounds[0]<=r['event_unix_ns']<bounds[1],'outside actual run interval')
        except (Hold,KeyError,ValueError,TypeError,OverflowError) as e:
            r['y_event']=None;r['score_exclusion']=str(e)
            if str(e)=='envelope event time conflict':r['event_unix_ns']=None
            rows.append(r);continue
        try:
            candidates=candidate_tasks(r,ledger,s)
            r['candidate_task_ids']=sorted({x[0] for x in candidates})
            types={x[1] for x in candidates}

            r['candidate_origin_types']=sorted(types)
            r['abnormal_subtype']='NOT_APPLICABLE' if r['y_event']==0 else 'UNKNOWN'
        except (Hold,KeyError,ValueError,TypeError) as e:
            r['attribution_exclusion']=str(e)
            r['abnormal_subtype']='NOT_APPLICABLE' if r['y_event']==0 else 'UNKNOWN'
        rows.append(r)
    return rows
