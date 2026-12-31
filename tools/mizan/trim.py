# Keep one copy of each kind of event per computer and time slot, so quiet hours and the attack fit in a small file
import gzip,json,re,sys,datetime as dt
from orjson import loads,dumps
D='/data/ELK Logs/ELASTIC-LIVE-20261207/events/logs-%s-mizan.ndjson.gz'
LO,HI='2026-12-06T08:00','2026-12-07T00:20'
st=lambda s: round(dt.datetime.fromisoformat(s.replace('Z','+00:00')).timestamp(),3)
def g(d,p):
    for k in p.split('.'):
        if not isinstance(d,dict): return None
        d=d.get(k)
    return d
num=re.compile(r'\{[0-9A-Fa-f-]{36}\}|[0-9a-f]{12,}|\d+')
def run(n,fn,slot):
    seen={};k=0;raw=0;ips={}
    with gzip.open(D%n,'rb') as f, open(n+'.jsonl','wb') as o:
        for l in f:
            m=re.search(rb'"@timestamp":"([^"]+)"',l); ts=m[1].decode()
            if not LO<=ts<=HI: continue
            raw+=1; d=loads(l)['_source']; e=fn(d)
            if not e: continue
            h=(g(d,'host.hostname') or g(d,'winlog.computer_name') or '?').split('.')[0].lower(); t=st(ts)
            if g(d,'host.ip'): ips.setdefault(h,[i for i in g(d,'host.ip') if ':' not in i])
            key=(h,num.sub('#',json.dumps(e,sort_keys=True))[:600]) if slot else None
            if key and t-seen.get(key,0)<slot and seen.get(key,0)-t<slot: continue
            if key: seen[key]=t
            e.update(t=t,h=h); o.write(dumps(e)+b'\n'); k+=1
    print(n,raw,'in window ->',k,ips,flush=True)
def sysmon(d):
    w=d['winlog'];n=int(w['event_id'])
    if n in (4,5,7,9,16,22,23,26): return
    e={}
    for l in (d.get('message') or '').split('\n')[1:]:
        k,s,v=l.partition(': ')
        if s and k.isalpha() and v.strip() not in('','-') and k not in('ProcessGuid','ParentProcessGuid','LogonGuid','UtcTime','SourceProcessGUID','TargetProcessGUID','TerminalSessionId','FileVersion','SourcePortName','DestinationPortName','CreationUtcTime','SourceProcessGuid','TargetProcessGuid'): e[k]=v.strip()[:1500]
    if n==3 and e.get('Initiated')!='true': return
    if n==10 and 'lsass' not in e.get('TargetImage','').lower(): return
    e['n']=n; return e
Q={4689,5156,5158,5157,4658,4656,4690,5145,4703,4688,4634,4627,4663,4985,4611,5447,4907,4670,5379,4798,4799}
def sec(d):
    w=d['winlog'];n=int(w['event_id'])
    if n in Q: return
    e={k:str(v)[:600] for k,v in (w.get('event_data') or {}).items() if v not in('','-',None) and k not in('SubjectLogonId','TargetLogonId','TargetLinkedLogonId','KeyLength','ElevatedToken','VirtualAccount','SubjectUserSid','LogonGuid','ImpersonationLevel')}
    for k,p in (('IpAddress','source.ip'),('ProcessName','process.executable'),('Outcome','event.outcome'),('ServiceName','service.name')):
        v=g(d,p)
        if v and k not in e: e[k]=str(v)
    if n==4624 and e.get('LogonType') in('0','5','4','7','11','2') : return
    e['n']=n; return e
def ps(d):
    if d['winlog']['event_id']!='4104': return
    s=g(d,'powershell.file.script_block_text') or ''
    if len(s)<12: return
    return dict(n=4104,ScriptBlockText=s[:4000],Path=g(d,'file.path'),User=g(d,'winlog.user.name'))
def ssh(d):
    m=re.search(r'(Accepted|Failed) (\S+) for (?:invalid user )?(\S+) from (\S+) port',d.get('message',''))
    if m: return dict(o=m[1],User=m[3],ip=m[4])
    if 'pam_unix(sshd' in d.get('message','') or 'Invalid user' in d.get('message',''): return dict(m=d['message'][:200])
def iis(d):
    return dict(ip=g(d,'network.forwarded_ip') or g(d,'source.ip'),m=g(d,'http.request.method'),p=(g(d,'url.path') or '')[:300],q=(g(d,'url.query') or '')[:600],s=g(d,'http.response.status_code'),a=g(d,'user_agent.original'))
jobs={'windows.sysmon_operational':(sysmon,1800),'system.security':(sec,600),'windows.powershell_operational':(ps,1800),'system.auth':(ssh,0),'iis.access':(iis,0)}
if __name__=="__main__": n=sys.argv[1]; run(n,*jobs[n])
