# Leave out only exact repeats (same computer, same words; process numbers and ids do not count) within an hour. Names, addresses and short numbers stay different.
import gzip,json,re,sys
from orjson import loads,dumps
from trim import g,st,D
vol=re.compile(r'\{?[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f-]{20,}\}?|0x[0-9a-f]+|\b[0-9a-f]{12,}\b|\d{5,}')
NOKEY={'ProcessId','ParentProcessId','SourceProcessId','TargetProcessId','SourceThreadId','SourcePort','IpPort','LogonId','SubjectLogonId','TargetLogonId','HandleId','TransactionId','CallTrace','NewThreadId','StartAddress','NewProcessId','Hashes'}
DROP={'ProcessGuid','ParentProcessGuid','LogonGuid','UtcTime','SourceProcessGUID','TargetProcessGUID','SourceProcessGuid','TargetProcessGuid','TerminalSessionId','FileVersion','SourcePortName','DestinationPortName','CreationUtcTime','RuleName'}
def sysmon(d):
    n=int(d['winlog']['event_id'])
    if n in (4,5,16): return
    e={}
    for l in (d.get('message') or '').split('\n')[1:]:
        k,s,v=l.partition(': ')
        if s and k.isalpha() and v.strip() not in('','-') and k not in DROP: e.setdefault(k,v.strip()[:3000])
    e['n']=n; return e,3600
Q={4689,5156,5158,5157,5152,4658,4690,4703,4688,4634,4627,4985,4611,5447,4670,5379}
def sec(d):
    n=int(d['winlog']['event_id'])
    if n in Q: return
    e={k:str(v)[:1500] for k,v in (d['winlog'].get('event_data') or {}).items() if v not in('','-',None) and k not in('TargetLinkedLogonId','KeyLength','ElevatedToken','VirtualAccount','LogonGuid','ImpersonationLevel')}
    for k,p in (('IpAddress','source.ip'),('ProcessName','process.executable'),('Outcome','event.outcome'),('ServiceName','service.name')):
        v=g(d,p)
        if v and k not in e: e[k]=str(v)
    if n==4624 and e.get('LogonType') in('0','5','Service'): return
    e['n']=n; return e,(0 if n in(4625,4771,4776,4740) else 3600)
def ps(d):
    if d['winlog']['event_id']!='4104': return
    s=g(d,'powershell.file.script_block_text') or ''
    if len(s)<12: return
    return dict(n=4104,ScriptBlockText=s[:16000],Path=g(d,'file.path'),User=g(d,'winlog.user.name')),14400
def iis(d): return dict(ip=g(d,'network.forwarded_ip') or g(d,'source.ip'),m=g(d,'http.request.method'),p=(g(d,'url.path') or '')[:600],q=(g(d,'url.query') or '')[:2000],s=g(d,'http.response.status_code'),a=g(d,'user_agent.original')),0
F={'windows.sysmon_operational':sysmon,'system.security':sec,'windows.powershell_operational':ps,'iis.access':iis}
import collections
n=sys.argv[1];seen={};k=raw=0;c=collections.Counter();out=[]
for l in gzip.open(D%n,'rb'):
    raw+=1;d=loads(l)['_source'];r=F[n](d)
    if not r: continue
    e,slot=r;h=(g(d,'host.hostname') or g(d,'winlog.computer_name') or '?').split('.')[0].lower();t=st(d['@timestamp'])
    if slot:
        key=hash((h,)+tuple(sorted((a,vol.sub('#',str(b))) for a,b in e.items() if a not in NOKEY)))
        if abs(t-seen.get(key,-1e18))<slot: continue
        seen[key]=t
    c[e.get('n')]+=1;k+=1;out.append(dumps(dict(e,t=t,h=h)))
out.sort(key=lambda b: loads(b)['t'])
open(n+'.keep','wb').write(b'\n'.join(out)+b'\n')
print(n,raw,'->',k,c.most_common(25),flush=True)
