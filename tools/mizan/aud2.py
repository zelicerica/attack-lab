import gzip,re,collections,datetime as dt,json
from orjson import loads,dumps
D='/data/ELK Logs/ELASTIC-LIVE-20261207/events/logs-auditd.log-mizan.ndjson.gz'
LO,HI='2026-12-04T00:00','2026-12-08T00:00'
st=lambda s: round(dt.datetime.fromisoformat(s.replace('Z','+00:00')).timestamp(),3)
def g(d,p):
    for k in p.split('.'):
        if not isinstance(d,dict): return None
        d=d.get(k)
    return d
G=collections.defaultdict(dict);kinds=collections.Counter()
with gzip.open(D,'rb') as f:
    for l in f:
        ts=re.search(rb'"@timestamp":"([^"]+)"',l)[1].decode()
        if not LO<=ts<=HI: continue
        d=loads(l)['_source'];a=g(d,'auditd.log') or {};r=a.get('record_type');kinds[r]+=1;x=G[(g(d,'host.hostname'),a.get('sequence'))];x.setdefault('t',st(ts))
        if r=='SYSCALL': x['c']=a.get('SYSCALL');x['ok']=a.get('success');x['exe']=g(d,'process.executable');x['pid']=g(d,'process.pid');x['pp']=g(d,'process.parent.pid');x['u']=a.get('UID') or a.get('uid');x['au']=a.get('AUID') or a.get('auid');x['ses']=a.get('ses');x['f']=a.get('a2');x['key']=a.get('key')
        elif r=='EXECVE': x['args']=[str(v)[:1500] for v in (g(d,'process.args') or [])[:40]]
        elif r=='CWD': x['cwd']=g(d,'process.working_directory') or a.get('cwd')
        elif r=='PATH': x.setdefault('path',[]).append((a.get('name'),a.get('nametype')))
        elif r=='SOCKADDR': x['sa']=[g(d,'destination.ip') or g(d,'network.direction') or a.get('saddr'),g(d,'destination.port')]
print(kinds.most_common(20),len(G),flush=True)
vol=re.compile(r'\{?[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f-]{20,}\}?|0x[0-9a-f]+|\b[0-9a-f]{12,}\b|\d{5,}');P=collections.defaultdict(dict);seen={};n=collections.Counter();calls=collections.Counter()
with open('auditd.keep','wb') as o:
    for (h,q),x in sorted(G.items(),key=lambda kv:(kv[1]['t'],kv[0][1] or 0)):
        c=x.get('c');calls[c]+=1
        if c in('execve','execveat') and x.get('ok') is not False:
            p=P[h].get(x.get('pp'));old=P[h].get(x.get('pid'));ch=((p[2]+[(p[0]+' '+p[1])[:160]]) if p else (old[2]+[(old[0]+' '+old[1])[:160]]) if old else [])[-6:]
            cmd=' '.join(x.get('args') or [x.get('exe') or '']);P[h][x.get('pid')]=(x.get('exe') or '',cmd,ch)
            e=dict(k='p',i=x.get('exe'),c=cmd[:3000],pi=p[0] if p else '',pc=p[1][:300] if p else '',an=ch[::-1],u=x.get('u'),au=x.get('au'),ses=x.get('ses'),cwd=x.get('cwd'),pid=x.get('pid'),pp=x.get('pp'))
            key=(h,vol.sub('#',(x.get('exe') or '')+cmd),x.get('u'),x.get('au'))
        elif x.get('path') and x.get('ok') is not False and any(t in('CREATE','DELETE') for _,t in x['path']):
            e=dict(k='f',i=x.get('exe'),u=x.get('u'),au=x.get('au'),ses=x.get('ses'),c=c,key=x.get('key'),paths=[z for z in x['path'] if z[1] in('CREATE','DELETE')]);key=(h,vol.sub('#',str(e['paths'])+str(e['i'])))
        else: continue
        if x['t']-seen.get(key,0)<3600: continue
        seen[key]=x['t'];e.update(t=x['t'],h=h);o.write(dumps(e)+b'\n');n[(h,e['k'])]+=1
print(n,calls.most_common(12))
