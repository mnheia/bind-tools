#!/usr/bin/env bash
set -Eeuo pipefail
umask 027
LOG="${LOG:-/var/log/dns_block_list.log}"
if [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
    :
else
    if [[ -t 1 || " $* " == *" --dry-run "* ]]; then
        exec > >(tee -a "$LOG") 2>&1
    else
        exec >>"$LOG" 2>&1
    fi
    echo "===== $(date -Is) DNS block list update ====="
fi
exec python3 - "$@" <<'DNS_BLOCK_LIST_PYTHON'
#!/usr/bin/env python3
"""BIND DNS blocklist updater, compatible with the original shell entrypoint."""
import argparse
import concurrent.futures
import fcntl
import grp
import ipaddress
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import build_opener, HTTPRedirectHandler, Request

# Select the blocking mode: legacy or rpz.
# RPZ requires the generated configuration to be included
# inside the specified recursive BIND view.

BLOCK_MODE = 'legacy'
RPZ_VIEW = ''
RPZ_NAME = 'rpz.dbl.invalid'
RPZ_MARKER = b'// dns-block-list mode=rpz\n'

SOURCES = [
    ('someonewhocares','https://someonewhocares.org/hosts/zero/hosts','hosts',100),
    ('adaway','https://adaway.org/hosts.txt','hosts',100),
    ('pgl-yoyo','https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&showintro=0&mimetype=plaintext','hosts',100),
    ('urlhaus','https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts-online.txt','hosts',1),
    ('si-cert','https://www.cert.si/misp/rpz/last.txt','domains',1),
    ('cert-polska','https://hole.cert.pl/domains/v2/domains.txt','domains',100),
]
MAX_BYTES = 32 * 1024 * 1024
LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z')
ID = re.compile(r'[a-z0-9][a-z0-9-]{0,63}\Z')
ZONE = re.compile(rb'^\s*zone\s+"([a-z0-9.-]+)"\s*\{', re.M | re.I)
RESERVED = {'localhost','local','invalid','test','example','internal','onion','arpa'}


def domain(value):
    try:
        value = value.strip().removesuffix('.').lower().encode('idna').decode('ascii')
        ipaddress.ip_address(value)
        return None
    except UnicodeError:
        return None
    except ValueError:
        pass
    parts = value.split('.')
    if len(value)>253 or len(parts)<2 or parts[-1].isdigit() or parts[-1] in RESERVED or not all(LABEL.fullmatch(p) for p in parts):
        return None
    return value


def parse(raw, fmt):
    if len(raw)>MAX_BYTES: raise ValueError('response exceeds size limit')
    if fmt not in {'hosts','domains'}: raise ValueError('unsupported format')
    result=set(); invalid=total=0
    for line in raw.decode('utf-8-sig').splitlines():
        fields=line.split('#',1)[0].split()
        if not fields: continue
        if fmt=='hosts':
            if fields[0] not in {'0.0.0.0','127.0.0.1','::','::1'}:
                # Standard hosts headers and unrelated address assignments are not indicators.
                invalid+=1; total+=1; continue
            values=fields[1:]
            if not values: invalid+=1; total+=1
        else:
            if len(fields)!=1: invalid+=1; total+=1; continue
            values=fields
        for value in values:
            if fmt=='hosts' and value.lower().rstrip('.') in {'localhost','localhost.localdomain','local','ip6-localhost','ip6-loopback','broadcasthost'}: continue
            total+=1
            name=domain(value)
            if name: result.add(name)
            else: invalid+=1
    if not total or invalid/total>0.05: raise ValueError(f'format rejected ({invalid}/{total} invalid)')
    return result


class HTTPSOnly(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urlsplit(newurl).scheme!='https': raise ValueError('non-HTTPS redirect')
        return super().redirect_request(req,fp,code,msg,headers,newurl)


def fetch(url):
    if urlsplit(url).scheme!='https': raise ValueError('HTTPS required')
    with build_opener(HTTPSOnly()).open(Request(url,headers={'User-Agent':'bind-tools/dns-block-list','Accept':'text/plain, application/octet-stream, */*'}), timeout=30) as resp:
        if resp.headers.get_content_type() in {'text/html','application/xhtml+xml'}: raise ValueError('HTML response rejected')
        raw=resp.read(MAX_BYTES+1)
    if len(raw)>MAX_BYTES: raise ValueError('response exceeds size limit')
    return raw


def atomic(path,data,mode=0o640,gid=None):
    fd,tmp=tempfile.mkstemp(prefix='.'+path.name+'.',dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as f:
            f.write(data); os.fchmod(f.fileno(),mode)
            if gid is not None: os.fchown(f.fileno(),0,gid)
            f.flush(); os.fsync(f.fileno())
        os.replace(tmp,path)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)


def load_sources(config=None, exclude=''):
    records=[dict(id=i,url=u,format=f,min_count=m) for i,u,f,m in SOURCES]
    if config: records=json.loads(Path(config).read_text())
    excluded=set(exclude.replace(',',' ').split()); ids=set()
    for r in records:
        i=r['id']
        if not ID.fullmatch(i) or i in ids or r['format'] not in {'hosts','domains'} or type(r['min_count']) is not int or r['min_count']<1 or urlsplit(r['url']).scheme!='https': raise ValueError('invalid source configuration')
        ids.add(i)
    if excluded-ids: raise ValueError('unknown excluded sources: '+','.join(sorted(excluded-ids)))
    records=[r for r in records if r['id'] not in excluded]
    if not records: raise ValueError('no sources enabled')
    return records


def collect(records,cache,age,fetcher=fetch,now=None,workers=4,allow_drop=False,allow_growth=False):
    now=time.time() if now is None else now
    def one(r):
        path=cache/(r['id']+'.json'); old=None
        if path.exists():
            try:
                snap=json.loads(path.read_text()); entries=snap['entries']
                if snap['url']==r['url'] and snap['format']==r['format'] and 0<=snap['updated']<=now and isinstance(entries,list) and len(entries)>=r['min_count'] and all(isinstance(x,str) and domain(x)==x for x in entries) and len(set(entries))==len(entries): old=snap
            except (OSError,ValueError,TypeError,KeyError): pass
        try:
            entries=parse(fetcher(r['url']),r['format'])
            if len(entries)<r['min_count']: raise ValueError('below minimum count')
            if old and not allow_drop and len(entries)<len(old['entries'])*0.5: raise ValueError('source shrank by >50%; review required')
            if old and not allow_growth and len(entries)>2*len(old['entries']) and len(entries)-len(old['entries'])>1000: raise ValueError('source more than doubled and added >1000 domains; review required')
            snap=dict(url=r['url'],format=r['format'],updated=now,entries=sorted(entries))
            atomic(path,json.dumps(snap,separators=(',',':')).encode()); state='fresh'; error=None
        except Exception as exc:
            error=str(exc)
            if old and now-old['updated']<=age: snap=old; state='cached'
            else: return r['id'],set(),dict(state='unavailable',error=error)
        return r['id'],set(snap['entries']),dict(state=state,count=len(snap['entries']),updated=snap['updated'],error=error)
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        results=list(pool.map(one,records))
    merged=set(); status={}
    for sid,entries,report in results:
        status[sid]=report; merged.update(entries)
    return merged,status


def local_list(path):
    if not path.exists(): return set()
    result=set()
    for n,line in enumerate(path.read_text().splitlines(),1):
        fields=line.split('#',1)[0].split()
        if not fields: continue
        value=domain(fields[0]) if len(fields)==1 else None
        if not value: raise ValueError(f'invalid local entry at {path}:{n}')
        result.add(value)
    return result


def ancestors(name):
    parts=name.split('.')
    return ('.'.join(parts[i:]) for i in range(len(parts)-1))


def filter_domains(domains,allow,deny):
    # A parent sinkhole zone would also intercept an allowlisted child.
    protected_parents={p for a in allow for p in ancestors(a)}
    return {d for d in domains|deny if d not in protected_parents and not any(a in allow for a in ancestors(d))}


def render(domains,zone_file):
    path=str(zone_file)
    if not path.startswith('/') or any(c in path for c in '\\"\n\r'): raise ValueError('unsafe zone path')
    return ''.join(f'zone "{d}" {{ type master; notify no; file "{path}"; }};\n' for d in sorted(domains)).encode()


def cmd(*args):
    try: return subprocess.run(args,timeout=int(os.environ.get('BIND_CMD_TIMEOUT','300')),check=False).returncode==0
    except (OSError,subprocess.TimeoutExpired) as exc: print(f'command failed: {args[0]}: {exc}',file=sys.stderr); return False


def output(*args):
    try:
        p=subprocess.run(args,timeout=int(os.environ.get('BIND_CMD_TIMEOUT','300')),capture_output=True,text=True,check=False)
        return p.stdout if p.returncode==0 else None
    except (OSError,subprocess.TimeoutExpired): return None


def wait_reload(capture=output,timeout=None,interval=1.0,stable=2):
    """RNDC acknowledges a request before the asynchronous reload is finished."""
    deadline=time.monotonic()+(timeout if timeout is not None else int(env('BIND_RELOAD_TIMEOUT','300')))
    idle=0
    while True:
        text=capture('rndc','status')
        if text and 'server is up and running' in text.lower() and not re.search(r'(?:reload|reconfig)[^\n]*in progress',text,re.I):
            idle+=1
            if idle>=stable: return True
        else: idle=0
        if time.monotonic()>=deadline: return False
        time.sleep(interval)


def reload_bind(service,runner=cmd,waiter=wait_reload,zone_args=()):
    # RNDC is required for verification; do not issue a second reload on an ambiguous failure.
    return runner('rndc','reload',*zone_args) and waiter()


def safe_path(path):
    path=str(path)
    if not path.startswith('/') or any(c in path for c in '\\"\n\r'): raise ValueError('unsafe zone path')
    return path


def rpz_config(path):
    return RPZ_MARKER+(f'zone "{RPZ_NAME}" {{ type primary; file "{safe_path(path)}"; notify no; '
           'allow-transfer { none; }; allow-update { none; }; allow-query { localhost; }; };\n'
           f'response-policy {{ zone "{RPZ_NAME}" log no; }} recursive-only yes break-dnssec yes '
           'qname-wait-recurse no min-update-interval 0 max-policy-ttl 60;\n').encode()


def rpz_contents(raw):
    if not raw: return set(),0
    header=re.search(rb'^; dns-block-list serial=(\d+)$',raw,re.M)
    if not header: raise ValueError('RPZ file is not managed by dns-block-list')
    names=set(x.decode('ascii') for x in re.findall(rb'^([a-z0-9][a-z0-9.-]*) IN A 0\.0\.0\.0$',raw,re.M))
    names={x for x in names if not x.endswith('.dns-block-list-check.invalid')}
    return names,int(header.group(1))


def rpz_render(domains,serial):
    if not 0<serial<=4294967295: raise ValueError('invalid RPZ SOA serial')
    result=[f'; dns-block-list serial={serial}\n$TTL 60\n@ IN SOA localhost. root.localhost. ({serial} 3600 600 604800 60)\n@ IN NS localhost.\n',
            f'serial-{serial}.dns-block-list-check.invalid IN A 0.0.0.0\n']
    for d in sorted(domains):
        if domain(d)!=d or len(d)+len(RPZ_NAME)+3>253 or d.split('.')[-1] in {'rpz-ip','rpz-client-ip','rpz-nsip','rpz-nsdname','rpz-drop','rpz-passthru','rpz-tcp-only'}:
            raise ValueError(f'not representable as a safe RPZ QNAME: {d}')
        result.append(f'{d} IN A 0.0.0.0\n*.{d} IN A 0.0.0.0\n')
    return ''.join(result).encode('ascii')


def active_domains(conf,rpz):
    data=conf.read_bytes() if conf.exists() else b''
    if data.startswith(RPZ_MARKER):
        if not rpz.is_file(): raise ValueError('active RPZ zone file missing')
        raw=rpz.read_bytes(); names,serial=rpz_contents(raw)
        if not names or not serial or raw!=rpz_render(names,serial): raise ValueError('active RPZ zone file invalid or externally modified')
        return 'rpz',names
    return 'legacy',set(x.decode().lower() for x in ZONE.findall(data))


def rpz_scope(bind_conf,view,capture=output):
    """Check canonical BIND output, without logging its contents (keys are masked)."""
    text=capture('named-checkconf','-p','-x',str(bind_conf))
    if not text: return False
    tokens=re.findall(r'"(?:\\.|[^"\\])*"|[{};]|[^\s{};" ]+',text)
    stack=[]; head=[]; seen=[]; policies=[]; recursion_disabled=False; managed_policy=False
    def unquote(x): return x[1:-1] if x.startswith('"') else x
    for token in tokens:
        if token=='{':
            if head[:1]==['view'] and len(head)>=2 and not stack: frame=('view',unquote(head[1]))
            else: frame=(head[0] if head else '',None)
            if head[:1]==['zone'] and len(head)>=2 and unquote(head[1]).lower().rstrip('.')==RPZ_NAME:
                if len(stack)==1 and stack[0][0]=='view': seen.append(stack[0][1])
                elif stack and stack[-1][0]=='response-policy': pass
                else: seen.append(None)
            if head[:1]==['response-policy']:
                policies.append(stack[0][1] if len(stack)==1 and stack[0][0]=='view' else None)
            stack.append(frame); head=[]
        elif token=='}':
            if not stack: return False
            stack.pop(); head=[]
        elif token==';':
            if len(stack)==1 and stack[0]==('view',view) and head==['recursion','no']: recursion_disabled=True
            if len(stack)==2 and stack[0]==('view',view) and stack[1][0]=='response-policy' and len(head)>=2 and head[0]=='zone' and unquote(head[1]).lower().rstrip('.')==RPZ_NAME: managed_policy=True
            head=[]
        else: head.append(token)
    return not stack and seen==[view] and policies.count(view)==1 and None not in policies and managed_policy and not recursion_disabled


def verify_rpz(view,serial,capture=output,timeout=None,interval=1):
    deadline=time.monotonic()+(timeout if timeout is not None else int(env('BIND_RELOAD_TIMEOUT','300')))
    while True:
        status=capture('rndc','zonestatus',RPZ_NAME,'IN',view)
        answer=capture('dig','@'+env('RPZ_TEST_SERVER','127.0.0.1'),f'serial-{serial}.dns-block-list-check.invalid.','A','+short','+time=2','+tries=1')
        if status and re.search(r'^serial:\s*'+str(serial)+r'\s*$',status,re.M|re.I) and answer and answer.strip()=='0.0.0.0': return True
        if time.monotonic()>=deadline: return False
        time.sleep(interval)


def backup_file(path):
    if not path.exists(): return None
    backup=path.with_name(path.name+'.bak.'+time.strftime('%Y%m%d_%H%M%S')+f'.{time.time_ns()%1000000000:09d}')
    shutil.copy2(path,backup)
    return backup


def restore_file(path,backup):
    if backup is None: path.unlink(missing_ok=True); return
    st=backup.stat(); atomic(path,backup.read_bytes(),stat.S_IMODE(st.st_mode),st.st_gid)
    os.chown(path,st.st_uid,st.st_gid)


def deploy(conf,data,bind_conf,service,gid,retention,runner=cmd,*,waiter=wait_reload,
           rpz=None,rpz_data=None,view='',scope=rpz_scope,verifier=verify_rpz):
    paths={conf:data}
    if rpz_data is not None: paths[rpz]=rpz_data
    for path in paths:
        if path.is_symlink(): raise ValueError('managed file must not be a symlink')
    if not runner('systemctl','is-active','--quiet',service): raise RuntimeError('BIND is not active; refusing deployment')
    if not waiter(): raise RuntimeError('BIND reload already in progress or status unavailable')
    if not runner('named-checkconf',str(bind_conf)): raise RuntimeError('existing configuration invalid; refusing deployment')
    old={p:p.read_bytes() if p.exists() else None for p in paths}
    changed={p:content for p,content in paths.items() if old[p]!=content}
    is_rpz=rpz_data is not None
    if not changed:
        if is_rpz and (not scope(bind_conf,view) or not verifier(view,rpz_contents(rpz_data)[1])): raise RuntimeError('active RPZ verification failed')
        return False
    backups={p:backup_file(p) for p in changed}; installed=[]; reload_attempted=False
    target=(RPZ_NAME,'IN',view) if is_rpz and conf not in changed else ()
    try:
        # Zone file first, then the config that references it. Both are rolled back on failure.
        for path in sorted(changed,key=lambda p:p==conf):
            atomic(path,changed[path],0o644,gid); installed.append(path)
        if not runner('named-checkconf',str(bind_conf)): raise RuntimeError('candidate failed named-checkconf')
        if is_rpz and not scope(bind_conf,view): raise RuntimeError('RPZ is not confined to the explicitly selected view')
        reload_attempted=True
        if not reload_bind(service,runner,waiter,target): raise RuntimeError('reload failed or did not finish in time')
        if is_rpz and not verifier(view,rpz_contents(rpz_data)[1]): raise RuntimeError('RPZ serial or DNS canary not active')
        if not runner('systemctl','is-active','--quiet',service): raise RuntimeError('service inactive after reload')
    except BaseException:
        for path in reversed(installed): restore_file(path,backups[path])
        if reload_attempted:
            restored=waiter() and runner('named-checkconf',str(bind_conf)) and reload_bind(service,runner,waiter)
            if restored and old[conf] and old[conf].startswith(RPZ_MARKER):
                # During RPZ->legacy rollback the old RPZ file was not changed.
                old_zone=old.get(rpz) if rpz in old else (rpz.read_bytes() if rpz and rpz.is_file() else None)
                restored=bool(old_zone) and verifier(view,rpz_contents(old_zone)[1])
            if not restored or not runner('systemctl','is-active','--quiet',service): print('CRITICAL: rollback files restored but live rollback unverified; manual intervention required',file=sys.stderr)
        raise
    for path in changed:
        backups=sorted(path.parent.glob(path.name+'.bak.*'),key=lambda p:p.stat().st_mtime_ns,reverse=True)
        for p in backups[retention:]: p.unlink()
    return True

def env(name,default): return os.environ.get(name,default)

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--dry-run',action='store_true',help='download/cache/validate and report; never edit BIND or reload')
    ap.add_argument('--allow-source-drop',action='store_true',help='accept reviewed source count reduction greater than 50%%')
    ap.add_argument('--allow-growth',action='store_true',help='allow reviewed source growth and addition of more than MAX_NEW_ZONES entries')
    ap.add_argument('--mode',choices=('legacy','rpz'),default=env('BLOCK_MODE',BLOCK_MODE))
    ap.add_argument('--allow-mode-change',action='store_true',help='explicitly approve migration between legacy and RPZ')
    a=ap.parse_args()
    def interrupted(signum, frame): raise KeyboardInterrupt(f'signal {signum}')
    signal.signal(signal.SIGTERM,interrupted)
    signal.signal(signal.SIGINT,interrupted)
    os.umask(0o027)
    conf=Path(env('CONF','/etc/bind/named.conf.blocked')); zone=Path(env('ZONE_FILE','/etc/bind/blocked.zone'))
    rpz=Path(env('RPZ_FILE','/etc/bind/dns-block-list.rpz.zone')); view=env('RPZ_VIEW',RPZ_VIEW)
    if a.mode not in ('legacy','rpz'): raise ValueError('invalid BLOCK_MODE')
    if a.mode=='rpz' and (not view or not re.fullmatch(r'[A-Za-z0-9_.-]+',view)): raise ValueError('RPZ_VIEW must identify the confirmed recursive view')
    if conf==rpz or zone==rpz: raise ValueError('RPZ file must be separate from existing files')
    bind_conf=Path(env('BIND_CONF','/etc/bind/named.conf')); service=env('SERVICE','named')
    cache=Path(env('CACHE_DIR','/var/cache/dns-block-list')); lock=Path(env('LOCK','/run/lock/dns-block-list.lock'))
    minimum=int(env('MIN_TOTAL','100')); maximum=int(env('MAX_TOTAL','1000000')); age=int(env('CACHE_MAX_AGE','259200')); retention=int(env('BACKUP_RETENTION','10')); workers=int(env('DOWNLOAD_WORKERS','4'))
    max_new=int(env('MAX_NEW_ZONES','50000'))
    if not (max_new>=1 and 1<=minimum<=maximum and age>0 and retention>=1 and 1<=workers<=8): raise ValueError('invalid limits')
    if not a.dry_run and os.geteuid()!=0: raise ValueError('apply requires root')
    with lock.open('a') as lf:
        try: fcntl.flock(lf,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError: print('another update running'); return 0
        old_mode,old=active_domains(conf,rpz)
        if a.mode=='legacy' or (old_mode=='legacy' and old):
            if not zone.is_file() or not zone.stat().st_size or not cmd('named-checkzone','blocked.invalid',str(zone)): raise RuntimeError('shared blocked zone missing or invalid')
        cache.mkdir(mode=0o750,parents=True,exist_ok=True)
        records=load_sources(env('SOURCES_FILE','') or None,env('DISABLE_SOURCES',''))
        entries,status=collect(records,cache,age,workers=workers,allow_drop=a.allow_source_drop,allow_growth=a.allow_growth)
        for sid,r in status.items(): print(f'{sid}: {r["state"]} count={r.get("count",0)}'+(f' ({r["error"]})' if r.get('error') else ''))
        allow=local_list(Path(env('ALLOWLIST','/etc/bind/dns-block-allowlist.txt'))); deny=local_list(Path(env('DENYLIST','/etc/bind/dns-block-denylist.txt')))
        filtered=filter_domains(entries,allow,deny)
        mode_ok=old_mode==a.mode or a.allow_mode_change or not old
        if old_mode=='rpz' and not re.fullmatch(r'[A-Za-z0-9_.-]+',view): raise ValueError('RPZ_VIEW is required also when reverting to legacy')
        ready=all(r['state']!='unavailable' for r in status.values()) and any(r['state']=='fresh' for r in status.values()) and minimum<=len(filtered)<=maximum
        if old and not a.allow_source_drop and len(filtered)<len(old)*0.5: ready=False; print('ERROR: combined list shrank by >50%')
        growth_ok=a.allow_growth or len(filtered-old)<=max_new
        report=dict(checked=time.time(),dry_run=a.dry_run,publishable=ready and growth_ok and mode_ok,growth_approved=growth_ok,mode=a.mode,previous_mode=old_mode,mode_change_approved=mode_ok,sources=status,total=len(filtered),added=len(filtered-old),removed=len(old-filtered))
        def report_outcome(outcome, error=None):
            report.update(outcome=outcome, finished=time.time(), error=error)
            atomic(cache/'status.json',json.dumps(report,indent=2).encode())
        report_outcome('checking')
        print(f'Current: {len(old)}; candidate: {len(filtered)}; added: {len(filtered-old)}; removed: {len(old-filtered)}')
        if not ready:
            report_outcome('rejected', 'source or combined list validation failed')
            print('ERROR: candidate not publishable; keeping existing configuration'); return 1
        rpz_data=None
        if a.mode=='rpz':
            try:
                previous=rpz.read_bytes() if rpz.exists() else b''
                old_names,serial=rpz_contents(previous)
                if previous and old_names==filtered and previous==rpz_render(filtered,serial): rpz_data=previous
                else: rpz_data=rpz_render(filtered,max(int(time.time()),serial+1))
                with tempfile.TemporaryDirectory() as tmp:
                    candidate=Path(tmp)/'rpz.zone'; candidate.write_bytes(rpz_data)
                    if not cmd('named-checkzone',RPZ_NAME,str(candidate)): raise RuntimeError('candidate RPZ failed named-checkzone')
                data=rpz_config(rpz)
            except Exception as exc:
                report_outcome('rejected',str(exc)); raise
        else: data=render(filtered,zone)
        if not mode_ok: print('WARNING: mode change needs explicit --allow-mode-change')
        if not growth_ok: print(f'WARNING: more than {max_new} new zones; review capacity and use --allow-growth explicitly if appropriate')
        if a.dry_run:
            report_outcome('dry-run')
            print('DRY RUN: BIND unchanged; candidate not loaded'); return 0 if all(r['state']=='fresh' for r in status.values()) else 1
        if not mode_ok:
            report_outcome('rejected','mode change guard'); return 1
        if not growth_ok:
            report_outcome('rejected', 'growth guard'); return 1
        try:
            changed=deploy(conf,data,bind_conf,service,grp.getgrnam(env('BIND_GROUP','bind')).gr_gid,retention,rpz=rpz,rpz_data=rpz_data,view=view)
        except (Exception, KeyboardInterrupt) as exc:
            report_outcome('apply-failed',str(exc)); raise
        report_outcome('applied' if changed else 'unchanged')
        print('BIND configuration updated; reload verified' if changed else 'No changes; no reload')
        return 0 if all(r['state']=='fresh' for r in status.values()) else 1

if __name__=='__main__':
    try: sys.exit(main())
    except (Exception, KeyboardInterrupt) as exc: print(f'ERROR: {exc}',file=sys.stderr); sys.exit(1)
DNS_BLOCK_LIST_PYTHON
