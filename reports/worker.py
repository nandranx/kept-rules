"""Claim reports privately. Chrome has no network or credentials of its own."""
import base64
from contextlib import closing
import http.client
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import select
import socket
import ssl
import subprocess
import sys
import time
from urllib.parse import parse_qs, unquote, urlsplit

HERE = Path(__file__).resolve().parent
IMAGE = "mcr.microsoft.com/playwright@sha256:6446946a1d9fd62d9ae501312a2d76a43ee688542b21622056a372959b65d63d"
GAP = 6.171  # Median interval between starts in the original Kept audit.
WINDOW = 17.681  # Longest observation in its completed page captures.
NAVIGATION = 30  # Existing Chrome audit and Playwright navigation default.
VENDORS = {"cdn.cookielaw.org","cdn.cookieyes.com","cdn-cookieyes.com","consent.cookiebot.com","consentcdn.cookiebot.com"}
RESERVED = {"localhost","local","internal","lan","home","corp","onion","invalid","example","test","arpa"}
HOST = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?")

def public_host(host):
    return isinstance(host,str) and len(host)<=253 and bool(HOST.fullmatch(host)) and host.split(".")[-1] not in RESERVED

def blocked_host(host, blocked):
    labels=host.split(".")
    return any(".".join(labels[i:]) in blocked for i in range(len(labels)))

def public_ip(ip):
    addr=ipaddress.ip_address(ip)
    # Azure's host-service address is publicly numbered but reaches the runner host.
    return addr.version==4 and addr.is_global and not addr.is_multicast and ip!="168.63.129.16"

def request_target(raw, host, blocked):
    try:
        u=urlsplit(raw)
        if u.scheme!="https" or u.username is not None or u.password is not None or u.port not in (None,443) or not public_host(u.hostname) or u.fragment:
            return None
        if blocked_host(u.hostname,blocked) or (u.hostname!=host and u.hostname not in VENDORS):
            return None
        return u
    except (ValueError,TypeError):
        return None

def db(query, **args):
    env=os.environ.copy()
    conn=urlsplit(env.pop("KEPT_QUEUE_URL"))
    if conn.scheme not in {"postgresql","postgres"} or not conn.username or not conn.password:
        raise RuntimeError("Kept queue connection is not configured")
    env.update(PGUSER=unquote(conn.username),PGPASSWORD=unquote(conn.password),
               PGDATABASE=unquote(conn.path.lstrip("/")),PGHOST=conn.hostname,
               PGPORT=str(conn.port or 5432),PGSSLMODE="verify-full",PGSSLROOTCERT=ssl.get_default_verify_paths().cafile or "system")
    if "channel_binding" in parse_qs(conn.query):
        env["PGCHANNELBINDING"]=parse_qs(conn.query)["channel_binding"][0]
    cmd=["psql","-X","-qAt","-v","ON_ERROR_STOP=1"]
    for key,value in args.items():
        cmd+=["-v",key+"="+str(value)]
    reply=subprocess.run(cmd,input=query,text=True,env=env,capture_output=True)
    if reply.returncode:
        raise RuntimeError("Kept queue database operation failed")
    return reply.stdout.strip()

class Fetcher:
    def __init__(self,host,blocked):
        self.host,self.blocked=host,blocked
        self.addresses={}
        self.stop=False
        self.context=ssl.create_default_context()

    def get(self,raw,deadline):
        u=request_target(raw,self.host,self.blocked)
        if not u or self.stop:
            return {"error":True,"stop":self.stop}
        if u.hostname not in self.addresses:
            answers={a[4][0] for a in socket.getaddrinfo(u.hostname,443,socket.AF_INET,socket.SOCK_STREAM)}
            if not answers or not all(public_ip(a) for a in answers):
                return {"error":True}
            self.addresses[u.hostname]=sorted(answers)[0]
        # Pin the checked address at connect time. Verify TLS against the original host.
        duration=min(NAVIGATION,deadline-time.monotonic())
        if duration<=0:
            return {"error":True}
        with closing(http.client.HTTPSConnection(u.hostname,timeout=duration,context=self.context)) as conn:
            with socket.create_connection((self.addresses[u.hostname],443),timeout=duration) as tcp:
                conn.sock=self.context.wrap_socket(tcp,server_hostname=u.hostname)
                conn.request("GET",(u.path or "/")+("?"+u.query if u.query else ""),headers={"User-Agent":"Kept consent report verifier","Accept-Encoding":"identity"})
                resp=conn.getresponse()
                if resp.status in (403,429):
                    self.blocked.add(u.hostname)
                    self.stop=True
                    return {"error":True,"stop":True}
                if 300<=resp.status<400:
                    return {"error":True}
                headers={k:v for k in ("content-type","content-encoding") if (v:=resp.getheader(k))}
                # Budget available memory for raw, Base64 and serialized copies on both sides of the pipe.
                ceiling=os.sysconf("SC_AVPHYS_PAGES")*os.sysconf("SC_PAGE_SIZE")//8 if sys.platform=="linux" else sys.maxsize
                body=bytearray()
                while time.monotonic()<deadline:
                    chunk=resp.read1(io.DEFAULT_BUFFER_SIZE)
                    if not chunk:break
                    if len(body)+len(chunk)>ceiling:return {"error":True}
                    body.extend(chunk)
                else:return {"error":True}
                return {"status":resp.status,"headers":headers,"body":base64.b64encode(body).decode("ascii")}

def scan(host,blocked,fixture_fetch=None):
    fetch=fixture_fetch or Fetcher(host,blocked).get
    # Two navigations, five observation/action waits, and one paced reload.
    deadline=time.monotonic()+2*NAVIGATION+5*WINDOW+GAP
    name="kept-report-"+str(os.getpid())
    cmd=["docker","run","--name",name,"--rm","-i","--network","none","--read-only","--tmpfs","/tmp",
         "--user","pwuser","--cap-drop","ALL","--security-opt","no-new-privileges","-e","HOME=/tmp",
         "-v",str(HERE)+":/scan:ro","-w","/scan",IMAGE,"node","browser.cjs",host]
    with subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,bufsize=0) as proc:
        try:
            while time.monotonic()<deadline:
                if not select.select([proc.stdout],[],[],max(0,deadline-time.monotonic()))[0]:break
                line=proc.stdout.readline()
                if not line:break
                msg=json.loads(line)
                if msg.get("type")=="result":return msg["result"]
                if msg.get("type")!="get":raise RuntimeError("Invalid browser message")
                try:answer=fetch(msg["url"],deadline)
                except (OSError,ValueError,http.client.HTTPException):answer={"error":True}
                proc.stdin.write((json.dumps({"id":msg["id"],**answer})+"\n").encode())
            return {"state":"review","reason":"scanner-interrupted"}
        finally:
            proc.stdin.close()
            subprocess.run(["docker","rm","-f",name],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            proc.wait()

def record(result):
    """Keep the observation distinct from the cause of the user's original miss."""
    verified=result['state']=='verified'
    return {**result, 'issue':'User reported a missed consent banner',
            'rootCause':{'status':'unconfirmed','observation':result['reason']},
            'categoryFix': 'Recognize a verified pair of consent controls and check the labels at runtime.' if verified
                           else 'Pending evidence for a category change.',
            'domainRule': result['parts'] if verified else None,
            'verification': 'Minimum receipt survived reload.' if verified else 'No rule qualified for publication.'}

def scan_queue():
    run=os.environ["GITHUB_RUN_ID"]+"."+os.environ.get("GITHUB_RUN_ATTEMPT","1")
    # Runs are serialized. An interrupted claim stays out of the live queue.
    db("""UPDATE kept_private.issues SET state='review',evidence=:'evidence'::jsonb
          WHERE state='scanning' AND run_id IS DISTINCT FROM :'run';""",run=run,evidence=json.dumps(record({'state':'review','reason':'interrupted-after-claim'})))
    blocked=set(db("SELECT hostname FROM kept_private.blocked_sites UNION SELECT hostname FROM kept_private.issues WHERE state='blocked';").splitlines())
    previous=0
    while True:
        rec=db("""UPDATE kept_private.issues SET state='scanning',run_id=:'run',scanned_at=now()
         WHERE id=(SELECT id FROM kept_private.issues WHERE state='queued' AND not_before<=now() ORDER BY id LIMIT 1 FOR UPDATE SKIP LOCKED)
         RETURNING json_build_array(id,hostname)::text;""",run=run)
        if not rec:break
        issue,host=json.loads(rec)
        old=set(blocked)
        if not public_host(host) or blocked_host(host,blocked):
            result={"state":"blocked","reason":"previously-unavailable"}
        elif host in {"example.com","example.net","example.org"}:
            result={"state":"review","reason":"reserved-documentation-domain"}
        else:
            time.sleep(max(0,GAP-(time.monotonic()-previous)))
            try:result=scan(host,blocked)
            except (RuntimeError,OSError,ValueError):result={"state":"review","reason":"scanner-interrupted"}
            previous=time.monotonic()
        if result.get("state") not in {"verified","review","blocked"}:
            result={"state":"review","reason":"invalid-scan"}
        db("""UPDATE kept_private.issues SET state=:'state',evidence=:'evidence'::jsonb
              WHERE id=:'id'::bigint AND state='scanning' AND run_id=:'run';""",state=result["state"],evidence=json.dumps(record(result)),id=issue,run=run)
        for h in blocked-old:
            db("INSERT INTO kept_private.blocked_sites VALUES(:'host') ON CONFLICT DO NOTHING;",host=h)

def queue_status():
    # Resolve all receipts sharing a finished issue, including reports of known failures.
    return db("""WITH handled AS (
        UPDATE kept_private.submissions s SET handled_at=now()
        FROM kept_private.issues i
        WHERE s.handled_at IS NULL AND s.issue_id=i.id AND i.state IN ('review','blocked','published')
        RETURNING 1)
      SELECT json_build_object(
        'handled', (SELECT count(*) FROM handled),
        'scan', EXISTS(SELECT 1 FROM kept_private.issues WHERE state='scanning' OR (state='queued' AND not_before<=now())),
        'publish', EXISTS(SELECT 1 FROM kept_private.issues WHERE state='verified'));""")

if __name__=="__main__":
    if sys.argv[1]=="scan":scan_queue()
    elif sys.argv[1]=="work":print(queue_status())
    elif sys.argv[1]=="verified":
        print(db("SELECT coalesce(json_agg(json_build_object('id',id,'host',hostname,'evidence',evidence) ORDER BY id),'[]') FROM kept_private.issues WHERE state='verified';"))
    elif sys.argv[1]=="ack":
        receipt=json.loads(Path(sys.argv[2]).read_text())
        db("""UPDATE kept_private.issues SET state='published',published_revision=:'revision'::bigint
              WHERE state='verified' AND id IN (SELECT value::bigint FROM json_array_elements_text(:'ids'::json));""",revision=receipt["revision"],ids=json.dumps(receipt["ids"]))
    else:raise SystemExit("Unknown operation")
