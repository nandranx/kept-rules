"""Run the production network-isolated browser against a local delayed consent fixture."""
import os
import base64
import json
from pathlib import Path
from worker import scan, record, request_target, public_ip

here=Path(__file__).resolve().parent
fixture=base64.b64encode((here/'fixture.html').read_bytes()).decode('ascii')
visits=[]
def serve(url,deadline):
    assert url=='https://example.org/'
    visits.append(url)
    return {'status':200,'headers':{'content-type':'text/html'},'body':fixture}

assert not public_ip('127.0.0.1') and not public_ip('169.254.169.254')
assert not request_target('https://private.example.org/','example.org',set())
evidence=scan('example.org',set(),serve)
assert evidence['state']=='verified' and evidence['receipts']==['CookieYes'], evidence
assert len(visits)==2, visits
# Exercise the signing path with this result without writing to the public feed.
import subprocess
subprocess.run(['node',str(here/'promotion.test.cjs')],check=True,
               env={**os.environ,"KEPT_FIXTURE_INPUT":"1"},input=json.dumps([{'id':1,'host':'example.org','evidence':record(evidence)}]),text=True)
