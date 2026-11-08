import time,hashlib
from psycopg.types.json import Jsonb
from .db import connect,initialize
from ioc_analyzer.core import extract
from ioc_analyzer.email_input import extract_eml
from ioc_analyzer.zeek_dns import parse_dns
from ioc_analyzer.squid import parse_squid
from ioc_analyzer.unified import investigate

def process_one():
    with connect() as db:
        r=db.execute("SELECT * FROM jobs WHERE status='queued' ORDER BY created FOR UPDATE SKIP LOCKED LIMIT 1").fetchone()
        if not r:return False
        try:
            data=bytes(r['message']);name=r['message_name']
            obs=extract_eml(data,name) if name.lower().endswith('.eml') else extract(data.decode('utf-8-sig'),name)
            obs['source_file']=dict(name=name,sha256=hashlib.sha256(data).hexdigest(),size_bytes=len(data))
            report=investigate(obs,parse_dns(bytes(r['dns'])) if r['dns'] is not None else None,parse_squid(bytes(r['proxy'])) if r['proxy'] is not None else None,**r['options'])
            db.execute('UPDATE jobs SET status=%s,report=%s WHERE id=%s',('completed_with_issues' if report['summary']['rejected_rows'] else 'completed',Jsonb(report),r['id']))
        except (ValueError,OverflowError,RecursionError) as exc:
            db.execute("UPDATE jobs SET status='failed',error=%s WHERE id=%s",(str(exc)[:1000],r['id']))
    return True

if __name__=='__main__':
    initialize()
    while True:
        if not process_one():time.sleep(1)
