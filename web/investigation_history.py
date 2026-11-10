"""Read-only, owner-scoped case history with server-side filters and cursors."""
import base64
import hashlib
import json
from datetime import datetime, timezone
from uuid import UUID
from fastapi import HTTPException
from .db import connect

# Follow descendants only from owned originals. A foreign/missing/cyclic ancestor
# never acquires another case's title or review state; unresolved rows stay visible.
BASE = '''WITH RECURSIVE ancestry AS (
    SELECT id,id AS root_id,message_name AS root_name,0 AS depth
    FROM jobs WHERE owner=%s AND parent_id IS NULL
    UNION ALL
    SELECT j.id,a.root_id,a.root_name,a.depth+1
    FROM jobs j JOIN ancestry a ON j.parent_id=a.id
    WHERE j.owner=%s AND a.depth<1000
), enriched AS (
    SELECT j.id,j.created,j.status,j.message_name,j.parent_id,
        coalesce(a.root_id,j.id) AS case_id,a.id IS NOT NULL AS ancestry_available,
        coalesce(p.title,a.root_name,j.message_name) AS case_title,
        CASE WHEN a.id IS NULL THEN NULL ELSE coalesce(p.review_status,'unreviewed') END AS review_status,
        EXISTS (SELECT 1 FROM case_events e WHERE e.owner=j.owner AND e.job_id=j.id
            AND e.kind IN ('note','assessment')) AS has_analyst_note
    FROM jobs j LEFT JOIN ancestry a ON a.id=j.id
    LEFT JOIN case_profiles p ON p.root_job_id=a.root_id AND p.owner=j.owner
    WHERE j.owner=%s
), counted AS (
    SELECT *,count(*) OVER (PARTITION BY case_id) AS version_count,
        bool_or(has_analyst_note) OVER (PARTITION BY case_id) AS case_has_analyst_note
    FROM enriched
), filtered AS (SELECT * FROM counted WHERE
    (%s='' OR strpos(lower(message_name),lower(%s))>0
        OR strpos(lower(case_title),lower(%s))>0 OR strpos(id::text,lower(%s))>0
        OR strpos(case_id::text,lower(%s))>0)
    AND (%s='all' OR status=%s)
    AND (%s='all' OR review_status=%s)
    AND (%s='all' OR has_analyst_note=(%s='yes'))
    AND (%s::uuid IS NULL OR case_id=%s::uuid)
), ranked AS (
    SELECT *,row_number() OVER (PARTITION BY case_id ORDER BY created DESC,id DESC) AS rank
    FROM filtered
), visible AS (SELECT * FROM ranked WHERE NOT %s OR rank=1)
'''


def signature(q,status,review,notes,grouped,case_id):
    return hashlib.sha256(json.dumps([q,status,review,notes,grouped,str(case_id or '')],ensure_ascii=False).encode()).hexdigest()[:24]


def encode_cursor(row,binding):
    data=[row['created'].isoformat(),str(row['id']),binding]
    return base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip('=')


def decode_cursor(value,binding):
    if value is None:return None
    try:
        if len(value)>512:raise ValueError()
        stamp,identifier,saved=json.loads(base64.b64decode(value+'='*(-len(value)%4),altchars=b'-_',validate=True))
        created=datetime.fromisoformat(stamp)
        if created.tzinfo is None or saved!=binding:raise ValueError()
        return created.astimezone(timezone.utc),UUID(identifier)
    except (ValueError,TypeError,OverflowError,UnicodeError):
        raise HTTPException(422,'Invalid history cursor. Refresh the history.') from None


def read(user,*,q='',status='all',review='all',notes='all',grouped=True,case_id=None,cursor=None,limit=25):
    if (len(q)>120 or any(ord(c)<32 for c in q) or status not in ('all','queued','processing','completed','completed_with_issues','failed')
        or review not in ('all','unreviewed','in_review','closed') or notes not in ('all','yes','no')
        or not 1<=limit<=50):raise HTTPException(422,'Invalid history filters')
    q=q.strip()
    binding=signature(q,status,review,notes,grouped,case_id)
    before=decode_cursor(cursor,binding)
    args=(user,user,user,q,q,q,q,q,status,status,review,review,notes,notes,case_id,case_id,grouped)
    condition=' WHERE (created,id)<(%s,%s)' if before else ''
    with connect() as db:
        db.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY')
        counts=db.execute(BASE+'''SELECT (SELECT count(*) FROM enriched) AS total_versions,
            (SELECT count(DISTINCT case_id) FROM filtered) AS matching_cases,
            (SELECT count(*) FROM filtered) AS matching_versions,
            (SELECT count(*) FROM filtered WHERE has_analyst_note) AS annotated_versions''',args).fetchone()
        rows=db.execute(BASE+'SELECT * FROM visible'+condition+' ORDER BY created DESC,id DESC LIMIT %s',
            args+(before or ())+(limit+1,)).fetchall()
    page=rows[:limit]
    for row in page:row.pop('rank',None)
    return dict(items=page,counts=counts,next_cursor=encode_cursor(page[-1],binding) if len(rows)>limit else None,
                grouped=grouped,limit=limit)
