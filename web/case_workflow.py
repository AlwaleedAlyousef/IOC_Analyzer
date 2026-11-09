"""Owner-scoped analyst records kept separate from immutable investigation reports."""
from uuid import UUID,uuid4
from typing import Literal
from fastapi import HTTPException
from pydantic import BaseModel,ConfigDict,StrictInt,Field,field_validator
from psycopg.types.json import Jsonb
from .db import connect

class ProfileChange(BaseModel):
    model_config=ConfigDict(extra='forbid',strict=True)
    revision: StrictInt=Field(ge=0)
    title: str|None=Field(default=None,max_length=120)
    review_status: Literal['unreviewed','in_review','closed']|None=None

    @field_validator('title')
    @classmethod
    def clean_title(cls,value):
        if value is not None:
            value=value.strip()
            if not value or any(ord(c)<32 for c in value):raise ValueError('Title must be nonempty plain text')
        return value

class NewEntry(BaseModel):
    model_config=ConfigDict(extra='forbid')
    entry_id: UUID
    kind: Literal['note','assessment']
    body: str=Field(strict=True,min_length=1,max_length=8000)

    @field_validator('body')
    @classmethod
    def clean_body(cls,value):
        if not value.strip() or '\x00' in value:raise ValueError('Entry must contain plain text')
        return value

def initialize(db):
    db.execute('''CREATE TABLE IF NOT EXISTS case_profiles (
        root_job_id uuid PRIMARY KEY REFERENCES jobs(id) ON DELETE CASCADE,
        owner uuid NOT NULL REFERENCES users(id),
        title text NOT NULL CHECK (length(title) BETWEEN 1 AND 120),
        review_status text NOT NULL DEFAULT 'unreviewed'
            CHECK (review_status IN ('unreviewed','in_review','closed')),
        revision integer NOT NULL DEFAULT 0 CHECK (revision>=0),
        updated_at timestamptz NOT NULL DEFAULT now());
    CREATE TABLE IF NOT EXISTS case_events (
        seq bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
        id uuid PRIMARY KEY,
        root_job_id uuid NOT NULL REFERENCES case_profiles(root_job_id) ON DELETE CASCADE,
        owner uuid NOT NULL REFERENCES users(id),
        author uuid NOT NULL REFERENCES users(id),author_name text NOT NULL,
        job_id uuid NOT NULL REFERENCES jobs(id),
        kind text NOT NULL CHECK (kind IN ('note','assessment','profile_updated')),
        body text,changes jsonb,
        created timestamptz NOT NULL DEFAULT now());
    CREATE INDEX IF NOT EXISTS case_events_owner_root_seq
        ON case_events(owner,root_job_id,seq DESC);
    CREATE INDEX IF NOT EXISTS case_events_owner_job_notes
        ON case_events(owner,job_id) WHERE kind IN ('note','assessment');''')

def root_for(db,user,job):
    # Restrict every ancestor to the same owner; cycles/depth limits fail closed.
    row=db.execute('''WITH RECURSIVE chain AS (
        SELECT id,parent_id,message_name,0 AS depth,ARRAY[id] AS visited
        FROM jobs WHERE id=%s AND owner=%s
        UNION ALL
        SELECT j.id,j.parent_id,j.message_name,c.depth+1,c.visited||j.id
        FROM jobs j JOIN chain c ON j.id=c.parent_id
        WHERE j.owner=%s AND NOT j.id=ANY(c.visited) AND c.depth<1000)
        SELECT id,parent_id,message_name FROM chain ORDER BY depth DESC LIMIT 1''',
        (job,user,user)).fetchone()
    if not row:raise HTTPException(404,'Investigation not found')
    if row['parent_id'] is not None:raise HTTPException(409,'Case ancestry is unavailable')
    return row

def profile_for(db,user,root,create=False):
    if create:
        db.execute('''INSERT INTO case_profiles(root_job_id,owner,title)
            VALUES (%s,%s,%s) ON CONFLICT (root_job_id) DO NOTHING''',
            (root['id'],user,root['message_name'][:120] or 'Untitled case'))
    row=db.execute('''SELECT root_job_id,title,review_status,revision,updated_at
        FROM case_profiles WHERE root_job_id=%s AND owner=%s'''+(' FOR UPDATE' if create else ''),
        (root['id'],user)).fetchone()
    if create and not row:raise HTTPException(404,'Investigation not found')
    return row or dict(root_job_id=root['id'],title=root['message_name'][:120] or 'Untitled case',
                      review_status='unreviewed',revision=0,updated_at=None)

def history(db,user,root,before=None):
    # A monotonic sequence supplies stable cursor pagination for tied timestamps.
    condition=' AND seq<%s' if before is not None else ''
    values=(user,root,before) if before is not None else (user,root)
    rows=db.execute('''SELECT seq,id,job_id,kind,body,changes,author_name,created
        FROM case_events WHERE owner=%s AND root_job_id=%s'''+condition+
        ' ORDER BY seq DESC LIMIT 26',values).fetchall()
    return dict(entries=rows[:25],next_before=rows[24]['seq'] if len(rows)>25 else None)

def read(user,job,before=None):
    with connect() as db:
        db.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY')
        root=root_for(db,user,job)
        profile=profile_for(db,user,root)
        events=history(db,user,root['id'],before)
    return dict(profile=profile,selected_job_id=job,**events)

def author_name(db,user):
    row=db.execute('SELECT username FROM users WHERE id=%s',(user,)).fetchone()
    if not row:raise HTTPException(401,'Sign in required')
    return row['username']

def update(user,job,change):
    fields=change.model_dump(exclude_unset=True,exclude={'revision'})
    if not fields or any(value is None for value in fields.values()):
        raise HTTPException(400,'Supply a case title or review status')
    with connect() as db:
        root=root_for(db,user,job)
        profile=profile_for(db,user,root,create=True)
        if profile['revision']!=change.revision:raise HTTPException(409,'Case changed. Reload before saving again.')
        changes={key:{'before':profile[key],'after':value} for key,value in fields.items() if profile[key]!=value}
        if not changes:return profile
        title=fields.get('title',profile['title']);status=fields.get('review_status',profile['review_status'])
        result=db.execute('''UPDATE case_profiles SET title=%s,review_status=%s,
            revision=revision+1,updated_at=now() WHERE root_job_id=%s AND owner=%s
            RETURNING root_job_id,title,review_status,revision,updated_at''',
            (title,status,root['id'],user)).fetchone()
        db.execute('''INSERT INTO case_events(id,root_job_id,owner,author,author_name,job_id,kind,changes)
            VALUES (%s,%s,%s,%s,%s,%s,'profile_updated',%s)''',
            (uuid4(),root['id'],user,user,author_name(db,user),job,Jsonb(changes)))
    return result

def append(user,job,entry):
    with connect() as db:
        root=root_for(db,user,job)
        profile_for(db,user,root,create=True)
        row=db.execute('''INSERT INTO case_events(id,root_job_id,owner,author,author_name,job_id,kind,body)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT (id) DO NOTHING
            RETURNING seq,id,job_id,kind,body,changes,author_name,created''',
            (entry.entry_id,root['id'],user,user,author_name(db,user),job,entry.kind,entry.body)).fetchone()
        if row:return row
        row=db.execute('''SELECT seq,id,job_id,kind,body,changes,author_name,created
            FROM case_events WHERE id=%s AND owner=%s AND root_job_id=%s''',
            (entry.entry_id,user,root['id'])).fetchone()
        if not row or str(row['job_id'])!=str(job) or row['body']!=entry.body or row['kind']!=entry.kind:
            raise HTTPException(409,'Entry identifier was already used for different content')
    return row
