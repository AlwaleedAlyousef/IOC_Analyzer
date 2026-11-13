"""Authenticated same-case snapshot comparison with no writes or provider calls."""
from fastapi import HTTPException
from .db import connect
from .case_workflow import root_for
from ioc_analyzer.comparison import compare


def read(user,job,baseline=None,indicator_page=0,event_page=0):
    with connect() as db:
        db.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY')
        current=db.execute('SELECT id,parent_id,created,message_name,message,dns,proxy,report FROM jobs WHERE id=%s AND owner=%s',(job,user)).fetchone()
        if not current:raise HTTPException(404,'Investigation not found')
        base_id=baseline or current['parent_id']
        if base_id is None:raise HTTPException(409,'Choose another saved version from the same case')
        if base_id==job:raise HTTPException(422,'Choose two different investigation versions')
        before=db.execute('SELECT id,parent_id,created,message_name,message,dns,proxy,report FROM jobs WHERE id=%s AND owner=%s',(base_id,user)).fetchone()
        if not before:raise HTTPException(404,'Investigation not found')
        root=root_for(db,user,job)
        if root_for(db,user,base_id)['id']!=root['id']:raise HTTPException(409,'Only linked versions of the same case can be compared')
        if current['report'] is None or before['report'] is None:raise HTTPException(409,'Both versions need saved reports before comparison')
    try:result=compare(before,current,indicator_page,event_page)
    except (ValueError,KeyError,IndexError,TypeError,AttributeError) as error:
        raise HTTPException(409,'Saved evidence is incomplete or unsupported for comparison') from error
    return dict(case_id=str(root['id']),**result)
