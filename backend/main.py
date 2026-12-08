from fastapi import FastAPI, HTTPException, Depends, UploadFile, File, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import select, delete
from app.core.db import Base,engine,Session,User,Record
from app.core.auth import hash_password,verify,token,current,identity
from app.services.detection import normalize,detect
from app.ml.pipeline import evaluate
from datetime import datetime,timezone,timedelta
import asyncio,csv,io,json,os,random,re,ipaddress
from reportlab.pdfgen import canvas
Base.metadata.create_all(engine)
app=FastAPI(title='SENTINEL AI')
app.add_middleware(CORSMiddleware,allow_origins=[os.getenv('SENTINEL_ORIGIN','http://localhost:5173'),'http://127.0.0.1:5173'],allow_methods=['*'],allow_headers=['*'])
def now():return datetime.now(timezone.utc).isoformat()
def add(s,u,k,d):
    r=Record(owner=u,kind=k,data=d,created=now());s.add(r);s.flush();return pack(r)
def pack(r):return {'id':r.id,'timestamp':r.created,**r.data}
def rows(s,u,k):return [pack(r) for r in s.scalars(select(Record).where(Record.owner==u,Record.kind==k).order_by(Record.id.desc())).all()]
def get(s,u,k,i):
    r=s.get(Record,i)
    if not r or r.owner!=u or r.kind!=k:raise HTTPException(404,'Not found')
    return r
class Credentials(BaseModel):
    email:str=Field(min_length=3,max_length=254)
    password:str=Field(min_length=8,max_length=128)
@app.get('/health')
def health():return {'status':'ok'}
@app.post('/api/register')
def register(c:Credentials):
    email=c.email.strip().lower()
    if not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+',email):raise HTTPException(422,'Invalid email')
    with Session.begin() as s:
        if s.scalar(select(User).where(User.email==email)):raise HTTPException(409,'Account exists')
        u=User(email=email,password=hash_password(c.password),role='analyst',settings={});s.add(u);s.flush();return {'token':token(u)}
@app.post('/api/login')
def login(c:Credentials):
    with Session() as s:
        u=s.scalar(select(User).where(User.email==c.email.strip().lower()))
        if not u or not verify(c.password,u.password):raise HTTPException(401,'Invalid credentials')
        return {'token':token(u)}
@app.get('/api/me')
def me(u=Depends(current)):return {'email':u.email,'role':u.role,'settings':u.settings}
def ingest(s,u,events):
    recent=rows(s,u.id,'events')[:2000]; results=[]
    for e in events:
        event=add(s,u.id,'events',e); alert=detect(e,recent,u.settings.get('sensitivity',50));recent.insert(0,event)
        if alert:
            a=add(s,u.id,'alerts',{**alert,'event_id':event['id']});results.append(a);add(s,u.id,'notifications',{'message':a['category'],'alert_id':a['id']})
            if a['score']>=60:add(s,u.id,'incidents',{'alert_id':a['id'],'event_id':event['id'],'title':a['category'],'priority':a['severity'],'status':'New','assignee':'','notes':[]})
    return results
@app.post('/api/upload')
async def upload(file:UploadFile=File(...),u=Depends(current)):
    raw=await file.read(2_000_001)
    if len(raw)>2_000_000:raise HTTPException(413,'File too large')
    try:
        text=raw.decode('utf-8-sig');name=file.filename or '';ext=name.rsplit('.',1)[-1].lower()
        if ext=='csv':data=list(csv.DictReader(io.StringIO(text)))
        elif ext=='json':data=json.loads(text)
        elif ext=='txt':data=[json.loads(line) for line in text.splitlines() if line.strip()]
        else:raise ValueError('Unsupported extension')
        if not isinstance(data,list) or not 1<=len(data)<=5000:raise ValueError('Expected 1–5000 records')
        events=[normalize(x) for x in data if isinstance(x,dict)]
        if len(events)!=len(data):raise ValueError('Invalid record')
    except (ValueError,TypeError,UnicodeError,AttributeError) as e:raise HTTPException(422,str(e))
    with Session.begin() as s:
        alerts=ingest(s,u,events);add(s,u.id,'uploads',{'name':name,'count':len(events)});return {'events':len(events),'alerts':len(alerts)}
@app.post('/api/simulate')
def simulate(u=Depends(current)):
    suspicious=random.random()<.35
    e=normalize({'ip':f'192.0.2.{random.randint(1,20)}','type':'authentication','failures':random.randint(8,20) if suspicious else 0,'requests':random.randint(1000,3000) if suspicious else 20,'bytes':random.randint(100,30000),'account':'demo-user'})
    with Session.begin() as s:return {'alerts':ingest(s,u,[e])}
@app.get('/api/dashboard')
def dashboard(u=Depends(current)):
    with Session() as s:
        events=rows(s,u.id,'events');alerts=rows(s,u.id,'alerts');inc=rows(s,u.id,'incidents');active=[i for i in inc if i['status'] not in ['Resolved','False Positive']];critical=[a for a in alerts if a['severity']=='Critical']; return {'events':len(events),'alerts':len(alerts),'critical':len(critical),'resolved':sum(i['status']=='Resolved' for i in inc),'active':len(active),'ips':len(set(a['source'] for a in alerts)),'score':max(0,100-sum(10 if i['priority']=='Critical' else 5 for i in active)),'severity':[{'name':k,'value':sum(a['severity']==k for a in alerts)} for k in ['Low','Medium','High','Critical']],'recent':events[:15]}
@app.get('/api/records/{kind}')
def records(kind:str,u=Depends(current)):
    if kind not in ['events','alerts','incidents','uploads','notifications','actions','audit','chat','indicators']:raise HTTPException(404)
    with Session() as s:return rows(s,u.id,kind)
class Update(BaseModel):
    status:str|None=None
    priority:str|None=None
    assignee:str|None=Field(None,max_length=100)
    note:str|None=Field(None,max_length=2000)
@app.patch('/api/incidents/{i}')
def update(i:int,b:Update,u=Depends(current)):
    with Session.begin() as s:
        r=get(s,u.id,'incidents',i);d=dict(r.data)
        if b.status and b.status not in ['New','Investigating','Contained','Resolved','False Positive']:raise HTTPException(422,'Invalid status')
        if b.priority and b.priority not in ['Low','Medium','High','Critical']:raise HTTPException(422,'Invalid priority')
        for k in ['status','priority','assignee']:
            if getattr(b,k) is not None:d[k]=getattr(b,k)
        if b.note:d['notes']=[*d['notes'],{'text':b.note,'author':u.email,'timestamp':now()}]
        r.data=d;add(s,u.id,'audit',{'message':f'Incident {i} updated','changes':b.model_dump(exclude_none=True)});return pack(r)
class Query(BaseModel):
    question:str=Field(min_length=1,max_length=2000)
@app.post('/api/chat')
def chat(b:Query,u=Depends(current)):
    with Session.begin() as s:
        a=rows(s,u.id,'alerts');inc=rows(s,u.id,'incidents');q=b.question.lower(); selected=[x for x in a if 'critical' not in q or x['severity']=='Critical']
        if 'today' in q:selected=[x for x in selected if x['timestamp'][:10]==now()[:10]]
        match=re.search(r'(?:alert|event)\s*#?(\d+)',q)
        if match:selected=[x for x in a if x['id']==int(match[1]) or x['event_id']==int(match[1])]
        if 'secure' in q or 'mitigation' in q:answer='Enable MFA, patch systems, enforce least privilege, review authentication logs and validate alerts before containment.'
        elif 'incident' in q:answer=f'{len(inc)} stored incidents. '+ '; '.join(f"#{x['id']} {x['priority']} {x['title']} ({x['status']})" for x in sorted(inc,key=lambda x:['Low','Medium','High','Critical'].index(x['priority']),reverse=True)[:5])
        else:answer=f'{len(selected)} matching suspected alerts. '+ '; '.join(f"#{x['id']} {x['severity']}: {x['explanation']} (risk {x['score']}/100). {x['recommendation']}" for x in selected[:5])
        add(s,u.id,'chat',{'question':b.question,'answer':answer});return {'answer':answer,'mode':'Local deterministic assistant'}
@app.post('/api/intel')
def intel(b:Query,u=Depends(current)):
    value=b.question.strip(); match=value.lower() in ['malicious.example.invalid','192.0.2.66','0'*64]
    try:typ='IP address';ipaddress.ip_address(value)
    except ValueError:typ='Hash' if re.fullmatch('[a-fA-F0-9]{64}',value) else 'Domain / URL'
    return {'indicator':value,'type':typ,'sample_match':match,'source':'Synthetic local indicators only','recommendation':'Review internal logs; no external reputation verification performed.'}
class Action(BaseModel):
    type:str
    target:str=Field(min_length=1,max_length=250)
    approved:bool=False
@app.post('/api/actions')
def action(b:Action,u=Depends(current)):
    if not b.approved:raise HTTPException(400,'Explicit approval required')
    if b.type not in ['blocklist','flag','task','notify']:raise HTTPException(422,'Unsupported action')
    with Session.begin() as s:
        a=add(s,u.id,'actions',{'type':b.type,'target':b.target,'status':'Simulated applied'});add(s,u.id,'audit',{'message':f'Simulated {b.type}: {b.target}'});add(s,u.id,'notifications',{'message':f'Simulated {b.type}: {b.target}'});return a
class Settings(BaseModel):
    theme:str='green'
    sensitivity:int=Field(50,ge=0,le=100)
    reduced_motion:bool=False
    notifications:bool=True
    interval:int=Field(3,ge=1,le=60)
@app.put('/api/settings')
def settings(b:Settings,u=Depends(current)):
    if b.theme not in ['green','amber']:raise HTTPException(422,'Invalid theme')
    with Session.begin() as s:s.get(User,u.id).settings=b.model_dump();return b
@app.post('/api/password')
def password(b:Credentials,u=Depends(current)):
    with Session.begin() as s:
        x=s.get(User,u.id)
        if not verify(b.email,x.password):raise HTTPException(403,'Current password incorrect')
        x.password=hash_password(b.password);return {'ok':True}
@app.delete('/api/reset')
def reset(confirm:str,u=Depends(current)):
    if confirm!='RESET':raise HTTPException(400,'Confirmation required')
    with Session.begin() as s:s.execute(delete(Record).where(Record.owner==u.id));return {'ok':True}
@app.get('/api/evaluation')
def evaluation(u=Depends(current)):return evaluate()
@app.get('/api/report/{fmt}')
def report(fmt:str,days:int=7,incident:int|None=None,u=Depends(current)):
    with Session() as s:
        cutoff=(datetime.now(timezone.utc)-timedelta(days=max(1,min(days,365)))).isoformat();data=[x for x in rows(s,u.id,'alerts') if x['timestamp']>=cutoff]
        if incident is not None:data=[pack(get(s,u.id,'incidents',incident))]
    if fmt=='csv':
        f=io.StringIO();w=csv.writer(f);w.writerow(['ID','Timestamp','Details']);
        for x in data:w.writerow([x['id'],x['timestamp'],json.dumps(x)])
        return StreamingResponse(iter([f.getvalue()]),media_type='text/csv',headers={'Content-Disposition':'attachment; filename=sentinel.csv'})
    if fmt!='pdf':raise HTTPException(404)
    from textwrap import wrap
    f=io.BytesIO();c=canvas.Canvas(f);c.setTitle('SENTINEL security report');y=790;c.drawString(45,y,'SENTINEL | Security report (suspected alerts)');y-=30
    for x in data:
        for line in wrap(json.dumps(x,ensure_ascii=True),95):
            if y<50:c.showPage();y=790
            c.setFont('Helvetica',9);c.drawString(45,y,line);y-=13
        y-=10
    c.save();return StreamingResponse(iter([f.getvalue()]),media_type='application/pdf',headers={'Content-Disposition':'attachment; filename=sentinel.pdf'})
@app.websocket('/ws')
async def ws(w:WebSocket):
    await w.accept()
    try:
        t=await asyncio.wait_for(w.receive_text(),timeout=5);u=identity(t)
        while True:
            with Session() as s:data=rows(s,u.id,'events')[:20]
            await w.send_json(data);await asyncio.sleep(2)
    except (WebSocketDisconnect,HTTPException,asyncio.TimeoutError):
        try:await w.close()
        except RuntimeError:pass
