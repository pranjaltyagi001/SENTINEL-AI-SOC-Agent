import os,tempfile
os.environ['SENTINEL_DB']='sqlite:///'+tempfile.mktemp(suffix='.db')
from fastapi.testclient import TestClient
from main import app
c=TestClient(app)
def test_workflow():
    assert c.get('/health').status_code==200
    assert c.get('/api/dashboard').status_code==401
    p={'email':'analyst@example.test','password':'test-password-123'}
    r=c.post('/api/register',json=p);assert r.status_code==200,r.text
    h={'Authorization':'Bearer '+c.post('/api/login',json=p).json()['token']}
    assert c.post('/api/login',json={**p,'password':'wrong-password'}).status_code==401
    r=c.post('/api/upload',headers=h,files={'file':('sample.csv','ip,failures,requests,bytes\n192.0.2.66,20,2000,2000000\n','text/csv')});assert r.status_code==200,r.text
    assert c.get('/api/dashboard',headers=h).json()['critical']==1
    i=c.get('/api/records/incidents',headers=h).json()[0]['id']
    assert c.patch(f'/api/incidents/{i}',headers=h,json={'status':'Resolved','note':'Verified synthetic test'}).status_code==200
    assert c.post('/api/chat',headers=h,json={'question':'Summarize critical alerts'}).status_code==200
    assert c.post('/api/actions',headers=h,json={'type':'blocklist','target':'192.0.2.66'}).status_code==400
    assert c.post('/api/actions',headers=h,json={'type':'blocklist','target':'192.0.2.66','approved':True}).status_code==200
    assert c.get('/api/report/pdf',headers=h).content.startswith(b'%PDF')
    assert c.get('/api/report/csv',headers=h).status_code==200
    assert c.post('/api/intel',headers=h,json={'question':'192.0.2.66'}).json()['sample_match']
    assert c.get('/api/evaluation',headers=h).json()['synthetic_only']
    assert c.put('/api/settings',headers=h,json={'theme':'amber'}).status_code==200
    assert c.get('/api/me',headers=h).json()['settings']['theme']=='amber'
    with c.websocket_connect('/ws') as w:
        w.send_text(h['Authorization'].split()[1]);assert len(w.receive_json())==1
    assert c.post('/api/upload',headers=h,files={'file':('bad.json','not-json')}).status_code==422
    assert c.delete('/api/reset?confirm=RESET',headers=h).status_code==200
    assert c.get('/api/dashboard',headers=h).json()['events']==0
