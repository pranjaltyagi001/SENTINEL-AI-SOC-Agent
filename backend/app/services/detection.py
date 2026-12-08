from app.ml.pipeline import load,FEATURES
from datetime import datetime, timezone, timedelta
import ipaddress
model=load()
def normalize(raw):
    ip=str(raw.get('ip','192.0.2.1')); ipaddress.ip_address(ip)
    e={'ip':ip,'account':str(raw.get('account','unknown'))[:100],'type':str(raw.get('type','network'))[:80],'url':str(raw.get('url',''))[:500]}
    for k in FEATURES:
        v=int(raw.get(k,0));
        if not 0<=v<=10**12: raise ValueError('Invalid numeric value')
        e[k]=v
    return e

def detect(e,recent,sensitivity=50):
    evidence=[]; score=0; cutoff=(datetime.now(timezone.utc)-timedelta(minutes=5)).isoformat()
    failures=e['failures']+sum(x['failures'] for x in recent if x['ip']==e['ip'] and x.get('timestamp','')>=cutoff)
    rules=[(failures>=8,'Repeated failed authentication',55),(e['requests']>=1000,'Unusual request volume',55),(e['bytes']>=1000000,'Possible data exfiltration indicator',50),(e['file_count']>=50,'Unusual file access volume',45),(e['type']=='unauthorized','Potential unauthorized access',65),('.invalid/' in e['url'] and 'login' in e['url'],'Sample suspicious URL pattern',35)]
    for condition,label,weight in rules:
        if condition: evidence.append(label); score+=weight
    anomaly=float(model.decision_function([[e[k] for k in FEATURES]])[0]);
    if anomaly<0: score+=max(10,min(35,int(-anomaly*100)+10)); evidence.append('Isolation Forest anomaly')
    score=min(100,score); threshold=max(10,40-int(sensitivity)//2)
    if score<threshold:return None
    return {'category':evidence[0],'score':score,'severity':'Critical' if score>=85 else 'High' if score>=60 else 'Medium' if score>=35 else 'Low','evidence':evidence,'source':e['ip'],'anomaly_score':anomaly,'explanation':'; '.join(evidence),'recommendation':'Review source logs and account activity; verify authorization before containment.','status':'Suspected'}
