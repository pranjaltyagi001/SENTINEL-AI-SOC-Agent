import hashlib,hmac,secrets,os,jwt
from datetime import datetime,timezone,timedelta
from fastapi import HTTPException, Depends
from fastapi.security import OAuth2PasswordBearer
from app.core.db import Session,User,ROOT
path=ROOT/'.jwt-secret'
if not os.getenv('SENTINEL_SECRET') and not path.exists():
    try:
        fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        with os.fdopen(fd,'w') as f:f.write(secrets.token_hex(48))
    except FileExistsError:pass
SECRET=os.getenv('SENTINEL_SECRET') or path.read_text()

def hash_password(p):
    salt=secrets.token_hex(16); return salt+':'+hashlib.pbkdf2_hmac('sha256',p.encode(),bytes.fromhex(salt),600000).hex()
def verify(p,h):
    salt,digest=h.split(':'); return hmac.compare_digest(hashlib.pbkdf2_hmac('sha256',p.encode(),bytes.fromhex(salt),600000).hex(),digest)
def token(u):return jwt.encode({'sub':str(u.id),'exp':datetime.now(timezone.utc)+timedelta(hours=2)},SECRET,algorithm='HS256')
def identity(t):
    try:
        uid=int(jwt.decode(t,SECRET,algorithms=['HS256'])['sub'])
        with Session() as s:
            u=s.get(User,uid)
            if u:return u
    except (jwt.PyJWTError,ValueError,KeyError):pass
    raise HTTPException(401,'Invalid or expired session')
def current(t:str=Depends(OAuth2PasswordBearer(tokenUrl='/api/login'))):return identity(t)
