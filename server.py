import os, re, sqlite3, secrets, hashlib, time, json
from pathlib import Path
from contextlib import contextmanager
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import FileResponse, JSONResponse
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from pydantic import BaseModel, Field

ROOT=Path(__file__).resolve().parent
DB=Path(os.environ.get('AGRI_DB',str(ROOT/'private'/'accounts.sqlite3')))
DB.parent.mkdir(parents=True,exist_ok=True)
SECURE=os.environ.get('AGRI_HTTPS','0')=='1'
COOKIE='agri_session'
TTL=7*86400
ph=PasswordHasher(time_cost=3,memory_cost=65536,parallelism=2)
DUMMY=ph.hash(secrets.token_urlsafe(24))
@contextmanager
def db():
    c=sqlite3.connect(DB,timeout=10);c.row_factory=sqlite3.Row
    c.execute('PRAGMA foreign_keys=ON')
    try:
        yield c
        c.commit()
    except Exception:
        c.rollback();raise
    finally:c.close()
with db() as c:
    c.executescript('''CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, phone TEXT UNIQUE NOT NULL, name TEXT NOT NULL, address TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('farmer','shop')), password_hash TEXT NOT NULL, farm TEXT NOT NULL DEFAULT '{}');
CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS saved(user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,shop TEXT NOT NULL,item TEXT NOT NULL,horizon INTEGER NOT NULL,created INTEGER NOT NULL,PRIMARY KEY(user_id,shop,item,horizon));
CREATE TABLE IF NOT EXISTS attempts(key TEXT PRIMARY KEY,window INTEGER NOT NULL,count INTEGER NOT NULL);''')
if os.name!='nt':
    if DB.parent == ROOT/'private': DB.parent.chmod(0o700)
    DB.chmod(0o600)
app=FastAPI(title='AgriDemand account service',docs_url=None,redoc_url=None,openapi_url=None)
@app.middleware('http')
async def protections(req:Request,call_next):
    if req.method not in ('GET','HEAD','OPTIONS'):
        if req.headers.get('x-agri-request')!='1' or not req.headers.get('content-type','').startswith('application/json'):
            return JSONResponse({'detail':'Invalid request'},status_code=403)
        origin=req.headers.get('origin')
        allowed=os.environ.get('AGRI_ORIGIN',str(req.base_url).rstrip('/'))
        if origin and origin!=allowed:return JSONResponse({'detail':'Invalid origin'},status_code=403)
        if req.headers.get('sec-fetch-site')=='cross-site':return JSONResponse({'detail':'Invalid origin'},status_code=403)
        try:
            if int(req.headers.get('content-length','0'))>16384:return JSONResponse({'detail':'Request too large'},status_code=413)
        except ValueError:return JSONResponse({'detail':'Invalid request'},status_code=400)
    res=await call_next(req)
    res.headers['Cache-Control']='no-store';res.headers['X-Content-Type-Options']='nosniff';res.headers['Referrer-Policy']='no-referrer';res.headers['X-Frame-Options']='DENY'
    res.headers['Content-Security-Policy']="default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    if SECURE:res.headers['Strict-Transport-Security']='max-age=31536000'
    return res
class Login(BaseModel):
    phone:str=Field(min_length=11,max_length=18)
    password:str=Field(min_length=1,max_length=128)
class Register(Login):
    name:str=Field(min_length=2,max_length=100)
    address:str=Field(min_length=3,max_length=250)
    role:str='farmer'
class Profile(BaseModel):
    name:str=Field(min_length=2,max_length=100)
    address:str=Field(min_length=3,max_length=250)
class Farm(BaseModel):
    district:str=Field(min_length=1,max_length=80)
    upazila:str=Field(min_length=1,max_length=80)
    area:float=Field(gt=0,le=1000000)
    soil:str
    irrigation:str
class Saved(BaseModel):
    s:str=Field(pattern=r'^SHOP\d{3}$')
    i:str=Field(pattern=r'^ITEM\d{3}$')
    h:int

def phone_norm(p):
    p=p.translate(str.maketrans('০১২৩৪৫৬৭৮৯','0123456789')).replace(' ','').replace('-','')
    if p.startswith('+880'):p='0'+p[4:]
    if not re.fullmatch(r'01[3-9]\d{8}',p,re.ASCII):raise HTTPException(422,'Enter a valid Bangladesh mobile number')
    return p

def text_clean(s,minimum):
    s=s.strip()
    if len(s)<minimum or any(ord(x)<32 for x in s):raise HTTPException(422,'Please complete the required fields')
    return s

def digest(t):return hashlib.sha256(t.encode()).hexdigest()
def public(u):return {k:u[k] for k in ['name','phone','address','role']}|{'farm':json.loads(u['farm'])}
def user(req):
    token=req.cookies.get(COOKIE,'')
    with db() as c:
        u=c.execute('SELECT u.* FROM users u JOIN sessions s ON u.id=s.user_id WHERE s.token_hash=? AND s.expires>?',(digest(token),int(time.time()))).fetchone()
    if u is None:raise HTTPException(401,'Please sign in')
    return u

def limit(req,kind,phone,maximum):
    now=int(time.time()); window=now//900
    ip=req.client.host if req.client else 'unknown'
    keys=[digest(kind+':ip:'+ip),digest(kind+':phone:'+phone)]
    with db() as c:
        c.execute('BEGIN IMMEDIATE');c.execute('DELETE FROM attempts WHERE window<?',(window-2,))
        for k in keys:
            row=c.execute('SELECT window,count FROM attempts WHERE key=?',(k,)).fetchone()
            if row and row['window']==window and row['count']>=maximum:raise HTTPException(429,'Too many attempts. Try again later')
        for k in keys:c.execute('INSERT INTO attempts VALUES(?,?,1) ON CONFLICT(key) DO UPDATE SET count=CASE WHEN window=excluded.window THEN count+1 ELSE 1 END,window=excluded.window',(k,window))

def session(req,u):
    t=secrets.token_urlsafe(32); now=int(time.time())
    with db() as c:
        c.execute('DELETE FROM sessions WHERE expires<=? OR token_hash=?',(now,digest(req.cookies.get(COOKIE,''))))
        c.execute('INSERT INTO sessions VALUES(?,?,?)',(digest(t),u['id'],now+TTL))
    res=JSONResponse(public(u));res.set_cookie(COOKIE,t,max_age=TTL,httponly=True,secure=SECURE,samesite='strict',path='/');return res
@app.get('/')
def index():return FileResponse(ROOT/'index.html')
@app.post('/api/register')
def register(req:Request,p:Register):
    phone=phone_norm(p.phone);limit(req,'register',phone,10)
    if len(p.password)<8:raise HTTPException(422,'Use at least 8 password characters')
    if p.role not in ('farmer','shop'):raise HTTPException(422,'Choose farmer or shopkeeper')
    name=text_clean(p.name,2);address=text_clean(p.address,3); hashed=ph.hash(p.password)
    with db() as c:
        try:
            cur=c.execute('INSERT INTO users(phone,name,address,role,password_hash) VALUES(?,?,?,?,?)',(phone,name,address,p.role,hashed))
        except sqlite3.IntegrityError:raise HTTPException(409,'Unable to create account. Try signing in')
        u=c.execute('SELECT * FROM users WHERE id=?',(cur.lastrowid,)).fetchone()
    return session(req,u)
@app.post('/api/login')
def login(req:Request,p:Login):
    phone=phone_norm(p.phone);limit(req,'login',phone,10)
    with db() as c:u=c.execute('SELECT * FROM users WHERE phone=?',(phone,)).fetchone()
    try:valid=ph.verify(u['password_hash'] if u else DUMMY,p.password)
    except VerificationError:valid=False
    if not u or not valid:raise HTTPException(401,'Incorrect mobile number or password')
    return session(req,u)
@app.get('/api/me')
def me(req:Request):return public(user(req))
@app.post('/api/logout')
def logout(req:Request):
    with db() as c:c.execute('DELETE FROM sessions WHERE token_hash=?',(digest(req.cookies.get(COOKIE,'')),))
    res=JSONResponse({'ok':True});res.delete_cookie(COOKIE,path='/',httponly=True,samesite='strict',secure=SECURE);return res
@app.post('/api/profile')
def profile(req:Request,p:Profile):
    u=user(req)
    with db() as c:
        c.execute('UPDATE users SET name=?,address=? WHERE id=?',(text_clean(p.name,2),text_clean(p.address,3),u['id']))
        return public(c.execute('SELECT * FROM users WHERE id=?',(u['id'],)).fetchone())
@app.post('/api/farm')
def farm(req:Request,p:Farm):
    u=user(req)
    if p.soil not in ('Unknown','Loam','Clay','Sandy','Silt') or p.irrigation not in ('Available','Seasonal','Not available'):raise HTTPException(422,'Invalid farm details')
    data=p.model_dump() if hasattr(p,'model_dump') else p.dict()
    with db() as c:c.execute('UPDATE users SET farm=? WHERE id=?',(json.dumps(data,ensure_ascii=False),u['id']))
    return {'ok':True}
@app.get('/api/saved')
def saved(req:Request):
    u=user(req)
    with db() as c:return [dict(x) for x in c.execute('SELECT shop AS s,item AS i,horizon AS h FROM saved WHERE user_id=? ORDER BY created DESC',(u['id'],))]
@app.post('/api/saved')
def save(req:Request,p:Saved):
    u=user(req)
    if not 1<=int(p.s[4:])<=10 or not 1<=int(p.i[4:])<=56 or p.h not in (1,3,6,12):raise HTTPException(422,'Invalid selection')
    with db() as c:c.execute('INSERT OR REPLACE INTO saved VALUES(?,?,?,?,?)',(u['id'],p.s,p.i,p.h,int(time.time())))
    return {'ok':True}
@app.post('/api/saved/clear')
def clear(req:Request):
    u=user(req)
    with db() as c:c.execute('DELETE FROM saved WHERE user_id=?',(u['id'],))
    return {'ok':True}
@app.post('/api/account/delete')
def delete(req:Request,p:Login):
    u=user(req)
    limit(req,'delete',u['phone'],10)
    try:valid=phone_norm(p.phone)==u['phone'] and ph.verify(u['password_hash'],p.password)
    except VerificationError:valid=False
    if not valid:raise HTTPException(401,'Incorrect mobile number or password')
    with db() as c:c.execute('DELETE FROM users WHERE id=?',(u['id'],))
    res=JSONResponse({'ok':True});res.delete_cookie(COOKIE,path='/',secure=SECURE,httponly=True,samesite='strict');return res
if __name__=='__main__':
    import uvicorn
    uvicorn.run(app,host='127.0.0.1',port=int(os.environ.get('AGRI_PORT','8000')))
