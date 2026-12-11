"""Sonic World FighterZ 83 cloud account and WebSocket server."""
import argparse, json, re, secrets, sqlite3, hashlib, hmac, time, os, asyncio
from collections import defaultdict, deque
from pathlib import Path
from aiohttp import web, WSMsgType

ROOT = Path(__file__).resolve().parent
ID = re.compile(r'^[A-Za-z0-9_-]{1,80}$')
CONN = re.compile(r'^[a-f0-9]{32}$')
peers = {}
links = {}

async def send(ws, **data):
    if ws is not None and not ws.closed:
        try: await ws.send_json(data)
        except (ConnectionError, RuntimeError): pass

async def drop(cid):
    pair = links.pop(cid, None)
    if pair:
        for ws in pair: await send(ws, t='closed', c=cid)

async def relay(request):
    # Reject cross-origin browser clients. Both players open the same game URL.
    origin = request.headers.get('Origin')
    if origin and origin.split('://', 1)[-1] != request.host:
        raise web.HTTPForbidden()
    user,_ = session(request)
    ws = web.WebSocketResponse(heartbeat=25, max_msg_size=65536)
    await ws.prepare(request)
    name = None
    try:
        async for msg in ws:
            if msg.type != WSMsgType.TEXT: continue
            try: m = json.loads(msg.data)
            except (ValueError, TypeError): continue
            if not isinstance(m, dict): continue
            t = m.get('t')
            if name is None:
                if t != 'register': continue
                wanted = m.get('id') or ('guest-' + secrets.token_hex(16))
                if not isinstance(wanted, str) or not ID.fullmatch(wanted):
                    await send(ws, t='error', type='invalid-id'); continue
                if wanted.startswith('swfz-u-') and wanted != 'swfz-u-'+(user or ''):
                    await send(ws,t='error',type='forbidden-id');continue
                if wanted in peers:
                    await send(ws, t='error', type='unavailable-id'); continue
                name = wanted; peers[name] = ws
                await send(ws, t='registered', id=name); continue
            cid = m.get('c')
            if not isinstance(cid, str) or not CONN.fullmatch(cid): continue
            if t == 'connect':
                target = m.get('peer')
                other = peers.get(target) if isinstance(target, str) else None
                if other is None or other is ws or other.closed:
                    await send(ws, t='error', type='peer-unavailable', message=str(target), c=cid); continue
                if cid in links or sum(ws in pair for pair in links.values()) >= 64: continue
                links[cid] = (ws, other)
                # Open the dialing end first so the receiving end's initial hello cannot be lost.
                await send(ws, t='connected', c=cid)
                await send(other, t='incoming', c=cid, peer=name)
            elif cid in links and ws in links[cid]:
                if t == 'close': await drop(cid)
                elif t == 'data':
                    a, b = links[cid]
                    await send(b if ws is a else a, t='data', c=cid, d=m.get('d'))
    finally:
        if name and peers.get(name) is ws: peers.pop(name, None)
        for cid, pair in list(links.items()):
            if ws in pair: await drop(cid)
    return ws

KEYS={'swf_options','swf_wallet','swf_tutorial','swf_story_saves'}
NAME=re.compile(r'^[A-Za-z0-9_]{3,16}$')
COOKIE='swf83_session'
TTL=30*86400

def db(req): return req.app['db']
def digest(t): return hashlib.sha256(t.encode()).hexdigest()
def password(p,s): return hashlib.scrypt(p.encode(),salt=s,n=32768,r=8,p=1,dklen=32,maxmem=64*1024*1024)
def session(req):
    t=req.cookies.get(COOKIE,'')
    if not t or len(t)>128:return None,None
    d=digest(t);r=db(req).execute('SELECT username FROM sessions WHERE token=? AND expires>?',(d,time.time())).fetchone()
    return (r[0],d) if r else (None,None)
def profile(req,u):
    r=db(req).execute('SELECT name,data,meta,created FROM accounts WHERE username=?',(u,)).fetchone()
    return dict(k=u,name=r[0],data=json.loads(r[1]),created=r[3],**json.loads(r[2])) if r else None
def err(msg,status=400):return web.json_response({'error':msg},status=status)
def data_value(k,v):
    if k not in KEYS:raise ValueError()
    if v is None:return v
    if not isinstance(v,str) or len(v)>500000:raise ValueError()
    obj=json.loads(v)
    if k=='swf_story_saves':
        if not isinstance(obj,list) or len(obj)!=3:raise ValueError()
    elif not isinstance(obj,dict):raise ValueError()
    return v
def picture(p):return p if isinstance(p,str) and len(p)<30000 and re.fullmatch(r'data:image/jpeg;base64,[A-Za-z0-9+/=]+',p) else ''
def metadata(v):
    if not isinstance(v,dict):raise ValueError()
    out={'pfp':picture(v.get('pfp'))}
    for k in ['friends','inc']:
        a=v.get(k,[])
        if not isinstance(a,list) or len(a)>300:raise ValueError()
        out[k]=[]
        for f in a:
            if not isinstance(f,dict) or not isinstance(f.get('k'),str) or not NAME.fullmatch(f['k']):raise ValueError()
            n=f.get('n');key=f['k'].lower()
            out[k].append(dict(k=key,n=n if isinstance(n,str) and n.lower()==key else key,pfp=picture(f.get('pfp'))))
    for k in ['out','acks']:
        a=v.get(k,[])
        if not isinstance(a,list) or len(a)>300 or any(not isinstance(x,str) or not NAME.fullmatch(x) for x in a):raise ValueError()
        out[k]=list(dict.fromkeys(x.lower() for x in a))
    return out
async def api(req):
    origin=req.headers.get('Origin')
    if (origin and origin.split('://',1)[-1]!=req.host) or req.headers.get('Sec-Fetch-Site')=='cross-site' or req.content_type!='application/json':return err('Invalid origin or request.',403)
    try:b=await req.json()
    except Exception:return err('Invalid JSON.')
    if not isinstance(b,dict):return err('Invalid request.')
    action=req.match_info['action'];c=db(req);u,d=session(req)
    if action in ('signup','login'):
        name,pw=b.get('username'),b.get('password')
        if not isinstance(name,str) or not NAME.fullmatch(name) or not isinstance(pw,str) or not 1<=len(pw)<=64:return err('Invalid username or password.')
        key=name.lower();now=time.monotonic();h=req.app['attempts'][req.remote or 'unknown']
        while h and h[0]<now-60:h.popleft()
        if len(h)>=20:return err('Too many attempts. Try again in a minute.',429)
        h.append(now)
        if action=='signup':
            if len(pw)<8:return err('Choose a password with at least 8 characters.')
            v=b.get('data',{})
            if not isinstance(v,dict):return err('Invalid save data.')
            try:v={k:data_value(k,x) for k,x in v.items()}
            except (ValueError,TypeError):return err('Invalid save data.')
            salt=secrets.token_bytes(16);ph=await asyncio.to_thread(password,pw,salt)
            try:
                with c:c.execute('INSERT INTO accounts VALUES(?,?,?,?,?,?,?)',(key,name,salt,ph,json.dumps(v),json.dumps(metadata({})),int(time.time()*1000)))
            except sqlite3.IntegrityError:return err('That username is already taken.',409)
        else:
            r=c.execute('SELECT salt,password FROM accounts WHERE username=?',(key,)).fetchone();ph=await asyncio.to_thread(password,pw,r[0] if r else b'0'*16)
            if not r or not hmac.compare_digest(ph,r[1]):return err('Incorrect username or password.',401)
        token=secrets.token_urlsafe(32)
        with c:
            if d:c.execute('DELETE FROM sessions WHERE token=?',(d,))
            c.execute('DELETE FROM sessions WHERE expires<=?',(time.time(),));c.execute('INSERT INTO sessions VALUES(?,?,?)',(digest(token),key,time.time()+TTL))
        r=web.json_response({'ok':True});r.set_cookie(COOKIE,token,max_age=TTL,httponly=True,samesite='Strict',secure=req.app['secure'] or req.secure,path='/');return r
    if not u:return err('Please log in again.',401)
    if action=='logout':
        with c:c.execute('DELETE FROM sessions WHERE token=?',(d,))
        r=web.json_response({'ok':True});r.del_cookie(COOKIE,path='/');return r
    if action=='save':
        changes=b.get('changes')
        if not isinstance(changes,dict) or not changes or len(changes)>5:return err('Invalid save data.')
        try:
            clean={}
            for k,item in changes.items():
                if not isinstance(item,dict) or type(item.get('seq')) is not int or not 0<item['seq']<2**53:raise ValueError()
                clean[k]=(item['seq'],metadata(item.get('value')) if k=='meta' else data_value(k,item.get('value')))
        except (ValueError,TypeError):return err('Invalid save data.')
        with c:
            data,meta=map(json.loads,c.execute('SELECT data,meta FROM accounts WHERE username=?',(u,)).fetchone())
            for k,(seq,v) in clean.items():
                last=c.execute('SELECT seq FROM versions WHERE token=? AND key=?',(d,k)).fetchone()
                if last and last[0]>=seq:continue
                if k=='meta':meta=v
                else:data[k]=v
                c.execute('INSERT INTO versions VALUES(?,?,?) ON CONFLICT(token,key) DO UPDATE SET seq=excluded.seq',(d,k,seq))
            c.execute('UPDATE accounts SET data=?,meta=? WHERE username=?',(json.dumps(data),json.dumps(meta),u))
        return web.json_response({'ok':True})
    return err('Unknown endpoint.',404)
async def game(req):
    u,d=session(req);seq=db(req).execute('SELECT coalesce(max(seq),0) FROM versions WHERE token=?',(d,)).fetchone()[0] if d else 0
    boot=json.dumps(dict(profile=profile(req,u) if u else None,seq=seq),ensure_ascii=True).replace('<','\\u003c')
    script=('<script>window.SWF_RELAY=true;window.SWF_BOOT='+boot+';</script>').encode()
    html=req.app['game'].replace(b'<title>Sonic World FighterZ</title>',b'<title>Sonic World FighterZ</title>'+script,1)
    return web.Response(body=html,content_type='text/html',charset='utf-8',headers={'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer'})
def make_app(database=None,secure=False):
    path=database or os.getenv('SWF_DB',str(ROOT/'data'/'swf.sqlite3'))
    if path!=':memory:':Path(path).parent.mkdir(parents=True,exist_ok=True)
    c=sqlite3.connect(path);c.execute('PRAGMA journal_mode=WAL');c.execute('PRAGMA foreign_keys=ON')
    c.executescript('''CREATE TABLE IF NOT EXISTS accounts(username TEXT PRIMARY KEY,name TEXT NOT NULL,salt BLOB NOT NULL,password BLOB NOT NULL,data TEXT NOT NULL,meta TEXT NOT NULL,created INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,username TEXT NOT NULL REFERENCES accounts(username),expires REAL NOT NULL);
    CREATE TABLE IF NOT EXISTS versions(token TEXT REFERENCES sessions(token) ON DELETE CASCADE,key TEXT,seq INTEGER,PRIMARY KEY(token,key));''')
    app=web.Application(client_max_size=12*1024*1024);app['game']=(ROOT/'Sonic_World_FighterZ_83.html').read_bytes();app['db']=c;app['secure']=secure;app['attempts']=defaultdict(deque)
    async def close(app):app['db'].close()
    app.on_cleanup.append(close);app.router.add_get('/',game);app.router.add_get('/Sonic_World_FighterZ_83.html',game);app.router.add_get('/relay',relay);app.router.add_post('/api/{action}',api);return app
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--host',default='127.0.0.1');p.add_argument('--port',type=int,default=int(os.getenv('PORT','8080')));p.add_argument('--db');p.add_argument('--secure-cookie',action='store_true',default=os.getenv('SWF_SECURE_COOKIE')=='1');a=p.parse_args();web.run_app(make_app(a.db,a.secure_cookie),host=a.host,port=a.port)
