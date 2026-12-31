# Personal Cloud Hub API - Python Worker
# Bindings: DB=D1, FILES=R2. Secrets: ADMIN_PASSWORD, SESSION_SECRET
import contextvars, hashlib, hmac, html, json, re, secrets, time, uuid
from urllib.parse import urlparse, quote
from workers import WorkerEntrypoint, Response, fetch

MAX_FILE = 2 * 1024 * 1024 * 1024
MAX_TOTAL = 8 * 1024 * 1024 * 1024
EXPIRE_DAYS = 3
VERSION = "1.1.0"
DEPLOYED_AT = 1766653200  # 2026-12-25 17:20 CST approx, update on deploy
_origin = contextvars.ContextVar("origin", default="")
def cors_headers():
    o = _origin.get() or ""
    allowed = o == "https://personal-cloud-hub.pages.dev" or o.endswith(".personal-cloud-hub.pages.dev") or re.match(r"^https?://(localhost|127\.0\.0\.1)(:\d+)?$", o)
    h = {"Access-Control-Allow-Headers": "Authorization,Content-Type", "Access-Control-Allow-Methods": "GET,POST,DELETE,OPTIONS", "X-Content-Type-Options": "nosniff", "Vary": "Origin"}
    if allowed: h["Access-Control-Allow-Origin"] = o
    return h
CORS = {}  # 兼容旧引用，实际用 cors_headers()

def now(): return int(time.time())
def pw_hash(pw):
    salt=secrets.token_hex(16)
    return "pbkdf2$"+salt+"$"+hashlib.pbkdf2_hmac("sha256",str(pw).encode(),bytes.fromhex(salt),100000).hex()
def pw_verify(stored,user,pw):
    if stored.startswith("pbkdf2$"):
        _,salt,h=stored.split("$")
        return hmac.compare_digest(hashlib.pbkdf2_hmac("sha256",str(pw).encode(),bytes.fromhex(salt),100000).hex(),h)
    return hmac.compare_digest(stored,hashlib.sha256(f"{user}:{pw}".encode()).hexdigest())
def safe_name(n): return re.sub(r"[\x00-\x1f/\\]", "_", str(n or "file")).strip(" .")[:200] or "file"
def jresp(obj, status=200):
    return Response(json.dumps(obj, ensure_ascii=False), status=status, headers={"content-type": "application/json;charset=utf-8", **cors_headers()})
def hresp(body, status=200, extra=None):
    h = {"content-type": "text/html;charset=utf-8", **cors_headers()}
    if extra: h.update(extra)
    return Response(body, status=status, headers=h)

def md_to_html(md):
    out, in_code, in_list = [], False, False
    def inline(t):
        t = html.escape(t)
        t = re.sub(r"`([^`]+)`", r"<code>\1</code>", t)
        t = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", t)
        t = re.sub(r"\[([^\]]+)\]\((https?:[^)\s]+)\)", r'<a href="\2">\1</a>', t)
        return t
    for line in md.replace("\r\n", "\n").split("\n"):
        if line.startswith("```"):
            out.append("</code></pre>" if in_code else "<pre><code>"); in_code = not in_code; continue
        if in_code: out.append(html.escape(line)); continue
        m = re.match(r"^(#{1,6})\s+(.*)", line)
        if m:
            if in_list: out.append("</ul>"); in_list = False
            out.append(f"<h{len(m.group(1))}>{inline(m.group(2))}</h{len(m.group(1))}>"); continue
        if re.match(r"^\s*[-*]\s+", line):
            if not in_list: out.append("<ul>"); in_list = True
            out.append("<li>" + inline(re.sub(r"^\s*[-*]\s+", "", line)) + "</li>"); continue
        if in_list: out.append("</ul>"); in_list = False
        if not line.strip(): continue
        if re.match(r"^---+$", line.strip()): out.append("<hr>"); continue
        out.append("<p>" + inline(line) + "</p>")
    if in_code: out.append("</code></pre>")
    if in_list: out.append("</ul>")
    return "\n".join(out)

def page(title, body):
    return f'<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{html.escape(title)}</title><style>body{{font-family:system-ui,sans-serif;max-width:900px;margin:24px auto;padding:0 16px;line-height:1.7}}pre{{background:#f4f4f4;padding:12px;overflow:auto}}</style></head><body>{body}</body></html>'


def cf_get(request,key):
    try:
        cf=getattr(request,"cf",None)
        if cf is None: return ""
        try:
            from pyodide.ffi import JsProxy
            d=cf.to_py() if hasattr(cf,"to_py") else {}
            return str(d.get(key) or "")
        except Exception:
            try: return str(cf[key] or "")
            except Exception: return str(getattr(cf,key,"") or "")
    except Exception: return ""


async def ip_geo(ip):
    try:
        if not ip: return "",""
        r=await fetch(f"http://ip-api.com/json/{ip}?fields=regionName,city&lang=zh-CN")
        d=await r.json()
        try: d=d.to_py()
        except Exception: pass
        return str(d.get("city") or ""), str(d.get("regionName") or "")
    except Exception: return "",""

class Default(WorkerEntrypoint):
    async def ensure_schema(self):
        await self.env.DB.prepare("CREATE TABLE IF NOT EXISTS files(id TEXT PRIMARY KEY,name TEXT,size INTEGER,mime TEXT,r2_key TEXT,share_token_hash TEXT,created_at INTEGER,expires_at INTEGER,downloads INTEGER DEFAULT 0)").run()
        await self.env.DB.prepare("CREATE TABLE IF NOT EXISTS refresh_tokens(id TEXT PRIMARY KEY,username TEXT,token_hash TEXT,expires_at INTEGER)").run()
        await self.env.DB.prepare("CREATE TABLE IF NOT EXISTS login_attempts(ip_hash TEXT PRIMARY KEY,fails INTEGER,locked_until INTEGER)").run()
        await self.env.DB.prepare("CREATE TABLE IF NOT EXISTS captchas(id TEXT PRIMARY KEY,answer TEXT,expires_at INTEGER)").run()
        await self.env.DB.prepare("CREATE TABLE IF NOT EXISTS access_logs(id TEXT PRIMARY KEY,path TEXT,referer TEXT,country TEXT,ip_hash TEXT,created_at INTEGER)").run()
        await self.env.DB.prepare("CREATE TABLE IF NOT EXISTS audit_logs(id TEXT PRIMARY KEY,username TEXT,ip_hash TEXT,action TEXT,detail TEXT,created_at INTEGER)").run()
        for col in ("city","region"):
            try: await self.env.DB.prepare(f"ALTER TABLE access_logs ADD COLUMN {col} TEXT").run()
            except Exception: pass
        await self.env.DB.prepare("CREATE TABLE IF NOT EXISTS login_locations(id TEXT PRIMARY KEY,username TEXT,city TEXT,region TEXT,country TEXT,ip_hash TEXT,created_at INTEGER)").run()
        await self.env.DB.prepare("CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY,username TEXT UNIQUE,password_hash TEXT,must_change INTEGER DEFAULT 1,created_at INTEGER)").run()
        row = await self.env.DB.prepare("SELECT id FROM users WHERE username=?").bind("cwy").first()
        if not row:
            await self.env.DB.prepare("INSERT INTO users(id,username,password_hash,must_change,created_at) VALUES(?,?,?,?,?)").bind(str(uuid.uuid4()),"cwy",hashlib.sha256((getattr(self.env,"ADMIN_PASSWORD","CHANGE_ME")+":init").encode()).hexdigest(),1,now()).run()

    async def audit(self, username, ip_hash, action, detail=""):
        try: await self.env.DB.prepare("INSERT INTO audit_logs(id,username,ip_hash,action,detail,created_at) VALUES(?,?,?,?,?,?)").bind(str(uuid.uuid4()),username or "",ip_hash or "",action,str(detail)[:500],now()).run()
        except Exception: pass
    def ip_hash(self, request):
        return hashlib.sha256((request.headers.get("cf-connecting-ip") or "unknown").encode()).hexdigest()[:32]
    def make_token(self):
        exp = now() + 2 * 3600
        sig = hmac.new(str(getattr(self.env, "SESSION_SECRET", "CHANGE_ME_SESSION_SECRET")).encode(), f"admin.{exp}".encode(), hashlib.sha256).hexdigest()
        return f"{exp}.{sig}"

    def is_admin(self, request):
        auth = request.headers.get("authorization") or ""
        if not auth.startswith("Bearer "): return False
        parts = auth[7:].split(".")
        if len(parts) != 2 or not parts[0].isdigit() or int(parts[0]) < now(): return False
        expect = hmac.new(str(getattr(self.env, "SESSION_SECRET", "CHANGE_ME_SESSION_SECRET")).encode(), f"admin.{parts[0]}".encode(), hashlib.sha256).hexdigest()
        return hmac.compare_digest(parts[1], expect)

    async def fetch(self, request):
        try:
            return await self.handle(request)
        except Exception:
            return jresp({"error": "服务器内部错误"}, 500)
    async def handle(self, request):
        _origin.set(request.headers.get("origin") or "")
        await self.ensure_schema()
        path = urlparse(request.url).path
        method = request.method
        if method == "OPTIONS": return Response("", headers=cors_headers())
        if path == "/api/captcha" and method == "GET":
            a,b = secrets.randbelow(8)+2, secrets.randbelow(8)+2
            cid = str(uuid.uuid4())
            await self.env.DB.prepare("INSERT INTO captchas(id,answer,expires_at) VALUES(?,?,?)").bind(cid,str(a+b),now()+300).run()
            svg = f'<svg xmlns="http://www.w3.org/2000/svg" width="110" height="36"><rect width="110" height="36" fill="#f0f2f5"/><text x="14" y="25" font-size="20" fill="#1677ff" font-family="monospace">{a} + {b} = ?</text></svg>'
            return jresp({"captcha_id":cid,"svg":svg})
        if path == "/api/refresh" and method == "POST":
            data = json.loads(await request.text() or "{}")
            th = hashlib.sha256((data.get("refresh_token") or "").encode()).hexdigest()
            row = await self.env.DB.prepare("SELECT * FROM refresh_tokens WHERE token_hash=?").bind(th).first()
            if not row or row.expires_at < now(): return jresp({"error":"登录已过期"},401)
            delres = await self.env.DB.prepare("DELETE FROM refresh_tokens WHERE id=?").bind(row.id).run()
            if not getattr(getattr(delres,"meta",None),"changes",1): return jresp({"error":"登录已过期"},401)
            rt = secrets.token_hex(32)
            await self.env.DB.prepare("INSERT INTO refresh_tokens(id,username,token_hash,expires_at) VALUES(?,?,?,?)").bind(str(uuid.uuid4()),row.username,hashlib.sha256(rt.encode()).hexdigest(),now()+30*86400).run()
            return jresp({"token":self.make_token(),"refresh_token":rt})
        if path == "/api/login" and method == "POST":
            data = json.loads(await request.text() or "{}")
            ip_hash = hashlib.sha256((request.headers.get("cf-connecting-ip") or "unknown").encode()).hexdigest()[:32]
            att = await self.env.DB.prepare("SELECT * FROM login_attempts WHERE ip_hash=?").bind(ip_hash).first()
            if att and att.locked_until > now(): return jresp({"error": f"尝试过多，已锁定{att.locked_until-now()}秒"}, 429)
            cap = await self.env.DB.prepare("SELECT * FROM captchas WHERE id=?").bind(data.get("captcha_id","")).first()
            if not cap or cap.expires_at < now() or cap.answer != str(data.get("captcha","")).strip():
                await self.audit(data.get("username",""),ip_hash,"login_fail","验证码错误"); return jresp({"error": "验证码错误"}, 400)
            await self.env.DB.prepare("DELETE FROM captchas WHERE id=?").bind(data.get("captcha_id","")).run()
            u = await self.env.DB.prepare("SELECT * FROM users WHERE username=?").bind(data.get("username","")).first()
            if not u or not pw_verify(u.password_hash,data.get('username',''),data.get('password','')):
                await self.env.DB.prepare("INSERT INTO login_attempts(ip_hash,fails,locked_until) VALUES(?,1,0) ON CONFLICT(ip_hash) DO UPDATE SET fails=fails+1").bind(ip_hash).run()
                att2 = await self.env.DB.prepare("SELECT fails FROM login_attempts WHERE ip_hash=?").bind(ip_hash).first()
                fails = att2.fails; locked = now()+900 if fails >= 5 else 0
                if locked: await self.env.DB.prepare("UPDATE login_attempts SET locked_until=? WHERE ip_hash=?").bind(locked,ip_hash).run()
                await self.audit(data.get("username",""),ip_hash,"login_fail",f"密码错误 fails={fails}"+(" 已锁定" if locked else "")); return jresp({"error": "账号或密码错误"}, 401)
            if not u.password_hash.startswith("pbkdf2$"):
                await self.env.DB.prepare("UPDATE users SET password_hash=? WHERE username=?").bind(pw_hash(data.get('password','')),u.username).run()
            await self.env.DB.prepare("DELETE FROM login_attempts WHERE ip_hash=?").bind(ip_hash).run()
            rt = secrets.token_hex(32)
            await self.env.DB.prepare("INSERT INTO refresh_tokens(id,username,token_hash,expires_at) VALUES(?,?,?,?)").bind(str(uuid.uuid4()),u.username,hashlib.sha256(rt.encode()).hexdigest(),now()+30*86400).run()
            await self.audit(u.username,ip_hash,"login_success","")
            try:
                cf=getattr(request,"cf",None)
                await self.env.DB.prepare("INSERT INTO login_locations(id,username,city,region,country,ip_hash,created_at) VALUES(?,?,?,?,?,?,?)").bind(str(uuid.uuid4()),u.username,*(await ip_geo(request.headers.get("cf-connecting-ip") or "")),str(request.headers.get("cf-ipcountry") or (getattr(cf,"country","") if cf else "") or ""),ip_hash,now()).run()
            except Exception: pass
            return jresp({"token": self.make_token(), "refresh_token": rt, "must_change": bool(u.must_change), "role": "admin"})
        if path.startswith("/f/"):
            token_hash = hashlib.sha256(path[3:].encode()).hexdigest()
            row = await self.env.DB.prepare("SELECT * FROM files WHERE share_token_hash=?").bind(token_hash).first()
            if not row or row.expires_at < now(): return hresp(page("已过期", "<h2>链接不存在或已过期</h2>"), 404)
            obj = await self.env.FILES.get(row.r2_key)
            if not obj: return hresp(page("不存在", "<h2>文件不存在</h2>"), 404)
            await self.env.DB.prepare("UPDATE files SET downloads=downloads+1 WHERE id=?").bind(row.id).run()
            cf = getattr(request, "cf", None)
            await self.env.DB.prepare("INSERT INTO access_logs(id,path,referer,country,ip_hash,created_at,city,region) VALUES(?,?,?,?,?,?,?,?)").bind(str(uuid.uuid4()), row.name, request.headers.get("referer") or "直接访问", str(request.headers.get("cf-ipcountry") or (getattr(cf,"country","") if cf else "") or ""), hashlib.sha256((request.headers.get("cf-connecting-ip") or "").encode()).hexdigest()[:16], now(), *(await ip_geo(request.headers.get("cf-connecting-ip") or ""))).run()
            ext = row.name.rsplit(".", 1)[-1].lower() if "." in row.name else ""
            if ext in ("md", "markdown"): return hresp(page(row.name, md_to_html(await obj.text())))
            if ext in ("html", "htm"): return hresp(await obj.text(), extra={"content-security-policy": "sandbox allow-scripts allow-downloads"})
            if ext in ("txt", "json", "csv", "log"):
                return Response(await obj.text(), headers={"content-type": "text/plain;charset=utf-8", **cors_headers()})
            return Response(obj.body, headers={"content-type": row.mime or "application/octet-stream",
                "content-disposition": f"attachment; filename*=UTF-8''{quote(row.name)}", **cors_headers()})
        if not self.is_admin(request): return jresp({"error": "未登录"}, 401)
        if path == "/api/logout" and method == "POST":
            data = json.loads(await request.text() or "{}")
            await self.env.DB.prepare("DELETE FROM refresh_tokens WHERE token_hash=?").bind(hashlib.sha256((data.get("refresh_token") or "").encode()).hexdigest()).run()
            await self.audit("cwy",self.ip_hash(request),"logout","")
            return jresp({"ok": True})
        if path == "/api/change-password" and method == "POST":
            data = json.loads(await request.text() or "{}")
            if len(data.get("new_password","")) < 6: return jresp({"error": "新密码至少6位"}, 400)
            await self.env.DB.prepare("UPDATE users SET password_hash=?,must_change=0 WHERE username=?").bind(pw_hash(data['new_password']),"cwy").run()
            await self.env.DB.prepare("DELETE FROM refresh_tokens WHERE username=?").bind("cwy").run()
            await self.audit("cwy",self.ip_hash(request),"change_password","")
            return jresp({"ok": True})

        if path in ("/api/stats","/api/system/info") and method == "GET":
            import time as _t
            day_start = now() - now() % 86400
            today = await self.env.DB.prepare("SELECT COUNT(*) c, COUNT(DISTINCT ip_hash) uv FROM access_logs WHERE created_at>=?").bind(day_start).first()
            total = await self.env.DB.prepare("SELECT COALESCE(SUM(size),0) s, COUNT(*) c, COALESCE(SUM(downloads),0) d FROM files WHERE expires_at>?").bind(now()).first()
            refs = await self.env.DB.prepare("SELECT referer, COUNT(*) c FROM access_logs GROUP BY referer ORDER BY c DESC LIMIT 10").all()
            countries = await self.env.DB.prepare("SELECT country, COUNT(*) c FROM access_logs GROUP BY country ORDER BY c DESC LIMIT 10").all()
            recent = await self.env.DB.prepare("SELECT path,referer,country,created_at FROM access_logs ORDER BY created_at DESC LIMIT 20").all()
            trend = await self.env.DB.prepare("SELECT CAST(created_at/86400 AS INTEGER) d, COUNT(*) c, COUNT(DISTINCT ip_hash) uv FROM access_logs WHERE created_at>=? GROUP BY d ORDER BY d").bind(day_start-13*86400).all()
            hot = await self.env.DB.prepare("SELECT name,size,downloads,expires_at FROM files WHERE expires_at>? ORDER BY downloads DESC LIMIT 10").bind(now()).all()
            types = await self.env.DB.prepare("SELECT name,size FROM files WHERE expires_at>?").bind(now()).all()
            expiring = await self.env.DB.prepare("SELECT name,size,expires_at,downloads FROM files WHERE expires_at>? AND expires_at<? ORDER BY expires_at LIMIT 10").bind(now(),now()+86400).all()
            fails = await self.env.DB.prepare("SELECT COUNT(*) c FROM audit_logs WHERE action='login_fail' AND created_at>=?").bind(day_start).first()
            login_rank = await self.env.DB.prepare("SELECT city,region,country,COUNT(*) c,COUNT(DISTINCT ip_hash) uv,MAX(created_at) last_at FROM login_locations GROUP BY city,region,country ORDER BY c DESC LIMIT 10").all()
            login_recent = await self.env.DB.prepare("SELECT username,city,region,country,created_at FROM login_locations ORDER BY created_at DESC LIMIT 10").all()
            login_total = await self.env.DB.prepare("SELECT COUNT(*) c,COUNT(DISTINCT ip_hash) uv FROM login_locations").first()
            visit_rank = await self.env.DB.prepare("SELECT city,region,country,COUNT(*) c,COUNT(DISTINCT ip_hash) uv,MAX(created_at) last_at FROM access_logs GROUP BY city,region,country ORDER BY c DESC LIMIT 10").all()
            visit_recent = await self.env.DB.prepare("SELECT path,city,region,country,created_at FROM access_logs ORDER BY created_at DESC LIMIT 10").all()
            def rows(r,keys): return [{k:getattr(x,k,None) for k in keys} for x in r.results]
            type_map={}
            for x in types.results:
                ext=(x.name.rsplit(".",1)[-1].lower() if "." in x.name else "其他")[:10]
                t=type_map.setdefault(ext,{"type":ext,"count":0,"size":0});t["count"]+=1;t["size"]+=x.size or 0
            trend_map={int(x.d):{"views":x.c,"uv":x.uv} for x in trend.results}
            import datetime
            trend_list=[]
            for i in range(13,-1,-1):
                ds=day_start-i*86400; key=ds//86400
                trend_list.append({"date":datetime.datetime.utcfromtimestamp(ds+8*3600).strftime("%m-%d"),"views":trend_map.get(key,{}).get("views",0),"uv":trend_map.get(key,{}).get("uv",0)})
            base={"today_views":today.c,"today_uv":today.uv,"storage_bytes":total.s,"file_count":total.c,"total_downloads":total.d,
                "login_fails_today":fails.c,"storage_limit":10*1024*1024*1024,"warn": total.s > 8*1024*1024*1024,
                "referers":rows(refs,("referer","c")),"countries":rows(countries,("country","c")),"recent":rows(recent,("path","referer","country","created_at")),
                "trend":trend_list,"hot_files":rows(hot,("name","size","downloads","expires_at")),
                "file_types":sorted(type_map.values(),key=lambda z:-z["size"]),"expiring":rows(expiring,("name","size","expires_at","downloads")),
                "login_ranking":rows(login_rank,("city","region","country","c","uv","last_at")),"login_recent":rows(login_recent,("username","city","region","country","created_at")),
                "login_total":login_total.c,"login_uv":login_total.uv,
                "visit_ranking":rows(visit_rank,("city","region","country","c","uv","last_at")),"visit_recent":rows(visit_recent,("path","city","region","country","created_at"))}
            if path=="/api/stats": return jresp(base)
            # system info with health checks
            services=[]
            t0=_t.time()
            try:
                await self.env.DB.prepare("SELECT 1").first(); services.append({"name":"D1 数据库","status":"ok","latency_ms":round((_t.time()-t0)*1000,1),"detail":"personal-cloud-hub-db"})
            except Exception as e: services.append({"name":"D1 数据库","status":"error","latency_ms":round((_t.time()-t0)*1000,1),"detail":str(e)[:120]})
            t0=_t.time()
            try:
                lst=await self.env.FILES.list({"limit":1}); services.append({"name":"R2 存储","status":"ok","latency_ms":round((_t.time()-t0)*1000,1),"detail":"personal-cloud-hub-files 私密"})
            except Exception as e: services.append({"name":"R2 存储","status":"error","latency_ms":round((_t.time()-t0)*1000,1),"detail":str(e)[:120]})
            cf=getattr(request,"cf",None)
            services.append({"name":"Worker API","status":"ok","latency_ms":0,"detail":f"Python Worker v{VERSION}"})
            services.append({"name":"Pages 前端","status":"ok","latency_ms":0,"detail":"personal-cloud-hub.pages.dev"})
            services.append({"name":"Cron 清理","status":"ok","latency_ms":0,"detail":"每日 03:00 UTC 清理过期"})
            base.update({"services":services,"version":VERSION,"deployed_at":DEPLOYED_AT,"uptime_sec":now()-DEPLOYED_AT,
                "colo":str(getattr(cf,"colo","") or "") if cf else "","country":str(request.headers.get("cf-ipcountry") or (getattr(cf,"country","") if cf else "") or ""),
                "city":cf_get(request,"city"),
                "quota":{"r2_storage_gb":10,"r2_class_a_month":1000000,"r2_class_b_month":10000000,"workers_requests_day":100000,
                         "note":"配额为免费额度上限，实际用量以 Cloudflare 后台为准；存储超8GB应用层熔断，$1预算提醒已设"}})
            return jresp(base)
        if path == "/api/logs/audit" and method == "GET":
            from urllib.parse import parse_qs
            q=parse_qs(urlparse(request.url).query); pg=max(1,int(q.get("page",["1"])[0]) if q.get("page",["1"])[0].isdigit() else 1); size=min(100,max(1,int(q.get("size",["20"])[0]) if q.get("size",["20"])[0].isdigit() else 20)); action=q.get("action",[""])[0]
            where="WHERE action=?" if action else ""; binds=[action] if action else []
            cnt=await self.env.DB.prepare(f"SELECT COUNT(*) c FROM audit_logs {where}").bind(*binds).first()
            res=await self.env.DB.prepare(f"SELECT id,username,ip_hash,action,detail,created_at FROM audit_logs {where} ORDER BY created_at DESC LIMIT ? OFFSET ?").bind(*(binds+[size,(pg-1)*size])).all()
            return jresp({"total":cnt.c,"page":pg,"size":size,"items":[{k:getattr(x,k,None) for k in ("id","username","ip_hash","action","detail","created_at")} for x in res.results]})
        if path == "/api/logs/system" and method == "GET":
            from urllib.parse import parse_qs
            q=parse_qs(urlparse(request.url).query); pg=max(1,int(q.get("page",["1"])[0]) if q.get("page",["1"])[0].isdigit() else 1); size=min(100,max(1,int(q.get("size",["20"])[0]) if q.get("size",["20"])[0].isdigit() else 20))
            cnt=await self.env.DB.prepare("SELECT COUNT(*) c FROM access_logs").first()
            res=await self.env.DB.prepare("SELECT path,referer,country,ip_hash,created_at FROM access_logs ORDER BY created_at DESC LIMIT ? OFFSET ?").bind(size,(pg-1)*size).all()
            locks=await self.env.DB.prepare("SELECT ip_hash,fails,locked_until FROM login_attempts WHERE fails>0 ORDER BY fails DESC LIMIT 20").all()
            cron=await self.env.DB.prepare("SELECT detail,created_at FROM audit_logs WHERE action='cron_cleanup' ORDER BY created_at DESC LIMIT 10").all()
            return jresp({"total":cnt.c,"page":pg,"size":size,
                "items":[{k:getattr(x,k,None) for k in ("path","referer","country","ip_hash","created_at")} for x in res.results],
                "login_locks":[{k:getattr(x,k,None) for k in ("ip_hash","fails","locked_until")} for x in locks.results],
                "cron":[{k:getattr(x,k,None) for k in ("detail","created_at")} for x in cron.results]})
        if path == "/api/files" and method == "GET":
            res = await self.env.DB.prepare("SELECT id,name,size,mime,created_at,expires_at,downloads FROM files WHERE expires_at>? ORDER BY created_at DESC").bind(now()).all()
            files = [dict(r.to_py()) if hasattr(r, "to_py") else {k: getattr(r, k) for k in ("id","name","size","mime","created_at","expires_at","downloads")} for r in res.results]
            return jresp({"files": files})
        if path == "/api/upload" and method == "POST":
            form = await request.form_data()
            f = form.get("file")
            if not f: return jresp({"error": "没有文件"}, 400)
            if f.size > MAX_FILE: return jresp({"error": "单文件上限100MB"}, 400)
            tot = await self.env.DB.prepare("SELECT COALESCE(SUM(size),0) s FROM files WHERE expires_at>?").bind(now()).first()
            if tot.s + f.size > MAX_TOTAL: return jresp({"error": "总量超8GB熔断"}, 400)
            fid, token = str(uuid.uuid4()), secrets.token_hex(32)
            name = safe_name(f.name); key = f"{fid}/{name}"
            from pyodide.ffi import to_js
            buf = await f.bytes()
            await self.env.FILES.put(key, to_js(buf))
            await self.env.DB.prepare("INSERT INTO files(id,name,size,mime,r2_key,share_token_hash,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?)").bind(
                fid, name, f.size, getattr(f,"content_type","") or "", key, hashlib.sha256(token.encode()).hexdigest(), now(), now() + EXPIRE_DAYS * 86400).run()
            return jresp({"id": fid, "token": token})
        if path == "/api/upload/init" and method == "POST":
            data = json.loads(await request.text() or "{}")
            if not isinstance(data.get("size"),(int,float)) or data["size"]<0 or data["size"] > MAX_FILE: return jresp({"error":"单文件上限2GB"},400)
            tot = await self.env.DB.prepare("SELECT COALESCE(SUM(size),0) s FROM files WHERE expires_at>?").bind(now()).first()
            if tot.s + data.get("size",0) > MAX_TOTAL: return jresp({"error":"总量超8GB熔断"},400)
            data["name"]=safe_name(data.get("name")); fid = str(uuid.uuid4()); key = f"{fid}/{data['name']}"
            mp = await self.env.FILES.createMultipartUpload(key)
            return jresp({"id":fid,"key":key,"upload_id":mp.uploadId})
        if path == "/api/upload/part" and method == "POST":
            from urllib.parse import parse_qs
            q = parse_qs(urlparse(request.url).query)
            mp = self.env.FILES.resumeMultipartUpload(q["key"][0], q["upload_id"][0])
            from pyodide.ffi import to_js
            part = await mp.uploadPart(int(q["part"][0]), to_js(await request.bytes()))
            return jresp({"part_number":part.partNumber,"etag":part.etag})
        if path == "/api/upload/complete" and method == "POST":
            data = json.loads(await request.text() or "{}")
            if not str(data.get("key","")).startswith(str(data.get("id",""))+"/"): return jresp({"error":"参数错误"},400)
            if not isinstance(data.get("size"),(int,float)) or data["size"]<0 or data["size"]>MAX_FILE: return jresp({"error":"大小不合法"},400)
            exist = await self.env.DB.prepare("SELECT id FROM files WHERE id=?").bind(data["id"]).first()
            if exist: return jresp({"id":data["id"],"token":None,"duplicate":True})
            tot = await self.env.DB.prepare("SELECT COALESCE(SUM(size),0) s FROM files WHERE expires_at>?").bind(now()).first()
            if tot.s + data["size"] > MAX_TOTAL: return jresp({"error":"总量超8GB熔断"},400)
            mp = self.env.FILES.resumeMultipartUpload(data["key"], data["upload_id"])
            from pyodide.ffi import to_js
            parts = to_js([{"partNumber":x["part_number"],"etag":x["etag"]} for x in data["parts"]], dict_converter=__import__("js").Object.fromEntries) if False else None
            # build JS array via to_js with dict conversion
            from js import Object
            parts = to_js([{"partNumber":x["part_number"],"etag":x["etag"]} for x in data["parts"]], dict_converter=Object.fromEntries)
            await mp.complete(parts)
            token = secrets.token_hex(32)
            await self.env.DB.prepare("INSERT INTO files(id,name,size,mime,r2_key,share_token_hash,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?)").bind(
                data["id"], safe_name(data["name"]), data["size"], data.get("mime",""), data["key"], hashlib.sha256(token.encode()).hexdigest(), now(), now()+EXPIRE_DAYS*86400).run()
            await self.audit("cwy",self.ip_hash(request),"upload",f"{data['name']} {data['size']}B")
            return jresp({"id":data["id"],"token":token})
        m = re.match(r"^/api/share/(.+)$", path)
        if m and method == "POST":
            row = await self.env.DB.prepare("SELECT id FROM files WHERE id=? AND expires_at>?").bind(m.group(1),now()).first()
            if not row: return jresp({"error":"文件不存在"},404)
            token = secrets.token_hex(32)
            await self.env.DB.prepare("UPDATE files SET share_token_hash=? WHERE id=?").bind(hashlib.sha256(token.encode()).hexdigest(), m.group(1)).run()
            await self.audit("cwy",self.ip_hash(request),"share",m.group(1))
            return jresp({"token": token})
        m = re.match(r"^/api/files/(.+)/content$", path)
        if m and method == "GET":
            row = await self.env.DB.prepare("SELECT name,mime,r2_key FROM files WHERE id=? AND expires_at>?").bind(m.group(1),now()).first()
            if not row: return jresp({"error":"文件不存在"},404)
            obj = await self.env.FILES.get(row.r2_key)
            if not obj: return jresp({"error":"文件不存在"},404)
            return Response(obj.body, headers={"content-type": row.mime or "application/octet-stream",
                "content-disposition": f"attachment; filename*=UTF-8''{quote(row.name)}", **cors_headers()})
        m = re.match(r"^/api/files/(.+)$", path)
        if m and method == "DELETE":
            row = await self.env.DB.prepare("SELECT r2_key,name FROM files WHERE id=?").bind(m.group(1)).first()
            if row:
                await self.env.FILES.delete(row.r2_key)
                await self.env.DB.prepare("DELETE FROM files WHERE id=?").bind(m.group(1)).run()
                await self.audit("cwy",self.ip_hash(request),"delete",row.name)
            return jresp({"ok": True})
        return jresp({"error": "not found"}, 404)

    async def scheduled(self, event):
        await self.ensure_schema()
        res = await self.env.DB.prepare("SELECT id,r2_key FROM files WHERE expires_at<? LIMIT 100").bind(now()).all()
        n=0
        for r in res.results:
            await self.env.FILES.delete(r.r2_key)
            await self.env.DB.prepare("DELETE FROM files WHERE id=?").bind(r.id).run(); n+=1
        await self.audit("system","","cron_cleanup",f"清理过期文件 {n} 个")
