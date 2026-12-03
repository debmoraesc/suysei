import os, json, hashlib, secrets, base64, hmac, io, time
from datetime import datetime, timezone, timedelta
from functools import wraps
from flask import Flask, request, jsonify, send_file, session, abort
from flask_limiter import Limiter
from cryptography.fernet import Fernet
from werkzeug.security import generate_password_hash, check_password_hash
import psycopg
from psycopg.rows import dict_row

app = Flask(__name__)
app.config.update(SECRET_KEY=os.environ["SESSION_SECRET"], MAX_CONTENT_LENGTH=6*1024*1024, SESSION_COOKIE_SECURE=True, SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Strict", PERMANENT_SESSION_LIFETIME=timedelta(minutes=30), SESSION_REFRESH_EACH_REQUEST=False)
CIPHER=Fernet(base64.urlsafe_b64encode(hashlib.sha256(os.environ["DATA_KEY"].encode()).digest()))
DB=os.environ["DATABASE_URL"]
ORIGIN=os.environ.get("RENDER_EXTERNAL_URL","").rstrip("/")
ADMIN_HASH=generate_password_hash(os.environ["ADMIN_PASSWORD"])
INTAKE=os.environ.get("INTAKE_ENABLED","false").lower()=="true"
CONTACT=os.environ.get("PRIVACY_CONTACT","").strip()
if len(os.environ["ADMIN_PASSWORD"])<16 or len(os.environ["DATA_KEY"])<32 or len(os.environ["SESSION_SECRET"])<32:
    raise RuntimeError("Configure credenciais fortes antes de iniciar.")
if INTAKE and not CONTACT: raise RuntimeError("Defina o contato de privacidade.")
def conn(): return psycopg.connect(DB, row_factory=dict_row, connect_timeout=8)
def enc(v): return CIPHER.encrypt(json.dumps(v,ensure_ascii=False).encode())
def dec(v): return json.loads(CIPHER.decrypt(bytes(v)))
def sha(s): return hashlib.sha256(s.encode()).hexdigest()
def now(): return datetime.now(timezone.utc).isoformat()
def ip_key():
    # Only transient rate-limit keys; never add IP to report records.
    raw=request.headers.get("X-Forwarded-For","").split(",")[-1].strip() or request.remote_addr or "unknown"
    return hmac.new(os.environ["SESSION_SECRET"].encode(),raw.encode(),hashlib.sha256).hexdigest()
limiter=Limiter(key_func=ip_key,app=app,default_limits=["180 per minute"],storage_uri="memory://")
with conn() as c:
    c.execute("CREATE TABLE IF NOT EXISTS reports (protocol text PRIMARY KEY, secret_hash text NOT NULL, payload bytea NOT NULL, evidence bytea, created timestamptz NOT NULL DEFAULT now())")
    c.execute("CREATE TABLE IF NOT EXISTS admin_sessions (token_hash text PRIMARY KEY, expires timestamptz NOT NULL)")
    c.execute("CREATE TABLE IF NOT EXISTS audit (id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, action text NOT NULL, protocol text, happened timestamptz NOT NULL DEFAULT now())")
def error(msg, status=400): return jsonify(error=msg),status
@app.after_request
def headers(r):
    r.headers.update({"Cache-Control":"no-store","Referrer-Policy":"no-referrer","X-Content-Type-Options":"nosniff","X-Frame-Options":"DENY","Permissions-Policy":"camera=(), microphone=(), geolocation=()","Content-Security-Policy":"default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"})
    return r
@app.before_request
def check_origin():
    if request.method=="POST" and (not ORIGIN or request.headers.get("Origin")!=ORIGIN):
        return error("Origem não autorizada.",403)
@app.errorhandler(413)
def large(e): return error("Arquivo excede o limite permitido.",413)
@app.errorhandler(429)
def too_many(e): return error("Muitas tentativas. Tente novamente mais tarde.",429)
@app.errorhandler(500)
def internal(e): return error("Não foi possível concluir. Nenhum protocolo deve ser considerado válido sem confirmação.",500)
def authorized(c):
    token=session.get("token","")
    return bool(token and c.execute("SELECT 1 FROM admin_sessions WHERE token_hash=%s AND expires>now()", (sha(token),)).fetchone())
def aud(c,action,p=None): c.execute("INSERT INTO audit(action,protocol) VALUES(%s,%s)",(action,p))
CATEGORIES=['Assédio moral','Assédio sexual','Discriminação ou preconceito','Agressão, ameaça ou violência','Saúde e segurança no trabalho','Riscos psicossociais e ambiente de trabalho','Retaliação','Irregularidades trabalhistas','Fraude, furto ou desvio','Higiene e segurança alimentar','Descumprimento de normas ou conduta','Outros']
SECTORS=['SUSHIMAN','AUXILIAR DE COZINHA','CAIXA','ATENDENTE','COPEIRA','MANUTENÇÃO','SUPERVISÃO']
SEVERITIES=['Baixa','Moderada','Alta','Urgente / risco imediato','Não sei avaliar']
STATUSES=['Recebida','Em triagem','Em apuração','Aguardando informações','Concluída','Arquivada']
def field(d,k,n):
    v=d.get(k,"")
    if not isinstance(v,str) or len(v)>n: raise ValueError(k)
    return v.strip()
def public_record(row,admin=False):
    x=dec(row["payload"]);x["protocol"]=row["protocol"]
    if not admin:
        x.pop("note",None);x.pop("contact",None)
    return x
@app.get("/healthz")
def health():
    with conn() as c: c.execute("SELECT 1")
    return jsonify(ok=True, intake_enabled=INTAKE)
@app.get("/")
@app.get("/denuncias")
@app.get("/denuncias/")
@app.get("/denuncias/nova")
@app.get("/denuncias/nova/")
def site():
    # Existing approved layout, served without the client-side demo implementation.
    from pathlib import Path
    from markupsafe import escape
    h=Path("public/index.html").read_text()
    h=h.replace("const demo=true;","const demo=false;")
    h=h.replace("Versão de teste — não recebe denúncias reais.", "" if INTAKE else "Canal em configuração — não envie denúncias reais.")
    if not INTAKE:
        h=h.replace("function renderStep(){demoNotice(true);", "function renderStep(){demoNotice(false);")
        h=h.replace("function start(){draft={};step=1;renderStep()}", "function start(){M.innerHTML='<div class=\"narrow panel\"><h2>Canal em configuração</h2><p>O recebimento ainda não está habilitado. Não envie relatos reais.</p><button class=\"btn\" onclick=\"go(\\\'home\\\')\">Voltar</button></div>'}")
    h=h.replace("A direção deverá publicar o contato do responsável por privacidade e a política definitiva antes da abertura do canal.", "Contato para privacidade: "+str(escape(CONTACT)) if CONTACT else "Contato de privacidade em definição.")
    # Remove all demo API branches from the HTML sent by this production service.
    start=h.index("if(action==='create'){const d=Object.fromEntries(data);",h.index("async function api("))
    end=h.index("}location.hash",start)
    h=h[:start]+"throw Error('Modo de teste indisponível');"+h[end:]
    return h
@app.post("/api/create")
@limiter.limit("8 per hour")
def create():
    if not INTAKE: return error("Recebimento ainda não habilitado.",503)
    try:
        d={k:field(request.form,k,n) for k,n in {"category":100,"sector":100,"location":150,"severity":60,"description":12000,"when":10,"people":3000,"contact":250}.items()}
    except ValueError: return error("Campos inválidos.")
    if d["category"] not in CATEGORIES or d["severity"] not in SEVERITIES or d["sector"] not in [""]+SECTORS or len(d["description"])<20: return error("Confira os campos obrigatórios.")
    if d["when"]:
        try: datetime.strptime(d["when"],"%Y-%m-%d")
        except ValueError: return error("Data inválida.")
    f=request.files.get("evidence"); evidence=None; d["evidence"]=""
    if f and f.filename:
        raw=f.read(5*1024*1024+1)
        if len(raw)>5*1024*1024: return error("Arquivo excede 5 MB.")
        ext=f.filename.rsplit(".",1)[-1].lower()
        valid=(ext=="pdf" and raw.startswith(b"%PDF-")) or (ext=="png" and raw.startswith(b"\x89PNG\r\n\x1a\n")) or (ext in ("jpg","jpeg") and raw.startswith(b"\xff\xd8\xff"))
        if ext=="txt":
            try: raw.decode("utf-8"); valid=b"\x00" not in raw
            except UnicodeDecodeError: valid=False
        if not valid: return error("Tipo de arquivo não permitido.")
        evidence=CIPHER.encrypt(raw); d["evidence"]="evidencia."+ext
    p="SUY-"+str(datetime.now(timezone.utc).year)+"-"+secrets.token_hex(8).upper()
    secret=secrets.token_hex(16).upper()
    d.update(status="Recebida",created=now(),messages=[],note="")
    with conn() as c:
        c.execute("INSERT INTO reports(protocol,secret_hash,payload,evidence) VALUES(%s,%s,%s,%s)",(p,sha(secret),enc(d),evidence))
        aud(c,"create",p)
    return jsonify(protocol=p,secret=secret)
@app.post("/api/login")
@limiter.limit("5 per 15 minutes")
def login():
    d=request.get_json(silent=True) or {}
    pw=d.get("password","")
    if not isinstance(pw,str) or len(pw)>1024 or not check_password_hash(ADMIN_HASH,pw): return error("Senha inválida.",401)
    token=secrets.token_urlsafe(32)
    with conn() as c:
        c.execute("DELETE FROM admin_sessions WHERE expires<=now()")
        c.execute("INSERT INTO admin_sessions VALUES(%s,now()+interval '30 minutes')",(sha(token),))
        aud(c,"login")
    session.clear();session.permanent=True;session["token"]=token
    return jsonify(ok=True)
@app.post("/api/logout")
def logout():
    with conn() as c:
        if session.get("token"): c.execute("DELETE FROM admin_sessions WHERE token_hash=%s",(sha(session["token"]),))
    session.clear()
    return jsonify(ok=True)
@app.post("/api/<action>")
@limiter.limit("30 per minute")
def operations(action):
    if action not in ("list","lookup","message","get","status","note","admin_message"): return error("Operação inválida.",404)
    d=request.get_json(silent=True)
    if not isinstance(d,dict): return error("Dados inválidos.")
    is_admin=action in ("list","get","status","note","admin_message")
    with conn() as c:
        if is_admin and not authorized(c): return error("Acesso restrito.",401)
        if action=="list":
            aud(c,"list")
            return jsonify([{"protocol":r["protocol"],**{k:dec(r["payload"])[k] for k in ("category","severity","status")}} for r in c.execute("SELECT protocol,payload FROM reports ORDER BY created DESC").fetchall()])
        try: p=field(d,"protocol",64).upper()
        except ValueError: return error("Dados inválidos.")
        row=c.execute("SELECT protocol,secret_hash,payload FROM reports WHERE protocol=%s FOR UPDATE",(p,)).fetchone()
        if not row: return error("Protocolo ou código inválido.",404)
        if not is_admin:
            try: secret=field(d,"secret",100).upper()
            except ValueError: return error("Protocolo ou código inválido.",404)
            if not hmac.compare_digest(row["secret_hash"],sha(secret)): return error("Protocolo ou código inválido.",404)
        x=dec(row["payload"])
        try:
            if action=="status":
                status=field(d,"status",60)
                if status not in STATUSES: return error("Situação inválida.")
                x["status"]=status
            if action=="note": x["note"]=field(d,"note",12000)
            if action in ("message","admin_message"):
                msg=field(d,"text",6000)
                if not msg: return error("Informe uma mensagem.")
                if len(x["messages"])>=500: return error("Limite de mensagens atingido.")
                x["messages"].append({"sender":"Equipe de apuração" if is_admin else "Denunciante","text":msg,"time":now()})
        except ValueError: return error("Dados inválidos.")
        if action in ("status","note","message","admin_message"):
            c.execute("UPDATE reports SET payload=%s WHERE protocol=%s",(enc(x),p))
        if is_admin: aud(c,action,p)
        return jsonify(public_record({"protocol":p,"payload":enc(x)},is_admin))
@app.get("/api/evidence/<protocol>")
@limiter.limit("20 per minute")
def evidence(protocol):
    with conn() as c:
        if not authorized(c): return error("Acesso restrito.",401)
        row=c.execute("SELECT payload,evidence FROM reports WHERE protocol=%s",(protocol,)).fetchone()
        if not row or not row["evidence"]: return error("Arquivo indisponível.",404)
        aud(c,"evidence",protocol)
        return send_file(io.BytesIO(CIPHER.decrypt(bytes(row["evidence"]))),mimetype="application/octet-stream",as_attachment=True,download_name=dec(row["payload"])["evidence"])
