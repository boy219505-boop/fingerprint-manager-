import os, re, uuid, sqlite3, secrets
from pathlib import Path
from datetime import datetime, timezone, date, time
from typing import Optional
from io import BytesIO
from fastapi import FastAPI, HTTPException, Depends, Header
from fastapi.responses import StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired
from telethon import TelegramClient
from openpyxl import Workbook

ROOT=Path(__file__).parent
DB_PATH=Path(os.getenv("DATABASE_PATH","./data/fingerprints.db"))
SESSION_DIR=Path(os.getenv("SESSION_DIR","./data/sessions"))
DB_PATH.parent.mkdir(parents=True,exist_ok=True); SESSION_DIR.mkdir(parents=True,exist_ok=True)
ADMIN_PASSWORD=os.getenv("ADMIN_PASSWORD",""); SECRET_KEY=os.getenv("SECRET_KEY","")
API_ID=os.getenv("TELEGRAM_API_ID",""); API_HASH=os.getenv("TELEGRAM_API_HASH","")
signer=URLSafeTimedSerializer(SECRET_KEY or "dev-only-change-this")
app=FastAPI(title="Fingerprint Manager"); pending={}; live_clients={}

def db():
 c=sqlite3.connect(DB_PATH); c.row_factory=sqlite3.Row; return c
with db() as c:
 c.execute("CREATE TABLE IF NOT EXISTS accounts(id TEXT PRIMARY KEY,phone TEXT,session_file TEXT,created_at TEXT)")
 c.execute("""CREATE TABLE IF NOT EXISTS fingerprints(id INTEGER PRIMARY KEY AUTOINCREMENT,account_id TEXT,chat_id TEXT,chat_name TEXT,fingerprint TEXT,platform TEXT,message_date TEXT,created_at TEXT,usage_status TEXT NOT NULL DEFAULT 'Belum digunakan',UNIQUE(account_id,chat_id,fingerprint))""")
 cols={r["name"] for r in c.execute("PRAGMA table_info(fingerprints)")}
 if "usage_status" not in cols: c.execute("ALTER TABLE fingerprints ADD COLUMN usage_status TEXT NOT NULL DEFAULT 'Belum digunakan'")

FINGERPRINT_RE=re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/=_-]+(?:\|[A-Za-z0-9+/=_-]+){3,}\|[12](?![A-Za-z0-9+/=_-])")
# Remove legacy rows that were previously accepted merely because a line ended in |1 or |2.
with db() as c:
 for row in c.execute("SELECT id,fingerprint FROM fingerprints").fetchall():
  if not FINGERPRINT_RE.fullmatch(row["fingerprint"] or ""):
   c.execute("DELETE FROM fingerprints WHERE id=?",(row["id"],))

class Login(BaseModel): password:str
class Phone(BaseModel): phone:str
class Code(Phone): code:str
class TwoFA(Phone): password:str
class Sync(BaseModel): account_id:str; chat_ids:list[str]
class Recap(BaseModel): account_id:str; chat_ids:list[str]; start_date:str; end_date:str; keyword:str='Fingerprint spesial!'
class UsageUpdate(BaseModel): status:str
class ManualFingerprints(BaseModel): text:str

def admin(authorization:Optional[str]=Header(None)):
 if not authorization or not authorization.startswith("Bearer "): raise HTTPException(401,"Login admin diperlukan.")
 try:
  d=signer.loads(authorization[7:],max_age=43200)
  if d.get("role")!="admin": raise ValueError()
 except (BadSignature,SignatureExpired,ValueError): raise HTTPException(401,"Sesi admin tidak valid.")
 return True

def client_for(aid):
 existing=live_clients.get(aid)
 if existing and existing.is_connected(): return existing
 if existing:
  try:
   if existing.is_connected(): import asyncio; asyncio.create_task(existing.disconnect())
  except Exception: pass
  live_clients.pop(aid,None)
 with db() as c: row=c.execute("SELECT * FROM accounts WHERE id=?",(aid,)).fetchone()
 if not row: raise HTTPException(404,"Akun tidak ditemukan.")
 if not API_ID or not API_HASH: raise HTTPException(503,"Telegram API ID/Hash belum diatur.")
 # Telethon appends ".session" unless the supplied path already has that suffix.
 # Migrate older files that were saved without the suffix.
 stored=SESSION_DIR/row["session_file"]
 if not str(stored).endswith(".session"):
  corrected=Path(str(stored)+".session")
  if stored.exists() and not corrected.exists(): stored.replace(corrected)
  if corrected.exists():
   with db() as c: c.execute("UPDATE accounts SET session_file=? WHERE id=?",(corrected.name,aid))
   stored=corrected
 cli=TelegramClient(str(stored),int(API_ID),API_HASH)
 # Keep a strong reference for the lifetime of the FastAPI process.
 # Otherwise Telethon background tasks can be destroyed after the request.
 live_clients[aid]=cli
 return cli

@app.get("/api/health")
def health(): return {"status":"ok"}
@app.post("/api/login")
def login(x:Login):
 if not ADMIN_PASSWORD or not SECRET_KEY: raise HTTPException(503,"Atur ADMIN_PASSWORD dan SECRET_KEY.")
 if not secrets.compare_digest(x.password,ADMIN_PASSWORD): raise HTTPException(401,"Password admin salah.")
 return {"token":signer.dumps({"role":"admin"})}

@app.post("/api/telegram/start",dependencies=[Depends(admin)])
async def telegram_start(x:Phone):
 if not API_ID or not API_HASH: raise HTTPException(503,"TELEGRAM_API_ID dan TELEGRAM_API_HASH belum diatur.")
 phone=x.phone.strip()
 if not phone.startswith("+"): raise HTTPException(400,"Gunakan format nomor internasional, contoh +62812xxxx.")
 cli=TelegramClient(str(SESSION_DIR/("pending-"+uuid.uuid4().hex)),int(API_ID),API_HASH); await cli.connect()
 try: sent=await cli.send_code_request(phone)
 except Exception as e:
  await cli.disconnect(); raise HTTPException(400,"Gagal meminta OTP: "+str(e))
 pending[phone]={"client":cli,"hash":sent.phone_code_hash}
 return {"status":"code_sent"}

async def complete(phone,code=None,password=None):
 item=pending.get(phone)
 if not item: raise HTTPException(400,"Permintaan OTP tidak ada. Mulai login Telegram kembali.")
 cli=item["client"]
 try:
  if password: await cli.sign_in(password=password)
  else: await cli.sign_in(phone=phone,code=code,phone_code_hash=item["hash"])
 except Exception as e:
  from telethon.errors import SessionPasswordNeededError
  if isinstance(e,SessionPasswordNeededError): raise HTTPException(409,"2FA_REQUIRED")
  raise HTTPException(400,"Login Telegram gagal: "+str(e))
 aid=uuid.uuid4().hex; session_name="account-"+aid+".session"
 old=Path(cli.session.filename); cli.session.save(); await cli.disconnect()
 target=SESSION_DIR/session_name
 if old.exists(): old.replace(target)
 new=TelegramClient(str(target),int(API_ID),API_HASH); await new.connect(); me=await new.get_me()
 with db() as c: c.execute("INSERT INTO accounts VALUES(?,?,?,?)",(aid,phone,session_name,datetime.now(timezone.utc).isoformat()))
 live_clients[aid]=new; pending.pop(phone,None)
 display_name=" ".join(z for z in [getattr(me,"first_name",None),getattr(me,"last_name",None)] if z) if me else phone
 return {"status":"connected","account_id":aid,"name":display_name or phone}

@app.post("/api/telegram/code",dependencies=[Depends(admin)])
async def telegram_code(x:Code): return await complete(x.phone.strip(),code=x.code.strip())
@app.post("/api/telegram/2fa",dependencies=[Depends(admin)])
async def telegram_2fa(x:TwoFA): return await complete(x.phone.strip(),password=x.password)

@app.get("/api/accounts",dependencies=[Depends(admin)])
def accounts():
 with db() as c: return [dict(r) for r in c.execute("SELECT id,phone,created_at FROM accounts ORDER BY created_at DESC")]
@app.delete("/api/accounts/{aid}",dependencies=[Depends(admin)])
async def delete_account(aid:str):
 with db() as c: row=c.execute("SELECT session_file FROM accounts WHERE id=?",(aid,)).fetchone()
 if not row: raise HTTPException(404,"Akun tidak ditemukan.")
 cli=live_clients.pop(aid,None)
 if cli:
  try:
   if cli.is_connected(): await cli.disconnect()
  except Exception: pass
 with db() as c:
  c.execute("DELETE FROM fingerprints WHERE account_id=?",(aid,))
  c.execute("DELETE FROM accounts WHERE id=?",(aid,))
 session_path=SESSION_DIR/row["session_file"]
 for p in [session_path,Path(str(session_path)+"-journal"),Path(str(session_path)+"-wal"),Path(str(session_path)+"-shm")]:
  try:
   if p.exists(): p.unlink()
  except OSError: pass
 return {"deleted":True,"account_id":aid}

@app.get("/api/accounts/{aid}/chats",dependencies=[Depends(admin)])
async def chats(aid):
 cli=client_for(aid)
 try:
  if not cli.is_connected(): await cli.connect()
  out=[]
  async for d in cli.iter_dialogs():
   if d.is_group or d.is_channel or d.is_user: out.append({"id":str(d.id),"title":d.name or str(d.id)})
  return out
 except Exception as e:
  from telethon.errors import AuthKeyUnregisteredError, SessionRevokedError
  if isinstance(e,(AuthKeyUnregisteredError,SessionRevokedError)):
   raise HTTPException(409,"Session Telegram tidak terdaftar atau dicabut. Hubungkan ulang akun Telegram.")
  raise HTTPException(502,"Gagal mengambil daftar chat Telegram: "+str(e)[:300])

@app.get("/api/accounts/{aid}/chats/{chat_id}/messages",dependencies=[Depends(admin)])
async def chat_messages(aid:str,chat_id:str,q:str="",limit:int=50):
 if limit<1 or limit>100: raise HTTPException(400,"Batas pesan harus 1 sampai 100.")
 cli=client_for(aid)
 if not cli.is_connected(): await cli.connect()
 try:
  entity=await cli.get_entity(int(chat_id))
  out=[]
  async for m in cli.iter_messages(entity,limit=limit,search=(q.strip() or None)):
   if not m.message: continue
   sender=getattr(m,"sender",None)
   sender_name=" ".join(z for z in [getattr(sender,"first_name",None),getattr(sender,"last_name",None)] if z) or getattr(sender,"title",None) or ""
   out.append({"id":m.id,"date":m.date.isoformat() if m.date else None,"sender":sender_name,"text":m.message})
  return {"chat_id":chat_id,"count":len(out),"messages":out}
 except Exception as e:
  raise HTTPException(400,"Gagal memuat pesan chat: "+str(e))

def norm(s): return re.sub(r"\s+"," ",s).strip()



async def run_recap(account_id,chat_ids,start_dt,end_dt,keyword):
 cli=client_for(account_id)
 if not cli.is_connected(): await cli.connect()
 scanned=saved=0; failures=[]
 for cid in dict.fromkeys(chat_ids):
  try:
   entity=await cli.get_entity(int(cid))
   title=getattr(entity,"title",None) or getattr(entity,"username",None) or str(cid)
   async for m in cli.iter_messages(entity):
    if not m.date: continue
    if m.date<start_dt: break
    if m.date>end_dt: continue
    body=m.message or ""
    if keyword.casefold() not in body.casefold(): continue
    scanned+=1
    for match in FINGERPRINT_RE.findall(body):
     fp=norm(match)
     plat="Android" if fp.endswith("|1") else "iOS"
     with db() as c:
      cur=c.execute("INSERT OR IGNORE INTO fingerprints(account_id,chat_id,chat_name,fingerprint,platform,message_date,created_at,usage_status) VALUES(?,?,?,?,?,?,?,?)",(account_id,str(cid),title,fp,plat,m.date.isoformat(),datetime.now(timezone.utc).isoformat(),"Belum digunakan"))
      saved+=cur.rowcount
  except Exception as e:
   failures.append({"chat_id":str(cid),"error":str(e)[:240]})
 return {"scanned_messages":scanned,"new_fingerprints":saved,"failed_chats":failures}

@app.post("/api/recap",dependencies=[Depends(admin)])
async def recap(x:Recap):
 if not x.chat_ids: raise HTTPException(400,"Pilih minimal satu chat.")
 try:
  start=date.fromisoformat(x.start_date); end=date.fromisoformat(x.end_date)
 except ValueError: raise HTTPException(400,"Format tanggal harus YYYY-MM-DD.")
 if end<start: raise HTTPException(400,"Tanggal akhir tidak boleh sebelum tanggal awal.")
 if (end-start).days>366: raise HTTPException(400,"Rentang rekap maksimal 366 hari.")
 start_dt=datetime.combine(start,time.min,tzinfo=timezone.utc)
 end_dt=datetime.combine(end,time.max,tzinfo=timezone.utc)
 keyword=x.keyword.strip() or "Fingerprint spesial!"
 return await run_recap(x.account_id,x.chat_ids,start_dt,end_dt,keyword)

@app.post("/api/sync",dependencies=[Depends(admin)])
async def sync(x:Sync):
 return await run_recap(x.account_id,x.chat_ids,datetime(2026,1,1,tzinfo=timezone.utc),datetime.now(timezone.utc),"Fingerprint spesial!")

@app.get("/api/fingerprints",dependencies=[Depends(admin)])
def fingerprints(account_id="",platform="",q="",chat_ids=""):
 sql="SELECT f.*,COALESCE(a.phone,'Input manual') AS phone FROM fingerprints f LEFT JOIN accounts a ON a.id=f.account_id WHERE 1=1"; args=[]
 if account_id: sql+=" AND (f.account_id=? OR f.account_id IS NULL)"; args.append(account_id)
 if platform in ("Android","iOS"): sql+=" AND f.platform=?"; args.append(platform)
 if q: sql+=" AND f.fingerprint LIKE ?"; args.append("%"+q+"%")
 if chat_ids:
  ids=[v for v in chat_ids.split(",") if v]
  if ids: sql+=" AND (f.chat_id IN ("+",".join("?" for _ in ids)+") OR f.account_id IS NULL)"; args.extend(ids)
 sql+=" ORDER BY f.message_date DESC"
 with db() as c: return [dict(r) for r in c.execute(sql,args)]
@app.post("/api/fingerprints/manual",dependencies=[Depends(admin)])
def add_manual_fingerprints(x:ManualFingerprints):
 matches=FINGERPRINT_RE.findall(x.text or "")
 if not matches: raise HTTPException(400,"Tidak ditemukan kode fingerprint lengkap. Pastikan setiap kode berakhir dengan |1 atau |2.")
 now=datetime.now(timezone.utc).isoformat(); added=0; duplicates=0
 with db() as c:
  for fp in dict.fromkeys(norm(v) for v in matches):
   platform="Android" if fp.endswith("|1") else "iOS"
   exists=c.execute("SELECT id FROM fingerprints WHERE account_id IS NULL AND fingerprint=?",(fp,)).fetchone()
   if exists: duplicates+=1; continue
   c.execute("INSERT INTO fingerprints(account_id,chat_id,chat_name,fingerprint,platform,message_date,created_at,usage_status) VALUES(NULL,'manual','Input manual',?,?,?,?,'Belum digunakan')",(fp,platform,now,now))
   added+=1
 return {"added":added,"duplicates":duplicates,"found":len(set(matches))}

@app.patch("/api/fingerprints/{fid}/usage",dependencies=[Depends(admin)])
def update_usage(fid:int,x:UsageUpdate):
 if x.status not in ("Belum digunakan","Sudah digunakan"): raise HTTPException(400,"Status penggunaan tidak valid.")
 with db() as c: cur=c.execute("UPDATE fingerprints SET usage_status=? WHERE id=?",(x.status,fid))
 if not cur.rowcount: raise HTTPException(404,"Fingerprint tidak ditemukan.")
 return {"updated":True,"status":x.status}
@app.delete("/api/fingerprints/{fid}",dependencies=[Depends(admin)])
def delete_fp(fid:int):
 with db() as c: cur=c.execute("DELETE FROM fingerprints WHERE id=?",(fid,))
 if not cur.rowcount: raise HTTPException(404,"Data tidak ditemukan.")
 return {"deleted":True}
@app.get("/api/export.txt",dependencies=[Depends(admin)])
def export_txt(account_id="",platform="",q="",chat_ids=""):
 rows=fingerprints(account_id,platform,q,chat_ids)
 lines=["REKAP FINGERPRINT SPESIAL","="*28,""]
 for i,r in enumerate(rows,1):
  lines.extend([f"{i}. {r['fingerprint']}",f"   Sumber: {'Input manual' if r['phone']=='Input manual' else 'Telegram'}",f"   Platform: {r['platform']}",f"   Status: {r['usage_status']}",""])
 content="\n".join(lines)
 return StreamingResponse(iter([content.encode("utf-8")]),media_type="text/plain; charset=utf-8",headers={"Content-Disposition":"attachment; filename=rekap_fingerprint.txt"})

@app.get("/api/export.xlsx",dependencies=[Depends(admin)])
def export(account_id="",platform="",q="",chat_ids=""):
 rows=fingerprints(account_id,platform,q,chat_ids); wb=Workbook(); ws=wb.active; ws.title="Fingerprints"
 ws.append(["Fingerprint","Sumber","Platform","Status Penggunaan"])
 for r in rows: ws.append([r["fingerprint"],"Input manual" if r["phone"]=="Input manual" else "Telegram",r["platform"],r["usage_status"]])
 out=BytesIO(); wb.save(out); out.seek(0)
 return StreamingResponse(out,media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",headers={"Content-Disposition":"attachment; filename=fingerprints.xlsx"})
app.mount("/",StaticFiles(directory=ROOT/"static",html=True),name="static")
