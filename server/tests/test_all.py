"""End-to-end check against a throwaway IMAP server. Never touches iCloud."""
import base64, hashlib, os, secrets, sys, tempfile, threading, time
from pathlib import Path
from urllib.parse import parse_qs, urlparse

tmp = Path(tempfile.mkdtemp())
os.environ.update(SECRETS_DIR=str(tmp), DATA_DIR=str(tmp), BASE_URL="https://mail.example.test")
sys.path.insert(0, "/app")
import httpx, uvicorn
from imapclient import IMAPClient
import mail

PW = secrets.token_urlsafe(16)
salt = os.urandom(16)
(tmp / "icloud_user").write_text("test@example.test")
(tmp / "icloud_app_password").write_text("x")
(tmp / "connector_password_hash").write_text(
    salt.hex() + ":" + hashlib.scrypt(PW.encode(), salt=salt, n=2**15, r=8, p=1, maxmem=2**26).hex())
mail.open_client = lambda: IMAPClient("greenmail", port=3143, ssl=False, timeout=20)
if os.environ.get("NO_MOVE"):  # iCloud offers UIDPLUS but not MOVE
    mail.capabilities = lambda client: {b"UIDPLUS"}

for _ in range(60):
    try:
        c = mail.open_client(); c.login("test@example.test", "x"); break
    except Exception: time.sleep(1)
print("capabilities:", c.capabilities())
for f in ("Junk", "Deleted Messages", "Drafts"):
    if not c.folder_exists(f): c.create_folder(f)
for i, (subj, body) in enumerate([("Hello", "real mail"), ("WIN a PRIZE", "spam"), ("Fatura \u00f6demesi", "g\u00fcnl\u00fck")]):
    c.append("INBOX", f"From: a{i}@example.test\r\nTo: test@example.test\r\nSubject: {subj}\r\nMessage-ID: <{i}@t>\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{body}\r\n".encode())
c.logout()

import server
app = server.mcp.streamable_http_app()
threading.Thread(target=lambda: uvicorn.run(app, host="127.0.0.1", port=8000, log_level="warning"), daemon=True).start()
h = httpx.Client(base_url="http://127.0.0.1:8000", headers={"Host": "mail.example.test"}, timeout=30)
for _ in range(40):
    try: h.get("/healthz"); break
    except Exception: time.sleep(.25)

def ok(name, cond, extra=""):
    print(("PASS " if cond else "FAIL ") + name, extra if not cond else "")
    if not cond: ok.failed = True
ok.failed = False
HD = {"Accept": "application/json, text/event-stream"}
def rpc(method, params, token=None):
    hd = dict(HD, **({"Authorization": f"Bearer {token}"} if token else {}))
    return h.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params}, headers=hd)

r = rpc("tools/list", {}); ok("no token refused", r.status_code == 401, r.text)
ok("bad token refused", rpc("tools/list", {}, "nope").status_code == 401)
m = h.get("/.well-known/oauth-authorization-server"); ok("auth metadata", m.status_code == 200, m.text)
m = h.get("/.well-known/oauth-protected-resource/mcp"); ok("resource metadata", m.status_code == 200, m.text)
CB = "https://claude.ai/api/mcp/auth_callback"
def reg(uri): return h.post("/register", json={"redirect_uris": [uri], "client_name": "t", "token_endpoint_auth_method": "none", "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"]})
ok("foreign callback refused", reg("https://evil.example/cb").status_code == 400)
for u in ("http://localhost:51234/callback", "http://127.0.0.1:8080/callback"):
    ok("Claude Code callback allowed " + u, reg(u).status_code == 201)
for u in ("http://localhost.evil.example:80/callback", "http://localhost:80@evil.example/callback",
          "http://localhost:8080/callback/../x", "http://192.168.1.5:8080/callback", "http://evil.example:80/callback"):
    ok("refused " + u, reg(u).status_code == 400)
r = reg(CB); ok("register", r.status_code == 201, r.text); cid = r.json()["client_id"]
ver = secrets.token_urlsafe(48); chal = base64.urlsafe_b64encode(hashlib.sha256(ver.encode()).digest()).rstrip(b"=").decode()
r = h.get("/authorize", params={"client_id": cid, "redirect_uri": CB, "response_type": "code", "code_challenge": chal, "code_challenge_method": "S256", "state": "s1", "scope": "mail", "resource": "https://mail.example.test/mcp"})
ok("authorize redirects to login", r.status_code == 302 and "/login" in r.headers["location"], r.text)
txn = parse_qs(urlparse(r.headers["location"]).query)["txn"][0]
ok("login page", h.get("/login", params={"txn": txn}).status_code == 200)
ok("wrong password refused", h.post("/login", data={"txn": txn, "password": "wrong"}).status_code == 401)
r = h.post("/login", data={"txn": txn, "password": PW}); ok("login", r.status_code == 302, r.text)
q = parse_qs(urlparse(r.headers["location"]).query); ok("state returned", q.get("state") == ["s1"])
tok = {"grant_type": "authorization_code", "code": q["code"][0], "redirect_uri": CB, "client_id": cid, "code_verifier": ver}
ok("wrong PKCE refused", h.post("/token", data={**tok, "code_verifier": "bad" * 20}).status_code == 400)
r = h.post("/token", data=tok); ok("token", r.status_code == 200, r.text); t = r.json()
ok("code reuse refused", h.post("/token", data=tok).status_code == 400)
r = h.post("/token", data={"grant_type": "refresh_token", "refresh_token": t["refresh_token"], "client_id": cid}); ok("refresh", r.status_code == 200, r.text)
A = r.json()["access_token"]
r = rpc("tools/list", {}, A); ok("tools listed", r.status_code == 200, r.text)
print("tools:", [x["name"] for x in r.json()["result"]["tools"]])
def call(name, **a):
    res = rpc("tools/call", {"name": name, "arguments": a}, A).json()["result"]
    return res.get("structuredContent") or res["content"], res.get("isError", False)
def subjects(folder="INBOX", **a): return [x["subject"] for x in call("search_messages", folder=folder, **a)[0]["messages"]]
r, e = call("list_folders"); ok("list_folders", not e, r)
s, e = call("search_messages"); ok("search all", not e and s["total_matches"] == 3, s)
ok("filter by subject", subjects(subject="PRIZE") == ["WIN a PRIZE"], subjects(subject="PRIZE"))
r, e = call("search_messages", text="g\u00fcnl\u00fck"); ok("Turkish text search", not e and r["total_matches"] == 1, r)
v = s["uidvalidity"]; uid = {x["subject"]: x["uid"] for x in s["messages"]}
r, e = call("get_message", folder="INBOX", uid=uid["Hello"], uidvalidity=v); ok("read message", not e and "real mail" in r["body"], r)
ok("reading leaves unread", len(subjects(unread_only=True)) == 3)
r, e = call("move_to_junk", folder="INBOX", uids=[uid["WIN a PRIZE"]], uidvalidity=v + 1); ok("stale ids refused", e, r)
r, e = call("move_to_junk", folder="INBOX", uids=[uid["WIN a PRIZE"], 9999], uidvalidity=v); ok("junk", not e and r["moved"] == 1 and r["not_found"] == [9999], r)
ok("only spam moved", subjects("Junk") == ["WIN a PRIZE"] and len(subjects()) == 2)
j = call("search_messages", folder="Junk")[0]
r, e = call("move_messages", folder="Junk", uids=[j["messages"][0]["uid"]], uidvalidity=j["uidvalidity"], destination="INBOX"); ok("restore", not e and len(subjects()) == 3, r)
r, e = call("move_to_trash", folder="INBOX", uids=[uid["Hello"]], uidvalidity=v); ok("trash", not e and subjects("Deleted Messages") == ["Hello"], r)
r, e = call("update_flags", folder="INBOX", uids=[uid["Fatura \u00f6demesi"]], uidvalidity=v, read=True); ok("mark read", not e and len(subjects(unread_only=True)) == 1, r)
r, e = call("create_draft", to=["x@example.test"], subject="Hi", body="draft"); ok("draft", not e and subjects("Drafts") == ["Hi"], r)
r, e = call("create_draft", to=["x@example.test"], subject="Hi\r\nBcc: z@z.z", body="d"); ok("header injection refused", e, r)
for _ in range(10): h.post("/login", data={"txn": "x", "password": "w"})
r = h.get("/authorize", params={"client_id": cid, "redirect_uri": CB, "response_type": "code", "code_challenge": chal, "code_challenge_method": "S256"})
txn = parse_qs(urlparse(r.headers["location"]).query)["txn"][0]
codes = [h.post("/login", data={"txn": txn, "password": "w"}).status_code for _ in range(11)]
ok("lockout after repeated failures", codes[-1] == 429, codes)
ok("no plain tokens on disk", A not in (tmp / "oauth.json").read_text())
sys.exit(1 if ok.failed else 0)
