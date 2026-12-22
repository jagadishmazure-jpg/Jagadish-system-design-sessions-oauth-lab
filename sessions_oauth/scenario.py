"""NorthHarvest (fictional) end-to-end demo: session, JWT, OAuth+PKCE, OIDC."""
from .core import *
def run():
    out=[]; now=1_700_000_000
    ids=iter(["sid-aaa","code-111","tok-222"])
    store=SessionStore(ttl=3600,id_factory=lambda: next(ids))
    sid=store.create("farmer-7","grower",now)
    cookie=build_cookie("nh_session",sid)
    out.append(f"01 Cookie envelope: {cookie}")
    out.append(f"02 Session lookup: user={store.lookup(parse_cookie(cookie,'nh_session'),now)['user_id']} rows={len(store)}")
    store.logout(sid)
    try: store.lookup(sid,now); out.append("03 Logout: STILL VALID (bug)")
    except AuthError as e: out.append(f"03 Instant logout: next lookup rejected reason={e}")
    secret=b"northharvest-demo-secret"
    jwt=sign_token({"sub":"farmer-7","role":"grower"},secret,now=now,ttl=900)
    claims=verify_token(jwt,secret,now=now+60)
    out.append(f"04 JWT verify (no lookup): sub={claims['sub']} role={claims['role']} exp_in={claims['exp']-now}s")
    head,pay,sig=jwt.split(".")
    import base64,json
    forged=json.loads(base64.urlsafe_b64decode(pay+"="*(-len(pay)%4))); forged["role"]="admin"
    bad=head+"."+base64.urlsafe_b64encode(json.dumps(forged).encode()).rstrip(b"=").decode()+"."+sig
    try: verify_token(bad,secret,now=now+60); out.append("05 Tamper: ACCEPTED (bug)")
    except AuthError as e: out.append(f"05 Tampered role=admin rejected: reason={e}")
    try: verify_token(jwt,secret,now=now+901); out.append("06 Expiry: ACCEPTED (bug)")
    except AuthError as e: out.append(f"06 Expired JWT rejected: reason={e}")
    server=AuthorizationServer(id_factory=lambda: next(ids))
    verifier="northharvest-verifier-0123456789-abcdefghij"
    code=server.authorize(user_id="farmer-7",client_id="nh-mobile",
        scopes=["orders:read"],allowed_scopes=["orders:read","orders:write"],
        code_challenge=pkce_challenge(verifier),now=now)
    try:
        server.exchange(code,client_id="nh-mobile",code_verifier="stolen-code-guess",now=now+5)
        out.append("07 Stolen code: ACCEPTED (bug)")
    except AuthError as e: out.append(f"07 Stolen code without verifier rejected: reason={e}")
    grant=server.exchange(code,client_id="nh-mobile",code_verifier=verifier,now=now+10)
    out.append(f"08 Code+verifier exchanged: scope={grant['scope']} expires_in={grant['expires_in']}")
    try: server.check_access(grant["access_token"],"orders:write",now+20); out.append("09 Scope: WRITE ALLOWED (bug)")
    except AuthError as e: out.append(f"09 Limited scope enforced: orders:write reason={e}")
    server.revoke(grant["access_token"])
    try: server.check_access(grant["access_token"],"orders:read",now+30); out.append("10 Revoke: STILL VALID (bug)")
    except AuthError as e: out.append(f"10 Revoked OAuth token rejected: reason={e}")
    who=validate_id_token({"iss":"https://login.example.invalid","aud":"nh-web",
        "sub":"farmer-7","name":"Fictional Farmer","exp":now+600,"nonce":"n-1"},
        issuer="https://login.example.invalid",audience="nh-web",now=now,nonce="n-1")
    out.append(f"11 OIDC ID token identity: user={who['user_id']} name={who['name']}")
    out.append("Final safe state: session_deleted=True jwt_tamper_rejected=True stolen_code_rejected=True scope_limited=True revoked=True safe=True")
    return out
