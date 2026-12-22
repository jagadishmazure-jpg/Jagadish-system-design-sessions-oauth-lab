import pytest
from sessions_oauth.core import *
from sessions_oauth.scenario import run
NOW=1_700_000_000; SECRET=b"test-secret"
def store():
    ids=iter(["sid-1","sid-2"]); return SessionStore(ttl=100,id_factory=lambda: next(ids))
def server():
    ids=iter(["code-1","tok-1","code-2","tok-2"])
    return AuthorizationServer(id_factory=lambda: next(ids))
VER="verifier-0123456789-abcdefghijklmnopqrstuv"
def code(s,scopes=("orders:read",)):
    return s.authorize(user_id="u1",client_id="app",scopes=list(scopes),
        allowed_scopes=["orders:read","orders:write"],
        code_challenge=pkce_challenge(VER),now=NOW)

def test_cookie_envelope_flags():
    c=build_cookie("s","abc"); assert "HttpOnly" in c and "Secure" in c and "SameSite=Lax" in c
def test_cookie_samesite_none_needs_secure():
    with pytest.raises(AuthError): build_cookie("s","x",same_site="None",secure=False)
def test_cookie_parse_roundtrip():
    assert parse_cookie(build_cookie("s","abc"),"s")=="abc"
    assert parse_cookie("other=1","s") is None
def test_session_random_id_lookup():
    st=store(); sid=st.create("u1","grower",NOW)
    assert st.lookup(sid,NOW+1)["role"]=="grower"
def test_session_instant_logout():
    st=store(); sid=st.create("u1","grower",NOW); assert st.logout(sid)
    with pytest.raises(AuthError,match="session_not_found"): st.lookup(sid,NOW+1)
def test_session_expiry_deletes_row():
    st=store(); sid=st.create("u1","grower",NOW)
    with pytest.raises(AuthError,match="session_expired"): st.lookup(sid,NOW+100)
    assert len(st)==0
def test_session_unknown_id_rejected():
    with pytest.raises(AuthError): store().lookup("guessed",NOW)
def test_jwt_roundtrip_claims():
    t=sign_token({"sub":"u1","role":"grower"},SECRET,now=NOW,ttl=60)
    c=verify_token(t,SECRET,now=NOW+10); assert c["sub"]=="u1" and c["exp"]==NOW+60
def test_jwt_tampered_payload_rejected():
    import base64,json
    t=sign_token({"sub":"u1","role":"grower"},SECRET,now=NOW)
    h,p,s=t.split("."); d=json.loads(base64.urlsafe_b64decode(p+"="*(-len(p)%4)))
    d["role"]="admin"; bad=h+"."+base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()+"."+s
    with pytest.raises(AuthError,match="signature"): verify_token(bad,SECRET,now=NOW)
def test_jwt_wrong_secret_rejected():
    t=sign_token({"sub":"u1"},SECRET,now=NOW)
    with pytest.raises(AuthError): verify_token(t,b"other",now=NOW)
def test_jwt_expired_rejected():
    t=sign_token({"sub":"u1"},SECRET,now=NOW,ttl=10)
    with pytest.raises(AuthError,match="expired"): verify_token(t,SECRET,now=NOW+10)
def test_jwt_alg_none_bypass_rejected():
    import base64,json
    enc=lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
    evil=enc({"alg":"none","typ":"JWT"})+"."+enc({"sub":"u1","role":"admin","exp":NOW+999})+"."
    with pytest.raises(AuthError,match="alg"): verify_token(evil,SECRET,now=NOW)
def test_jwt_malformed_rejected():
    with pytest.raises(AuthError): verify_token("not-a-token",SECRET,now=NOW)
def test_pkce_challenge_is_hash_not_verifier():
    assert pkce_challenge(VER)!=VER and len(pkce_challenge(VER))==43
def test_oauth_happy_path_scoped_token():
    s=server(); g=s.exchange(code(s),client_id="app",code_verifier=VER,now=NOW+5)
    assert g["scope"]=="orders:read"
    assert s.check_access(g["access_token"],"orders:read",NOW+6)["user_id"]=="u1"
def test_oauth_stolen_code_without_verifier_rejected():
    s=server(); c=code(s)
    with pytest.raises(AuthError,match="pkce"): s.exchange(c,client_id="app",code_verifier="guess",now=NOW+5)
def test_oauth_code_single_use():
    s=server(); c=code(s); s.exchange(c,client_id="app",code_verifier=VER,now=NOW+5)
    with pytest.raises(AuthError,match="reused"): s.exchange(c,client_id="app",code_verifier=VER,now=NOW+6)
def test_oauth_code_expires():
    s=server(); c=code(s)
    with pytest.raises(AuthError,match="expired"): s.exchange(c,client_id="app",code_verifier=VER,now=NOW+121)
def test_oauth_scope_beyond_allowed_rejected():
    s=server()
    with pytest.raises(AuthError,match="scope"):
        s.authorize(user_id="u1",client_id="app",scopes=["admin"],allowed_scopes=["orders:read"],
                    code_challenge=pkce_challenge(VER),now=NOW)
def test_oauth_limited_scope_cannot_write():
    s=server(); g=s.exchange(code(s),client_id="app",code_verifier=VER,now=NOW+5)
    with pytest.raises(AuthError,match="scope_missing"):
        s.check_access(g["access_token"],"orders:write",NOW+6)
def test_oauth_revocation_is_instant():
    s=server(); g=s.exchange(code(s),client_id="app",code_verifier=VER,now=NOW+5)
    assert s.revoke(g["access_token"])
    with pytest.raises(AuthError,match="revoked"):
        s.check_access(g["access_token"],"orders:read",NOW+6)
def test_oauth_plain_pkce_method_rejected():
    s=server()
    with pytest.raises(AuthError,match="pkce"):
        s.authorize(user_id="u1",client_id="app",scopes=["orders:read"],allowed_scopes=["orders:read"],
                    code_challenge=VER,now=NOW,method="plain")
def test_oidc_id_token_identity():
    who=validate_id_token({"iss":"i","aud":"a","sub":"u1","exp":NOW+60,"nonce":"n"},
                          issuer="i",audience="a",now=NOW,nonce="n")
    assert who["user_id"]=="u1"
def test_oidc_wrong_audience_and_nonce_rejected():
    base={"iss":"i","aud":"other-app","sub":"u1","exp":NOW+60,"nonce":"n"}
    with pytest.raises(AuthError,match="audience"):
        validate_id_token(base,issuer="i",audience="a",now=NOW,nonce="n")
    base["aud"]="a"
    with pytest.raises(AuthError,match="nonce"):
        validate_id_token(base,issuer="i",audience="a",now=NOW,nonce="different")
def test_demo_scenario_safe_end_state():
    lines=run(); assert lines[-1].endswith("safe=True")
    assert any("Stolen code" in x and "rejected" in x for x in lines)
