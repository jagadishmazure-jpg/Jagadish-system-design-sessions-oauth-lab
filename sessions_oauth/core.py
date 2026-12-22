"""Core models: cookie envelope, server sessions, JWT-like HMAC tokens,
OAuth 2.0 authorization-code flow with PKCE, and OIDC ID-token claims.

Deterministic and offline: clocks and ID factories are injected so tests
never depend on wall time or randomness. This is a teaching model of the
shapes and gates, not a production auth library.
"""
import base64, hashlib, hmac, json, secrets

__all__=["AuthError","build_cookie","parse_cookie","SessionStore","sign_token",
"verify_token","pkce_challenge","AuthorizationServer","validate_id_token"]

class AuthError(Exception):
    """Raised with a stable machine-readable reason, e.g. 'token_expired'."""

def build_cookie(name, value, *, max_age=3600, http_only=True, secure=True,
                 same_site="Lax", path="/"):
    """The cookie is an envelope: a name/value plus rules for the browser.
    HttpOnly keeps JavaScript from reading it; Secure limits it to HTTPS;
    SameSite limits cross-site sending (CSRF defence in depth)."""
    if same_site not in ("Lax","Strict","None"):
        raise AuthError("bad_same_site")
    if same_site=="None" and not secure:
        raise AuthError("samesite_none_requires_secure")
    parts=[f"{name}={value}",f"Path={path}",f"Max-Age={max_age}",f"SameSite={same_site}"]
    if http_only: parts.append("HttpOnly")
    if secure: parts.append("Secure")
    return "; ".join(parts)

def parse_cookie(header, name):
    for chunk in (header or "").split(";"):
        k,_,v=chunk.strip().partition("=")
        if k==name and v: return v
    return None

class SessionStore:
    """Server-side sessions: the cookie holds only a random ID; the real
    data lives server-side (Redis in production). Logout = delete the row,
    so it takes effect on the very next request. Cost: a lookup per request."""
    def __init__(self, *, ttl=3600, id_factory=None):
        self.ttl=ttl; self._rows={}
        self._ids=id_factory or (lambda: secrets.token_urlsafe(32))
    def create(self, user_id, role, now):
        sid=self._ids()
        self._rows[sid]={"user_id":user_id,"role":role,"created":now,"expires":now+self.ttl}
        return sid
    def lookup(self, sid, now):
        row=self._rows.get(sid)
        if row is None: raise AuthError("session_not_found")
        if now>=row["expires"]:
            del self._rows[sid]; raise AuthError("session_expired")
        return dict(row)
    def logout(self, sid):
        return self._rows.pop(sid,None) is not None  # instant revocation
    def __len__(self): return len(self._rows)

def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text+"="*(-len(text)%4))

def sign_token(claims, secret: bytes, *, now, ttl=900):
    """JWT-like token: header.payload.signature, HMAC-SHA256 signed.
    The payload is readable by anyone (base64, not encryption); the
    signature only proves it was issued by us and not changed."""
    header={"alg":"HS256","typ":"JWT"}
    payload=dict(claims); payload["iat"]=now; payload["exp"]=now+ttl
    signing=_b64(json.dumps(header,separators=(",",":"),sort_keys=True).encode())+"."+\
            _b64(json.dumps(payload,separators=(",",":"),sort_keys=True).encode())
    sig=hmac.new(secret,signing.encode(),hashlib.sha256).digest()
    return signing+"."+_b64(sig)

def verify_token(token, secret: bytes, *, now):
    """No store lookup: check shape, algorithm, signature, then expiry.
    Trade-off: a valid token cannot be individually revoked before exp."""
    try: head,pay,sig=token.split(".")
    except (ValueError,AttributeError): raise AuthError("token_malformed")
    try:
        header=json.loads(_unb64(head)); claims=json.loads(_unb64(pay))
    except Exception: raise AuthError("token_malformed")
    if header.get("alg")!="HS256": raise AuthError("token_alg_rejected")  # no alg=none bypass
    expected=_b64(hmac.new(secret,f"{head}.{pay}".encode(),hashlib.sha256).digest())
    if not hmac.compare_digest(expected,sig): raise AuthError("token_signature_invalid")
    if now>=claims.get("exp",0): raise AuthError("token_expired")
    return claims

def pkce_challenge(verifier: str) -> str:
    """S256: challenge = base64url(SHA256(verifier)). The verifier itself
    never travels in the authorization request."""
    return _b64(hashlib.sha256(verifier.encode()).digest())

class AuthorizationServer:
    """OAuth 2.0 authorization-code flow with PKCE (RFC 6749 + 7636 shape).
    A short-lived, single-use code is exchanged for a scoped access token.
    A stolen code is useless without the original code_verifier."""
    def __init__(self, *, code_ttl=120, token_ttl=900, id_factory=None):
        self.code_ttl=code_ttl; self.token_ttl=token_ttl
        self._ids=id_factory or (lambda: secrets.token_urlsafe(24))
        self._codes={}; self._tokens={}
    def authorize(self, *, user_id, client_id, scopes, allowed_scopes,
                  code_challenge, now, method="S256"):
        if method!="S256": raise AuthError("pkce_method_rejected")
        if not code_challenge: raise AuthError("pkce_required")
        granted=[s for s in scopes if s in allowed_scopes]
        if set(granted)!=set(scopes): raise AuthError("scope_not_allowed")
        code=self._ids()
        self._codes[code]={"user_id":user_id,"client_id":client_id,"scopes":granted,
                           "challenge":code_challenge,"expires":now+self.code_ttl,"used":False}
        return code
    def exchange(self, code, *, client_id, code_verifier, now):
        row=self._codes.get(code)
        if row is None: raise AuthError("code_not_found")
        if row["used"]: raise AuthError("code_reused")
        if now>=row["expires"]: raise AuthError("code_expired")
        if client_id!=row["client_id"]: raise AuthError("client_mismatch")
        # The PKCE gate: only the app that started the flow knows the verifier.
        if not hmac.compare_digest(pkce_challenge(code_verifier or ""),row["challenge"]):
            raise AuthError("pkce_verifier_mismatch")
        row["used"]=True
        token=self._ids()
        self._tokens[token]={"user_id":row["user_id"],"scopes":list(row["scopes"]),
                             "expires":now+self.token_ttl,"revoked":False}
        return {"access_token":token,"token_type":"Bearer",
                "expires_in":self.token_ttl,"scope":" ".join(row["scopes"])}
    def check_access(self, token, required_scope, now):
        row=self._tokens.get(token)
        if row is None: raise AuthError("token_not_found")
        if row["revoked"]: raise AuthError("token_revoked")
        if now>=row["expires"]: raise AuthError("token_expired")
        if required_scope not in row["scopes"]: raise AuthError("scope_missing")
        return dict(row)
    def revoke(self, token):
        row=self._tokens.get(token)
        if row is None: return False
        row["revoked"]=True; return True  # OAuth tokens here are revocable

def validate_id_token(claims, *, issuer, audience, now, nonce=None):
    """OIDC adds an ID token (identity) on top of OAuth (access).
    'Login with <provider>' works because iss/aud/exp/sub/nonce are checked."""
    if claims.get("iss")!=issuer: raise AuthError("id_token_issuer_mismatch")
    if claims.get("aud")!=audience: raise AuthError("id_token_audience_mismatch")
    if now>=claims.get("exp",0): raise AuthError("id_token_expired")
    if not claims.get("sub"): raise AuthError("id_token_subject_missing")
    if nonce is not None and claims.get("nonce")!=nonce:
        raise AuthError("id_token_nonce_mismatch")
    return {"user_id":claims["sub"],"name":claims.get("name","")}
