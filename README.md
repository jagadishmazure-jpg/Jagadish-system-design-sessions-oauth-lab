# Jagadish-system-design-sessions-oauth-lab

**Recruiter summary.** How a web app remembers who you are, as tested
offline code: a cookie envelope (`HttpOnly; Secure; SameSite=Lax`)
carrying only a random session ID, a server-side session store with
instant logout, a JWT-like HMAC-signed token (who / role / expiry,
verified with no lookup, tampering and `alg=none` rejected), an
OAuth 2.0 authorization-code flow with PKCE where a stolen code is
useless without the verifier, limited revocable scopes, and OIDC
ID-token identity checks (`iss` / `aud` / `exp` / `sub` / `nonce`).
Fictional NorthHarvest scenario. **25 tests, all passing
locally; standard library only, no network, no keys, no live identity
provider.** Every external system is a labelled deterministic stand-in.

## Test count

```text
25 tests
```

## Demo

```text
01 Cookie envelope: nh_session=sid-aaa; Path=/; Max-Age=3600; SameSite=Lax; HttpOnly; Secure
02 Session lookup: user=farmer-7 rows=1
03 Instant logout: next lookup rejected reason=session_not_found
04 JWT verify (no lookup): sub=farmer-7 role=grower exp_in=900s
05 Tampered role=admin rejected: reason=token_signature_invalid
06 Expired JWT rejected: reason=token_expired
07 Stolen code without verifier rejected: reason=pkce_verifier_mismatch
08 Code+verifier exchanged: scope=orders:read expires_in=900
09 Limited scope enforced: orders:write reason=scope_missing
10 Revoked OAuth token rejected: reason=token_revoked
11 OIDC ID token identity: user=farmer-7 name=Fictional Farmer
Final safe state: session_deleted=True jwt_tamper_rejected=True stolen_code_rejected=True scope_limited=True revoked=True safe=True
```

## Purpose — who this is for

For an engineer who wants to show, not just describe, the difference
between a session (state on the server, instant revocation, a lookup
per request) and a JWT (state in a signed token, no lookup, hard to
revoke before expiry), and why OAuth gives an app limited, revocable
access without ever seeing a password — with PKCE protecting mobile
and single-page apps, and OIDC adding verified identity on top.

## Architecture

```mermaid
flowchart LR
    Browser -->|cookie: random session ID| API
    API -->|lookup / delete on logout| Store[(session store / Redis shape)]
    Mobile -->|code + PKCE challenge| Auth[authorization server]
    Mobile -->|code + verifier| Auth
    Auth -->|scoped, revocable token| Mobile
    API -->|verify signature + expiry, no lookup| JWT[JWT-like token]
```

## Module map

| File | Idea |
|---|---|
| `sessions_oauth/core.py` | Cookie envelope, `SessionStore`, `sign_token`/`verify_token`, `AuthorizationServer` (code + PKCE + scopes + revoke), `validate_id_token` |
| `sessions_oauth/scenario.py` | NorthHarvest end-to-end demo |
| `tests/test_sessions_oauth.py` | Happy paths plus every gate/bypass case below |

## Gates and bypass attempts (all rejected, all tested)

- Tampered JWT payload (`role` edited to `admin`) → `token_signature_invalid`.
- `alg=none` unsigned token → `token_alg_rejected` (algorithm is pinned).
- Expired JWT / session / authorization code → rejected, session row deleted.
- Stolen authorization code with a guessed verifier → `pkce_verifier_mismatch`.
- Code replay after a successful exchange → `code_reused`.
- Scope beyond what was allowed, and writing with a read-only token → rejected.
- Revoked OAuth token and logged-out session → rejected on the next request.
- OIDC ID token for the wrong audience or with the wrong nonce → rejected.

## Knowledge checks

1. Why does the cookie hold a random ID instead of the user's data?
2. What do you gain and lose moving from sessions to JWTs?
3. Why is a JWT payload readable by anyone, and why is that still safe?
4. What exactly does PKCE prove, and which app types need it most?
5. OAuth answers "what may this app do?" — what question does OIDC answer?

## Run it

```bash
python3 scripts/demo.py
uv run --no-project --with pytest python -m pytest -q
```

## Honesty notes

Offline teaching model: HMAC signing stands in for production JWT
libraries and asymmetric keys, an in-memory dict stands in for Redis,
and the authorization server is a deterministic stand-in — no real
identity provider, browser, or network is involved. NorthHarvest is
fictional; demo numbers describe the scenario only.
