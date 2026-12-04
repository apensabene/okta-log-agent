r"""
OASIS web front end (FastAPI): the same tools and prompt as oasis.py, behind Okta sign-in.
Each chat keeps its own conversation, and every tool call is audited with the signed-in user.

Setup:  pip install -r requirements.txt
Env:    everything oasis.py needs, plus an Okta OIDC Web app for tester sign-in:
        OAUTH_OKTA_DOMAIN=your-org.okta.com          (no https://)
        OAUTH_OKTA_CLIENT_ID=0oa...
        OAUTH_OKTA_CLIENT_SECRET=...
        OAUTH_OKTA_AUTHORIZATION_SERVER_ID=false     (org authorization server; omit to use "default")
        APP_SESSION_SECRET=...                         (strong random secret for session signing)
        APP_BASE_URL=https://your-app.example.com    (public URL; taken from Render automatically)
        OASIS_RATE_PER_MINUTE=6 / OASIS_RATE_PER_HOUR=60   (optional per-user question limits)
        OASIS_AUTHZ_CACHE_SECONDS=60                  (optional; how long a passed Okta access check is reused)
        Sign-in redirect URI on the Okta app: <public URL>/auth/callback
Run:    uvicorn app:app --host 127.0.0.1 --port 8000
"""

import asyncio
import base64
import collections
import hashlib
import json
import os
import secrets
import sys
import time
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlencode

import anthropic
import requests
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel, Field
from starlette.middleware.sessions import SessionMiddleware

import oasis

_ALLOWED_USER_STATUSES = {"ACTIVE", "PASSWORD_EXPIRED", "RECOVERY"}
_MAX_HISTORY_MESSAGES = 60
_MAX_SESSIONS = 500
_SESSION_TTL_SECONDS = 8 * 60 * 60

# Per-user limits on /api/chat. One question can cost up to 8 model calls and several System Log pages,
# and the Okta management API rate limit is shared with every admin in the org.
_RATE_PER_MINUTE = int(os.environ.get("OASIS_RATE_PER_MINUTE", "6"))
_RATE_PER_HOUR = int(os.environ.get("OASIS_RATE_PER_HOUR", "60"))
# A positive authorization result is reused this long (seconds) instead of 2 Okta calls per request.
# Denials are never cached. Revocation therefore takes effect within this window.
_AUTHZ_CACHE_SECONDS = int(os.environ.get("OASIS_AUTHZ_CACHE_SECONDS", "60"))

client = anthropic.AsyncAnthropic()

# conv_id -> {"user_id": str, "messages": list[dict[str, Any]], "vault": oasis.PiiVault, "last_seen": float}
_CONVERSATIONS: dict[str, dict[str, Any]] = {}
# Okta user ID -> monotonic times of recent /api/chat requests (pruned to the last hour)
_REQUEST_TIMES: dict[str, collections.deque[float]] = {}
# Okta user ID -> lock held while one of that user's questions is running
_USER_LOCKS: dict[str, asyncio.Lock] = {}
# Okta user ID -> monotonic time until which the last successful authorization check is trusted
_AUTHZ_OK_UNTIL: dict[str, float] = {}


def _rate_limited(user_id: str) -> str | None:
    """Sliding-window check. Records the request and returns None if allowed, else a reason."""
    now = time.monotonic()
    times = _REQUEST_TIMES.setdefault(user_id, collections.deque())
    while times and now - times[0] > 3600:
        times.popleft()
    if len(times) >= _RATE_PER_HOUR:
        return f"Hourly limit of {_RATE_PER_HOUR} questions reached. Try again later."
    if sum(1 for t in times if now - t <= 60) >= _RATE_PER_MINUTE:
        return f"Limit of {_RATE_PER_MINUTE} questions per minute reached. Wait a moment and retry."
    times.append(now)
    return None


def _prune_rate_state() -> None:
    now = time.monotonic()
    for uid in [u for u, t in _REQUEST_TIMES.items() if not t or now - t[-1] > 3600]:
        _REQUEST_TIMES.pop(uid, None)
        lock = _USER_LOCKS.get(uid)
        if lock is not None and not lock.locked():
            _USER_LOCKS.pop(uid, None)
    for uid in [u for u, until in _AUTHZ_OK_UNTIL.items() if until < now]:
        _AUTHZ_OK_UNTIL.pop(uid, None)


async def _authorized(user_id: str) -> bool:
    """_still_authorized with a short cache of successful results."""
    if _AUTHZ_OK_UNTIL.get(user_id, 0) > time.monotonic():
        return True
    ok = await asyncio.to_thread(_still_authorized, user_id)
    if ok:
        _AUTHZ_OK_UNTIL[user_id] = time.monotonic() + _AUTHZ_CACHE_SECONDS
    else:
        _AUTHZ_OK_UNTIL.pop(user_id, None)
    return ok


def _base_url(request: Request) -> str:
    render_url = os.environ.get("RENDER_EXTERNAL_URL", "").strip()
    if render_url:
        return render_url.rstrip("/")
    configured = os.environ.get("APP_BASE_URL", "").strip()
    if configured:
        return configured.rstrip("/")
    return str(request.base_url).rstrip("/")


def _auth_server_path() -> str:
    domain = os.environ.get("OAUTH_OKTA_DOMAIN", "").strip().removeprefix("https://").removeprefix("http://")
    if not domain:
        raise RuntimeError("Missing OAUTH_OKTA_DOMAIN")
    auth_server_id = os.environ.get("OAUTH_OKTA_AUTHORIZATION_SERVER_ID", "default").strip()
    if auth_server_id.lower() in {"", "false", "org"}:
        return f"https://{domain}/oauth2/v1"
    return f"https://{domain}/oauth2/{quote(auth_server_id, safe='')}/v1"


def _code_challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _prune_sessions() -> None:
    now = time.monotonic()
    expired = [
        sid for sid, data in _CONVERSATIONS.items()
        if now - data["last_seen"] > _SESSION_TTL_SECONDS
    ]
    for sid in expired:
        _CONVERSATIONS.pop(sid, None)
    while len(_CONVERSATIONS) > _MAX_SESSIONS:
        oldest_sid = min(_CONVERSATIONS, key=lambda k: _CONVERSATIONS[k]["last_seen"])
        _CONVERSATIONS.pop(oldest_sid, None)
    _prune_rate_state()


def _get_or_create_conv(request: Request, user_id: str) -> dict[str, Any]:
    _prune_sessions()
    conv_id = request.session.get("conv_id")
    record = _CONVERSATIONS.get(conv_id) if conv_id else None
    if record is None or record["user_id"] != user_id:
        conv_id = str(uuid.uuid4())
        request.session["conv_id"] = conv_id
        record = {"user_id": user_id, "messages": [], "vault": oasis.PiiVault(), "last_seen": time.monotonic()}
        _CONVERSATIONS[conv_id] = record
    else:
        record["last_seen"] = time.monotonic()
    return record


def _still_authorized(user_id: str) -> bool:
    """Re-check against Okta that the user is enabled and still assigned to the OIDC sign-in app.
    Takes the immutable Okta user ID (the OIDC `sub`), never a login or email.
    Fails closed: any error or unexpected response denies access."""
    app_id = os.environ.get("OAUTH_OKTA_CLIENT_ID")
    if not user_id or not app_id:
        return False
    try:
        r = requests.get(
            f"{oasis.ORG}/api/v1/users/{quote(user_id, safe='')}",
            headers=oasis._headers(),
            timeout=15,
        )
        if r.status_code != 200:
            return False
        u = r.json()
        # Okta also resolves logins on this endpoint; insist the record is the exact ID we asked for.
        if u.get("status") not in _ALLOWED_USER_STATUSES or u.get("id") != user_id:
            return False
        r = requests.get(
            f"{oasis.ORG}/api/v1/apps/{quote(app_id, safe='')}/users/{quote(u['id'], safe='')}",
            headers=oasis._headers(),
            timeout=15,
        )
        if r.status_code != 200:
            return False
        return r.json().get("status") != "INACTIVE"
    except Exception:
        return False


def _exchange_code_for_identity(code: str, code_verifier: str, redirect_uri: str) -> tuple[str, str] | None:
    """Return (okta_user_id, display_name) for the signed-in user, or None.

    Identity is the `sub` claim, the immutable Okta user ID. Email and preferred_username are used
    only for display: they are profile attributes that users may be able to edit, so trusting them
    would let one person be authorized and audited as another."""
    client_id = os.environ.get("OAUTH_OKTA_CLIENT_ID", "").strip()
    client_secret = os.environ.get("OAUTH_OKTA_CLIENT_SECRET", "").strip()
    if not client_id or not client_secret:
        return None
    base = _auth_server_path()
    if not base.startswith("https://"):
        raise ValueError("OAuth token endpoint must use HTTPS")
    token_url = f"{base}/token"
    userinfo_url = f"{base}/userinfo"
    try:
        token_resp = requests.post(  # nosemgrep: request-with-http
            token_url,
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": redirect_uri,
                "client_id": client_id,
                "client_secret": client_secret,
                "code_verifier": code_verifier,
            },
            headers={"Accept": "application/json"},
            timeout=15,
        )
        if token_resp.status_code != 200:
            return None
        access_token = token_resp.json().get("access_token")
        if not access_token:
            return None
        ui_resp = requests.get(
            userinfo_url,
            headers={"Authorization": f"Bearer {access_token}", "Accept": "application/json"},
            timeout=15,
        )
        if ui_resp.status_code != 200:
            return None
        info = ui_resp.json()
        sub = info.get("sub")
        if not isinstance(sub, str) or not sub:
            return None
        return sub, info.get("email") or info.get("preferred_username") or sub
    except Exception:
        return None


async def ask(
    messages: list[dict[str, Any]], question: str, user_id: str, user_label: str, vault: oasis.PiiVault
) -> tuple[str, list[dict[str, Any]]]:
    """Run one question to completion and return (answer, tool_events).

    PII boundary: everything appended to `messages` (and so sent to the model) passes through
    vault.scrub first. Real values are restored only for Okta tool calls, the audit trail, and the
    answer returned to the signed-in user."""
    messages.append({"role": "user", "content": vault.scrub_text(question)})
    tool_events: list[dict[str, Any]] = []

    for _ in range(8):  # hard loop cap
        resp = await client.messages.create(
            model=oasis.MODEL,
            max_tokens=2000,
            system=oasis.SYSTEM,
            tools=oasis.TOOLS,
            messages=messages,
        )
        messages.append({"role": "assistant", "content": resp.content})
        if resp.stop_reason != "tool_use":
            answer = "".join(b.text for b in resp.content if b.type == "text")
            return vault.restore_text(answer), tool_events

        results: list[dict[str, Any]] = []
        for b in resp.content:
            if b.type == "tool_use":
                # The model only knows tokens; swap them back so Okta and the audit get real values.
                args = vault.restore(b.input) if isinstance(b.input, dict) else {}
                oasis.audit(b.name, args, user_id, user_label)
                # The host's disk is not persistent, so the audit trail also goes to the service logs.
                print(
                    f"[audit] {json.dumps({'user': user_id, 'user_label': user_label, 'tool': b.name, 'args': args})}",
                    file=sys.stderr,
                    flush=True,
                )
                try:
                    out = await asyncio.to_thread(oasis.TOOL_FUNCS[b.name], **args)
                    status = f"Okta error: {out['error']}" if isinstance(out, dict) and out.get("error") else "done"
                except Exception as ex:
                    out = {"error": str(ex)}
                    status = f"Okta error: {out['error']}"
                tool_events.append({"tool": b.name, "status": status})
                results.append(
                    {
                        "type": "tool_result",
                        "tool_use_id": b.id,
                        "content": json.dumps(vault.scrub(out)),
                    }
                )
        messages.append({"role": "user", "content": results})

    return "Stopped: too many tool calls.", tool_events


class ChatRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=16000)


session_secret = (
    os.environ.get("APP_SESSION_SECRET")
    or secrets.token_urlsafe(32)
)
is_production = bool(os.environ.get("RENDER_EXTERNAL_URL") or os.environ.get("APP_BASE_URL", "").startswith("https://"))

app = FastAPI(title="OASIS")
app.add_middleware(
    SessionMiddleware,
    secret_key=session_secret,
    same_site="lax",
    https_only=is_production,
)


@app.get("/auth/login")
async def login(request: Request):
    client_id = os.environ.get("OAUTH_OKTA_CLIENT_ID", "").strip()
    if not client_id:
        raise HTTPException(status_code=500, detail="OAUTH_OKTA_CLIENT_ID is not configured")
    state = secrets.token_urlsafe(24)
    code_verifier = secrets.token_urlsafe(32)
    request.session["oauth_state"] = state
    request.session["code_verifier"] = code_verifier

    redirect_uri = f"{_base_url(request)}/auth/callback"
    params = {
        "client_id": client_id,
        "response_type": "code",
        "scope": "openid profile email",
        "redirect_uri": redirect_uri,
        "state": state,
        "code_challenge": _code_challenge(code_verifier),
        "code_challenge_method": "S256",
    }
    return RedirectResponse(url=f"{_auth_server_path()}/authorize?{urlencode(params)}")


@app.get("/auth/callback")
async def auth_callback(request: Request, code: str | None = None, state: str | None = None, error: str | None = None):
    if error or not code or not state:
        raise HTTPException(status_code=400, detail="Okta sign-in failed or was cancelled")
    expected_state = request.session.pop("oauth_state", None)
    code_verifier = request.session.pop("code_verifier", None)
    if not expected_state or not code_verifier or state != expected_state:
        raise HTTPException(status_code=400, detail="Invalid OAuth state")

    redirect_uri = f"{_base_url(request)}/auth/callback"
    identity = await asyncio.to_thread(_exchange_code_for_identity, code, code_verifier, redirect_uri)
    if not identity:
        raise HTTPException(status_code=403, detail="Access denied: your account is not authorized")
    user_id, user_label = identity
    _AUTHZ_OK_UNTIL.pop(user_id, None)  # always a fresh check at sign-in
    if not await _authorized(user_id):
        raise HTTPException(status_code=403, detail="Access denied: your account is not authorized")

    request.session.clear()  # drop anything from a previous sign-in, including an old conv_id
    request.session["user_id"] = user_id
    request.session["user"] = user_label  # display only
    return RedirectResponse(url="/")


@app.post("/auth/logout")
async def logout(request: Request):
    conv_id = request.session.pop("conv_id", None)
    if conv_id:
        _CONVERSATIONS.pop(conv_id, None)
    request.session.clear()
    return {"status": "logged_out"}


def _session_user(request: Request) -> tuple[str, str] | None:
    """(okta_user_id, display_label) from the signed session cookie. Sessions created before
    identities were keyed on the Okta user ID have no user_id and must sign in again."""
    user_id = request.session.get("user_id")
    if not user_id:
        return None
    return user_id, request.session.get("user") or user_id


@app.get("/")
async def index(request: Request):
    who = _session_user(request)
    if not who:
        request.session.clear()
        return RedirectResponse(url="/auth/login")
    if not await _authorized(who[0]):
        request.session.clear()
        return HTMLResponse(
            "<h3>Access denied: your account is no longer authorized to use this application.</h3>",
            status_code=403,
        )
    static_ui = Path(__file__).parent / "static" / "index.html"
    if static_ui.exists():
        return FileResponse(static_ui)
    return HTMLResponse(_FALLBACK_HTML)


@app.post("/api/chat")
async def chat(req: ChatRequest, request: Request):
    who = _session_user(request)
    if not who:
        request.session.clear()
        return JSONResponse({"detail": "Authentication required"}, status_code=401)
    user_id, user_label = who

    # One question at a time per user: protects the shared Okta rate limit and keeps two requests
    # from interleaving writes to the same conversation history.
    lock = _USER_LOCKS.setdefault(user_id, asyncio.Lock())
    if lock.locked():
        return JSONResponse(
            {"detail": "Your previous question is still running. Wait for it to finish."},
            status_code=429,
        )
    # Checked before the Okta authorization lookup, so throttled requests cost no Okta API calls.
    limited = _rate_limited(user_id)
    if limited:
        return JSONResponse({"detail": limited}, status_code=429, headers={"Retry-After": "60"})

    async with lock:
        # Re-validate on every message even when a session cookie already exists (cached briefly).
        if not await _authorized(user_id):
            request.session.clear()
            return JSONResponse(
                {"detail": "Access denied: your account is no longer authorized to use this application."},
                status_code=403,
            )

        conv = _get_or_create_conv(request, user_id)
        messages = conv["messages"]
        checkpoint = len(messages)

        try:
            answer, tool_events = await ask(messages, req.message, user_id, user_label, conv["vault"])
            if len(messages) > _MAX_HISTORY_MESSAGES:
                # Questions have string content; tool results have lists of content blocks.
                cutoff = len(messages) - _MAX_HISTORY_MESSAGES
                while cutoff < len(messages):
                    msg = messages[cutoff]
                    if msg["role"] == "user" and isinstance(msg["content"], str):
                        break
                    cutoff += 1
                del messages[:cutoff]
            return {"user": user_label, "reply": answer, "tools": tool_events}
        except asyncio.CancelledError:
            del messages[checkpoint:]
            raise
        except Exception as ex:
            del messages[checkpoint:]
            raise HTTPException(status_code=500, detail=f"Error: {ex}") from ex


_FALLBACK_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>OASIS</title>
  <style>
    body { font-family: system-ui, sans-serif; max-width: 840px; margin: 2rem auto; padding: 0 1rem; background: #0f172a; color: #f8fafc; }
    header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 1rem; }
    #log { border: 1px solid #334155; border-radius: 8px; padding: 1rem; height: 65vh; overflow-y: auto; background: #1e293b; white-space: pre-wrap; }
    .msg { margin-bottom: 1rem; line-height: 1.5; }
    .user { color: #38bdf8; font-weight: 600; }
    .meta { color: #94a3b8; font-size: 0.85rem; margin-bottom: 0.25rem; }
    form { display: flex; gap: 0.5rem; margin-top: 1rem; }
    input { flex: 1; padding: 0.75rem; border-radius: 6px; border: 1px solid #475569; background: #1e293b; color: #f8fafc; }
    button { padding: 0.75rem 1.25rem; border-radius: 6px; border: none; background: #2563eb; color: #fff; font-weight: 600; cursor: pointer; }
    button.secondary { background: #334155; }
    button:disabled { opacity: 0.5; }
  </style>
</head>
<body>
  <header>
    <h2>OASIS</h2>
    <button id="logout-btn" class="secondary" type="button">Sign out</button>
  </header>
  <div id="log"></div>
  <form id="chat-form">
    <input id="msg-input" type="text" placeholder="Ask OASIS about Okta logs or users..." autocomplete="off" required />
    <button id="send-btn" type="submit">Send</button>
  </form>
  <script>
    const log = document.getElementById("log");
    const form = document.getElementById("chat-form");
    const input = document.getElementById("msg-input");
    const sendBtn = document.getElementById("send-btn");
    const logoutBtn = document.getElementById("logout-btn");

    function appendLine(cls, text) {
      const el = document.createElement("div");
      el.className = cls;
      el.textContent = text;
      log.appendChild(el);
      log.scrollTop = log.scrollHeight;
    }

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const text = input.value.trim();
      if (!text) return;
      appendLine("msg user", "You: " + text);
      input.value = "";
      sendBtn.disabled = true;
      try {
        const res = await fetch("/api/chat", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ message: text })
        });
        if (res.status === 401) {
          window.location.href = "/auth/login";
          return;
        }
        const data = await res.json();
        if (!res.ok) throw new Error(data.detail || "Request failed");
        if (data.tools && data.tools.length) {
          appendLine("meta", "Tools: " + data.tools.map(t => `${t.tool} (${t.status})`).join(", "));
        }
        appendLine("msg", "OASIS: " + data.reply);
      } catch (err) {
        appendLine("msg", "Error: " + err.message);
      } finally {
        sendBtn.disabled = false;
        input.focus();
      }
    });

    logoutBtn.addEventListener("click", async () => {
      await fetch("/auth/logout", { method: "POST" });
      window.location.href = "/auth/login";
    });
  </script>
</body>
</html>
"""