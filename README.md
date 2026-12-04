# OASIS

**Okta Access Security Intelligence System**

A read-only Okta IAM troubleshooting assistant built with FastAPI/Uvicorn, Okta OIDC authentication, an Okta API Services app (`private_key_jwt`), and the Anthropic Python SDK. Ask it a question in plain English (for example, `"Check the environment for recent login activity and determine if anything is suspicious or not working correctly"`), and it queries Okta through Claude tool calls, then summarizes what happened, patterns, likely causes, and suggested next steps.

OASIS is designed as a read-only troubleshooting tool (`search_logs`, `get_user_status`, and optional read tools you add) using read scopes and `GET` calls to Okta.

## Architecture

- **Web & OIDC Auth Layer (`app.py` via Uvicorn/Gunicorn)**: Serves the web UI and `/auth/login`, `/auth/callback`, and `/api/chat` over FastAPI, validating signed-in Okta users and checking `_still_authorized()` before granting access.
- **Okta API Services Client (`oasis.py`)**: Authenticates via OAuth 2.0 `client_credentials` using an `RS256` `private_key_jwt` assertion signed with `OKTA_PRIVATE_KEY_FILE` (PEM or JWK) against `${OKTA_ORG_URL}/oauth2/v1/token`, and exports `SYSTEM`, `TOOLS`, and `TOOL_FUNCS` for `app.py`.
- **LLM Tool Loop (`anthropic`)**: Uses the Anthropic SDK to reason over tool outputs (`search_logs`, `get_user_status`) and return troubleshooting summaries.

## Prerequisites

- Python 3.11+ (with `.venv-1` or another virtual environment)
- An Okta org (use a test/lab tenant first) with:
  1. **OIDC Web Application** (`OASIS`): Authorization Code grant with redirect URI `http://127.0.0.1:8000/auth/callback` (for local development) and assigned users/groups.
  2. **API Services Application** (`My API Services App`): **Public key / Private key** (`private_key_jwt`) client authentication, **DPoP disabled** under **General > General Settings** unless you explicitly send `DPoP` proof headers, `okta.logs.read` / `okta.users.read` / `okta.apps.read` scopes granted, and an appropriate read-only admin role (such as **Read-Only Administrator**) assigned so user and app-assignment lookups succeed.
- An active `ANTHROPIC_API_KEY`

## Local Setup & Running (Windows PowerShell)

1. **Create/activate your virtual environment and install dependencies**:
   ```powershell
   cd C:\Projects\okta-log-agent
   .\.venv-1\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```

2. **Set environment variables in the active PowerShell session**:
   ```powershell
   # Okta API Services app (private_key_jwt)
   $env:OKTA_ORG_URL = "[https://your-org.okta.com](https://your-org.okta.com)"
   $env:OKTA_CLIENT_ID = "0oa_api_services_client_id"
   $env:OKTA_PRIVATE_KEY_FILE = "C:\path\to\outside-repo\private_key.pem"
   # Optional:
   # $env:OKTA_KEY_ID = "your_key_id"
   # $env:OKTA_SCOPES = "okta.logs.read okta.users.read okta.apps.read"

   # Okta OIDC Web app (user login)
   $env:OAUTH_OKTA_DOMAIN = "your-org.okta.com"
   $env:OAUTH_OKTA_CLIENT_ID = "0oa_web_app_client_id"
   $env:OAUTH_OKTA_CLIENT_SECRET = "your_web_app_client_secret"
   $env:OAUTH_OKTA_AUTHORIZATION_SERVER_ID = "false"

   # FastAPI session, base URL, and Anthropic
   $env:APP_SESSION_SECRET = "replace-with-a-strong-random-secret"
   $env:APP_BASE_URL = "[http://127.0.0.1:8000](http://127.0.0.1:8000)"
   $env:ANTHROPIC_API_KEY = "sk-ant-..."
   # Optional model override:
   # $env:ANTHROPIC_MODEL = "claude-sonnet-5-5"
   ```

3. **Verify `oasis.py` exports**:
   Ensure `SYSTEM`, `TOOLS`, and `TOOL_FUNCS` are defined in `oasis.py` **below** `search_logs` and `get_user_status` so `app.py` can import them without `AttributeError` or `NameError`.

4. **Start Uvicorn**:
   ```powershell
   python -m uvicorn app:app --host 127.0.0.1 --port 8000
   ```
   Open `http://127.0.0.1:8000/auth/login` and sign in with an assigned Okta user.

## Production Implementation Options

Before deploying OASIS to production, apply these baseline controls across every deployment model:

- **Dedicated Production Okta Apps**: Create separate production OIDC Web and API Services apps with exact `https://<prod-host>/auth/callback` redirect URIs, MFA sign-on policies, least-privilege scopes (`okta.logs.read`, `okta.users.read`, `okta.apps.read`), and read-only admin privileges.
- **Process Supervision**: Run FastAPI behind **Gunicorn with `uvicorn_worker.UvicornWorker`** (or a container orchestrator running one Uvicorn worker per container) rather than a standalone development Uvicorn command.
- **One Worker Per Instance**: Conversations, the PII token vault, and per-user rate limits live in process memory, so run exactly one worker (`-w 1`). With more, a follow-up question can land on a worker that has never seen the conversation. Production installs use `requirements-prod.lock` (every direct and transitive package pinned with SHA-256 hashes, generated from `requirements-prod.txt`; regeneration steps are at the top of the lock file); `requirements.txt` is the full local development set and includes Windows-only packages.
- **TLS & Proxy Headers**: Terminate HTTPS at a reverse proxy, load balancer, or ingress controller, pass `X-Forwarded-For` and `X-Forwarded-Proto`, and configure `--forwarded-allow-ips` / `TrustedHostMiddleware` so FastAPI recognizes HTTPS origins and `Secure` cookies.
- **Secrets & Governance**: Inject `OKTA_PRIVATE_KEY_FILE`, `OAUTH_OKTA_CLIENT_SECRET`, `APP_SESSION_SECRET`, and `ANTHROPIC_API_KEY` from a secrets manager or restricted read-only file mount—never from Git—and confirm organizational approval for sending Okta telemetry to Anthropic.

### Option 1: Linux VM (`systemd` + Gunicorn + Nginx)

Best for single-server enterprise VMs where you want OS-level control without container orchestration overhead.

1. **Install runtime dependencies in a dedicated service account (`/opt/oasis`)**:
   ```bash
   sudo useradd --system --create-home --home-dir /opt/oasis --shell /usr/sbin/nologin oasis
   sudo -u oasis python3 -m venv /opt/oasis/.venv
   sudo -u oasis /opt/oasis/.venv/bin/pip install --require-hashes -r /opt/oasis/requirements-prod.lock
   ```
2. **Store secrets and the private key outside the repo** (`/etc/oasis/oasis.env` and `/etc/oasis/okta_private_key.pem`, owned by `root:oasis` with `0640` permissions).
3. **Create `/etc/systemd/system/oasis.service`**:
   ```ini
   [Unit]
   Description=OASIS FastAPI Application
   After=network.target

   [Service]
   User=oasis
   Group=oasis
   WorkingDirectory=/opt/oasis
   EnvironmentFile=/etc/oasis/oasis.env
   ExecStart=/opt/oasis/.venv/bin/gunicorn app:app \
     --worker-class uvicorn_worker.UvicornWorker \
     --workers 1 \
     --bind 127.0.0.1:8000 \
     --forwarded-allow-ips="127.0.0.1" \
     --access-logfile - \
     --error-logfile -
   Restart=always
   RestartSec=5

   [Install]
   WantedBy=multi-user.target
   ```
4. **Enable the service and terminate TLS with Nginx**:
   ```bash
   sudo systemctl daemon-reload
   sudo systemctl enable --now oasis.service
   ```
   Configure Nginx to listen on `443 ssl`, enforce HSTS, and `proxy_pass http://127.0.0.1:8000;` with `X-Forwarded-Proto $scheme` and `X-Forwarded-For $proxy_add_x_forwarded_for`.

### Option 2: Docker / Docker Compose (Containerized Host)

Best for portable deployments across internal Docker hosts, ECS, or CI/CD pipelines.

1. **Create a non-root `Dockerfile`**:
   ```dockerfile
   FROM python:3.12-slim

   WORKDIR /app
   RUN useradd --create-home --shell /usr/sbin/nologin appuser

   COPY requirements-prod.lock .
   RUN pip install --no-cache-dir --require-hashes -r requirements-prod.lock

   COPY app.py oasis.py ./
   RUN chown -R appuser:appuser /app
   USER appuser

   EXPOSE 8000
   CMD ["gunicorn", "app:app", "-k", "uvicorn_worker.UvicornWorker", "-w", "1", "-b", "0.0.0.0:8000", "--access-logfile", "-", "--error-logfile", "-"]
   ```
2. **Mount secrets at runtime** (for example, Docker secrets or a read-only host path `/run/secrets/okta_private_key.pem`) and place a TLS-terminating reverse proxy (Nginx, Traefik, or Caddy) in front of port `8000`.

### Option 3: Kubernetes (EKS / GKE / AKS)

Best for high-availability, multi-replica deployments with centralized secrets, RBAC, and network policies.

1. **Store sensitive config in Kubernetes Secrets** (backed by External Secrets Operator / Vault / cloud KMS) and mount `okta_private_key.pem` as a read-only volume at `/var/secrets/okta/private_key.pem` (`defaultMode: 0400`).
2. **Run one Uvicorn worker per pod** (scaling horizontally via replicas rather than spawning many workers inside a CPU-throttled container) and define liveness/readiness probes and `terminationGracePeriodSeconds: 60`:
   ```yaml
   apiVersion: apps/v1
   kind: Deployment
   metadata:
     name: oasis
   spec:
     replicas: 2
     selector:
       matchLabels:
         app: oasis
     template:
       metadata:
         labels:
           app: oasis
       spec:
         terminationGracePeriodSeconds: 60
         securityContext:
           runAsNonRoot: true
           runAsUser: 1000
         containers:
           - name: oasis
             image: ghcr.io/<org>/oasis:<tag>
             command: ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers"]
             ports:
               - containerPort: 8000
             envFrom:
               - configMapRef:
                   name: oasis-config
               - secretRef:
                   name: oasis-secrets
             volumeMounts:
               - name: okta-key
                 mountPath: /var/secrets/okta
                 readOnly: true
             resources:
               requests:
                 cpu: "250m"
                 memory: "256Mi"
               limits:
                 cpu: "1000m"
                 memory: "512Mi"
         volumes:
           - name: okta-key
             secret:
               secretName: oasis-okta-key
               defaultMode: 0400
   ```
3. **Expose via an internal Ingress** with TLS termination, `APP_BASE_URL=https://oasis.example.internal`, and `NetworkPolicy` rules restricting egress to your Okta org and `api.anthropic.com`.

### Option 4: Managed PaaS (Render / Google Cloud Run / Azure App Service)

Best when you want managed TLS, zero-OS maintenance, and fast deploys from GitHub or a container registry.

1. **Build & Start Command**:
   - **Build**: `pip install --require-hashes -r requirements-prod.lock`
   - **Start**: `gunicorn app:app -k uvicorn_worker.UvicornWorker -w 1 -b 0.0.0.0:$PORT --forwarded-allow-ips="*"`
2. **Environment & Secret File**:
   - Configure `OKTA_ORG_URL`, `OKTA_CLIENT_ID`, `OAUTH_OKTA_DOMAIN`, `OAUTH_OKTA_CLIENT_ID`, `OAUTH_OKTA_CLIENT_SECRET`, `OAUTH_OKTA_AUTHORIZATION_SERVER_ID=false`, `APP_SESSION_SECRET`, `APP_BASE_URL=https://<service-domain>`, and `ANTHROPIC_API_KEY` in the platform's secret environment settings.
   - Upload `okta_private_key.pem` as a platform secret file (for example, `/etc/secrets/okta_private_key.pem`) and point `OKTA_PRIVATE_KEY_FILE` to that path.
   - Register `https://<service-domain>/auth/callback` as the Sign-in redirect URI in your Okta OIDC Web app.
3. **Keep the Audit Trail**: Every Okta tool call is recorded with the signed-in user's Okta ID and email, both in `agent_audit.log` and as `[audit] {...}` JSON lines on stdout/stderr. Managed platforms usually wipe local disk on every deploy or restart, so either stream the service logs to a log service you control (on Render: Workspace Settings > Log Streams) or mount a persistent disk and set `OASIS_AUDIT_LOG` to a path on it (on Render this needs a paid plan; see the commented `disk` block in `render.yaml`).

## Troubleshooting Notes

- **`403 Forbidden` ("Access denied: your account is not authorized") on `/auth/callback`**: Verify the user is assigned to the OIDC Web app, DPoP is disabled on the API Services app (unless DPoP headers are sent), `okta.users.read` and `okta.apps.read` are granted, an appropriate read-only admin role is assigned to the API Services app, and all `OKTA_*` and `OAUTH_*` environment variables are set in the process running Uvicorn/Gunicorn.
- **`module 'oasis' has no attribute 'SYSTEM'` (or `'TOOLS'` / `'TOOL_FUNCS'`)**: Define `SYSTEM`, `TOOLS`, and `TOOL_FUNCS` in `oasis.py` *after* all tool functions (`search_logs`, `get_user_status`) are defined.
- **`NameError: name 'search_logs' is not defined` on import**: Ensure `TOOL_FUNCS` appears after the function definitions, not near the top of `oasis.py`.
- **`401 authentication_error` (`invalid x-api-key`)**: Confirm `ANTHROPIC_API_KEY` is valid and unexpired, has no extra quotes or spaces, and restart the server after updating it.
- **PowerShell `python -c` quote/indentation errors**: Use a single-quoted here-string (`@' ... '@ | python -`) when running multi-line or quoted Python snippets in PowerShell.

## Disclaimer

This is a personal/lab project and is not affiliated with or endorsed by Okta. Follow your organization's security, change-management, and data-handling policies before connecting to non-lab environments.