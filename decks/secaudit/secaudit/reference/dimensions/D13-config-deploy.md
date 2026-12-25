# D13 · Configuration, transport & deployment

- **id:** `config-deploy` · **runs:** always (container, Kubernetes/IaC, desktop and mobile checks only when their files exist)
- **standards:** ASVS 5.0 V12, V13 · OWASP Top 10:2025 A02 · OWASP API Top 10:2023 API8 · CWE-16, CWE-319, CWE-295, CWE-489, CWE-1188, CWE-1392, CWE-250, CWE-276, CWE-732, CWE-942, CWE-668 · CIS Docker Benchmark · OWASP MASVS v2

## Scope
- Runtime configuration and defaults, environment separation, debug modes, default credentials, exposed admin/debug endpoints, network exposure (bind addresses, published ports, proxies), transport security (TLS, HSTS, certificate verification settings), file permissions, process privileges, scheduled tasks and daemons.
- Deployment-level headers and CORS: reverse proxies, CDNs, hosting platform config, bucket CORS.
- Packaging targets: containers (Dockerfile, compose), Kubernetes/Helm, Terraform/CloudFormation/Bicep/Pulumi, serverless, desktop (Electron, Tauri, native), mobile (Android, iOS; MASVS).
- Not here: header/CSP/CORS logic written in application code (D06 `frontend`), endpoint inventory and API versioning (D07), secret values in config (D10; D13 reports insecure fallbacks), CI/CD pipelines and base-image provenance (D14; D13 checks runtime hardening and digest pinning).

## How to hunt
- Locate deployment artefacts: `Dockerfile*`, `docker-compose*.yml`, `.dockerignore`, `k8s/`, `charts/`, `kustomization.yaml`, `*.tf`, `serverless.yml`, `template.yaml`, `*.bicep`, `nginx.conf`, `Caddyfile`, `httpd.conf`, `web.config`, `vercel.json`, `netlify.toml`, `fly.toml`, `Procfile`, systemd units, Windows scheduled-task scripts, `electron-builder.*`, `forge.config.*`, `tauri.conf.json`, `AndroidManifest.xml`, `network_security_config.xml`, `Info.plist`, `*.entitlements`.
- Find config loading: env schema, defaults, profile switches (`NODE_ENV`, `APP_ENV`, `spring.profiles.active`, `ASPNETCORE_ENVIRONMENT`, `RAILS_ENV`, `FLASK_DEBUG`, `DJANGO_SETTINGS_MODULE`, `APP_DEBUG`) and what happens when a value is missing.
- Establish real exposure before rating: bind address + published port + proxy + firewall/security group + deployment model (local-only, intranet, internet). A route is exposed only if the threat model's attacker can reach it; DNS rebinding and other local processes make loopback reachable for local-first apps.
- Compare dev, test and prod configs; look for prod hosts or credentials in dev files and test backdoors reachable in prod.
- Use IaC/container linters only if already installed outside the repo (checkov `--skip-download`, hadolint, kics) as candidate generators. Never pull images or install tools; reject known-compromised scanner builds (trivy 0.69.4-0.69.6, the KICS images hijacked in Mar/Apr 2026).
- Secret hygiene: never open `.env*`, `*.tfvars`, Terraform state, kubeconfigs, keystores or backups; report existence and tracked status (`git ls-files`, `git check-ignore -v`). Any secret seen is reported by file:line only, never quoted.

## Checks
1. **Verify that** debug and development features are off in production and no sample/test code ships.
   *Look for:* Django `DEBUG = True`; Flask `app.run(debug=True)`, `FLASK_DEBUG=1`; Laravel `APP_DEBUG=true`; Rails `consider_all_requests_local = true` in production; ASP.NET `UseDeveloperExceptionPage` without env guard, `customErrors mode="Off"`, `<compilation debug="true">`; PHP `display_errors=On`; Spring `spring.profiles.active=dev`; `--inspect` in start scripts; Electron `openDevTools()` in release.
   *Ref:* CWE-489, ASVS V13
2. **Verify that** admin, debug and diagnostic endpoints are not reachable without authentication in production.
   *Look for:* Spring `/actuator` (`env`, `heapdump`, `exposure.include=*`), Go `/debug/pprof`, `/metrics`, Symfony `/_profiler`, Laravel Telescope/Horizon, Django debug toolbar, H2 `/console`, `phpinfo()`, Apache `server-status`, Jupyter without token, Flower, Adminer, Werkzeug console, GraphQL playground, Swagger UI with try-it on prod.
   *Ref:* CWE-489, CWE-668, API8
3. **Verify that** no default credentials or default accounts exist in shipped config, seeds or compose files.
   *Look for:* `POSTGRES_PASSWORD=postgres`, `MYSQL_ROOT_PASSWORD=root`, `RABBITMQ_DEFAULT_PASS=guest`, Grafana `admin/admin`, Tomcat `tomcat-users.xml`, seeded `admin@`/`admin` users with fixed passwords. Report file:line only.
   *Ref:* CWE-1392, CWE-798
4. **Verify that** missing configuration fails closed and config is validated at startup.
   *Look for:* `process.env.X || "secret"`, `os.getenv("X", "changeme")`, `@Value("${x:default}")`, allowlists or CORS origins defaulting to `*`, auth disabled when an env var is absent.
   *Ref:* CWE-1188, ASVS V13
5. **Verify that** services bind to the narrowest interface and no database, cache, broker or admin port is exposed beyond need.
   *Look for:* `0.0.0.0`, `::`, `listen(port)` without host, Vite `host: true`, compose `ports: "5432:5432"` (all interfaces; prefer `127.0.0.1:5432:5432`), Redis/Mongo/Elasticsearch/memcached without auth, `--bind_ip_all`. Local servers need a Host/Origin allowlist plus a token against DNS rebinding.
   *Ref:* CWE-668, CWE-1327
6. **Verify that** external traffic uses TLS 1.2+ (1.3 preferred), HTTP redirects to HTTPS, HSTS is set at the edge, and cross-host internal traffic and DB connections are encrypted.
   *Look for:* `http://` URLs in prod config; nginx `ssl_protocols TLSv1 TLSv1.1`; `sslmode=disable`, `encrypt=false`, `useSSL=false`.
   *Ref:* CWE-319, CWE-326, ASVS V12
7. **Verify that** certificate verification is not disabled globally by environment or scripts.
   *Look for:* `NODE_TLS_REJECT_UNAUTHORIZED=0`, `PYTHONHTTPSVERIFY=0`, `GIT_SSL_NO_VERIFY`, `curl -k`/`--insecure`, `npm config set strict-ssl false`, `REQUESTS_CA_BUNDLE=""`.
   *Ref:* CWE-295
8. **Verify that** deployment-level headers and CORS are correct where the edge sets them: proxy/CDN/platform configs (nginx `add_header`, `vercel.json`, `netlify.toml`, `staticwebapp.config.json`, API gateway), bucket CORS (`AllowedOrigins: ["*"]` with credentials), server banners hidden (`server_tokens off`, `X-Powered-By` removed). nginx `add_header` in a `location` block drops inherited headers.
   *Ref:* CWE-942, CWE-16 (app-level header logic: D06)
9. **Verify that** files and directories holding data, keys, logs and sockets have least-privilege permissions.
   *Look for:* `chmod 777`, `0666`, `umask 000`, `os.chmod(..., 0o777)`, Windows `icacls ... /grant Everyone:F`, world-writable install dirs.
   *Ref:* CWE-276, CWE-732
10. **Verify that** processes, services and scheduled tasks run with least privilege and protected credentials.
    *Look for:* systemd units without `User=`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `PrivateTmp=yes`, `LoadCredential=`; Windows tasks as SYSTEM or "highest privileges" without need; scripts writable by lower-privileged users; relative executable names (PATH and DLL search-order hijack); secrets on command lines (visible in process lists).
    *Ref:* CWE-250, CWE-426, CWE-214
11. **Verify that** container images follow CIS Docker basics: non-root `USER`, base image pinned by digest, minimal/distroless base, no secrets in `ENV`/`ARG`/layers, no `ADD http…` or `curl | sh`, `.dockerignore` excludes `.env` and `.git`, `HEALTHCHECK`, multi-stage builds.
    *Look for:* `FROM .*:latest`, `FROM` without `@sha256:`, `USER root`, missing `USER`.
    *Ref:* CIS Docker, CWE-250
12. **Verify that** container runtime settings do not break isolation.
    *Look for:* `privileged: true`, `network_mode: host`, `pid: host`, `cap_add: [ALL|SYS_ADMIN]`, `/var/run/docker.sock` mounts, `seccomp:unconfined`, writable root filesystem where read-only is feasible, no memory/CPU limits.
    *Ref:* CIS Docker, CWE-250
13. **Verify that** Kubernetes/Helm manifests set `runAsNonRoot`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem`, `capabilities.drop: [ALL]`, resource limits, default-deny NetworkPolicies, `automountServiceAccountToken: false` where unused, RBAC without wildcards or `cluster-admin`, no secrets in ConfigMaps or `values.yaml`, no `hostPath`/`hostNetwork`/`hostPID`, TLS on Ingress.
    *Ref:* CWE-250, CWE-732
14. **Verify that** IaC/cloud resources are not public or over-privileged.
    *Look for:* `acl = "public-read"`, `block_public_acls = false`, `cidr_blocks = ["0.0.0.0/0"]` on 22/3389/DB ports, IAM `"Action": "*"`/`"Resource": "*"`, `publicly_accessible = true`, encryption at rest off, logging off, IMDSv2 not enforced (`http_tokens = "optional"`), function URLs with `auth_type = "NONE"`, Terraform state tracked in git (report path only).
    *Ref:* CWE-732, CWE-668
15. **Verify that** desktop apps keep the renderer sandboxed and IPC narrow (Electron/Tauri/native).
    *Look for:* `nodeIntegration: true`, `contextIsolation: false`, `sandbox: false`, `webSecurity: false`, `allowRunningInsecureContent`, `enableRemoteModule`; `ipcMain.handle` without sender (`event.senderFrame`) and argument validation; `shell.openExternal(` without scheme allowlist; missing `setWindowOpenHandler`/`will-navigate` guards; remote `loadURL`; custom protocols and deep links trusting input; auto-update without signature verification; Electron fuses (`RunAsNode`, inspect args) left on; Tauri broad capabilities, missing CSP, remote domains granted IPC.
    *Ref:* CWE-749, CWE-94, CWE-494
16. **Verify that** mobile apps meet MASVS v2 where code exists: STORAGE (no tokens in `SharedPreferences`/`NSUserDefaults`; Keystore/Keychain), CRYPTO, AUTH (biometrics bound to a Keystore `CryptoObject`), NETWORK (no cleartext, ATS on, pinning where justified), PLATFORM (exported components, WebView bridges, deep links, intents), CODE (current SDKs, IPC input validation), RESILIENCE (L3, Info), PRIVACY (see D11).
    *Look for:* `android:debuggable="true"`, `android:allowBackup="true"`, `android:exported="true"` without permission, `usesCleartextTraffic="true"`, `cleartextTrafficPermitted="true"`, `NSAllowsArbitraryLoads`, `addJavascriptInterface`, `setJavaScriptEnabled(true)` with untrusted URLs, `setAllowFileAccess(true)`, `MODE_WORLD_READABLE`.
    *Ref:* OWASP MASVS v2, CWE-926, CWE-319
17. **Verify that** environments are separated: no prod credentials or hosts in dev/test configs, test hosts clearly labelled, test-only backdoors (`if env == "test": skip_auth`) unreachable in production builds.
    *Ref:* CWE-489, ASVS V13
18. **Verify that** build and VCS metadata are not deployed: `.git/` served, `.env` in the web root, public source maps, `*.bak`/`~` backups, `.DS_Store`.
    *Ref:* CWE-538, CWE-527
19. **Verify that** security checks behave the same on every target OS (path separators, case-insensitive filesystems, line endings, executable search order) when the project claims cross-platform support.
    *Ref:* CWE-41, CWE-178

## Not a finding here
- `0.0.0.0` inside a container whose port is published only to 127.0.0.1 or an internal network; dev servers in dev-only scripts.
- Debug flags in dev-only config files that production never loads (prove the loading path).
- `latest` tags and default passwords in a dev compose file for throwaway services bound to loopback: **low** or Info at most.
- Missing HSTS or plain HTTP on a loopback-only app (HSTS needs TLS to mean anything); still check the Host allowlist and token.
- Example manifests under `examples/` or `docs/` that are never deployed.
- Root user in an ephemeral CI build container that only processes trusted code.
- MASVS RESILIENCE gaps (root detection, obfuscation) at L2 → Info.
- CSP or frame headers absent on JSON-only APIs → Info.

## Severity anchors
- Internet-reachable debug console or admin endpoint that gives code execution or uses default credentials (Werkzeug console, actuator `env`/`heapdump`, tokenless Jupyter) → **critical**.
- Database, cache or admin port exposed publicly without auth; public bucket with sensitive data; wildcard IAM on an internet-facing workload; Electron `nodeIntegration` with remote content → **critical** or **high**.
- TLS verification disabled in production paths, credentials over cleartext networks, privileged container or Docker socket mount on a shared host → **high**.
- Insecure fallback secret or allowlist used when config is missing → **high** if the prod path is plausible, else **medium**.
- Local-only service without Host allowlist or token (DNS rebinding, other local processes; E2 per rubric) → **medium**, **high** if it exposes credentials or money flows.
- Root user in a container, missing resource limits, tag-pinned base images, verbose banners → **low**; MASVS L3 resilience → **info**.
