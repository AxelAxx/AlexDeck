# D08 · Outbound requests, SSRF & third-party trust

- **id:** `outbound-ssrf` · **runs:** when the component makes any server-side outbound request (HTTP clients, URL fetchers, webhooks sent, OAuth/OIDC discovery, headless browsers, image/PDF renderers, SDKs for third-party APIs) or issues redirects built from input
- **standards:** ASVS 5.0 V15.3.2, V12 (outbound TLS) · OWASP Top 10:2025 A01 (SSRF folded in) · API Top 10:2023 API7, API10 · CWE-918, CWE-601, CWE-441, CWE-295, CWE-20, CWE-200 · MCP spec Security Best Practices (SSRF in metadata discovery)

## Scope
- Server-side request forgery: any destination (scheme, host, port, path) influenced by an untrusted actor, including indirect sources (stored URLs, OAuth metadata, `jku`, webhook targets, import-from-URL, link previews, SVG/HTML rendering).
- Redirect handling both ways: following redirects on outbound calls, and open redirects in the component's own responses (login, logout, OAuth callback, "return to").
- Trust in third-party data: schema validation, size limits, TLS verification, credential scoping and forwarding on outbound calls.
- OAuth `redirect_uri` matching and `state` → D02 (open redirects on the callback page are reported here). XXE and parsing of fetched documents → D09. Token passthrough as an authorization flaw → D02. LLM tools that fetch URLs → D15 when present (apply the same checks).
- Rendering or executing fetched content (XSS, injection) → D04.

## How to hunt
- Enumerate every outbound call site: HTTP client constructors and calls, SDK clients, `curl`/`wget` invocations, headless browsers (Puppeteer, Playwright, wkhtmltopdf, LibreOffice), image libraries that fetch URLs, XML parsers resolving external resources, DNS lookups.
- For each, classify the destination: constant, config-only, or influenced by input (directly, via stored data, via a third party's response). Only the last group can be SSRF; the others still get TLS, timeout and trust checks.
- Trace input-influenced destinations to the validation: allowlist of scheme+host+port, resolution of the hostname, IP range check, and whether the connection uses the validated IP (DNS rebinding).
- Read the client's redirect settings and default behaviour for the language (many follow redirects by default) and whether each hop is re-validated.
- Check what is returned to the caller: raw bodies, status codes, timing or error messages from the fetch (blind vs full-read SSRF).
- Look at credentials attached to outbound requests: which hosts receive them, whether they survive redirects, whether they sit in query strings.
- For redirects issued by the component, list every `redirect(` with a non-constant target and check the allowlist.
- Stop at the HTTP client boundary; assume the library honours its configuration, but confirm the configuration and the library's defaults.

## Checks
1. **Verify that** input-influenced URLs are fetched only after allowlist validation of scheme, host and port (never a blocklist alone), using a real URL parser rather than string matching.
   *Look for:* `fetch\(req\.|fetch\(.*(url|link|href|src|callback|webhook)|axios\.(get|post|request)\(.*(url|link)|got\(|undici.request\(|requests\.(get|post)\(.*(url|request)|httpx\.(get|AsyncClient)|urllib.request.urlopen\(|http.Get\(|http.NewRequest\(.*url|RestTemplate.getForObject\(|WebClient.*uri\(|HttpClient.GetAsync\(|URL\(.*\).openConnection\(|file_get_contents\(\$|curl_exec|Net::HTTP.get\(URI\(params|open-uri|reqwest::get\(`; checks like `url.startsWith\("https://trusted"|url.includes\(|host.endsWith\(` without parsing.
   *Ref:* CWE-918, API7

2. **Verify that** after DNS resolution the destination IP is rejected if it is loopback (`127.0.0.0/8`, `::1`), unspecified (`0.0.0.0`, `::`), private (`10/8`, `172.16/12`, `192.168/16`), CGNAT (`100.64/10`), link-local (`169.254/16`, `fe80::/10`), unique-local IPv6 (`fc00::/7`), IPv4-mapped or translated IPv6 (`::ffff:0:0/96`, `64:ff9b::/96`), multicast or broadcast.
   *Look for:* checks done on the hostname string only; hand-written regexes for `127.` or `localhost`; no handling of decimal/octal/hex IPv4 (`2130706433`, `0177.0.0.1`, `0x7f.1`), short forms (`127.1`), or IPv6 brackets.
   *Ref:* CWE-918

3. **Verify that** cloud metadata endpoints are unreachable: `169.254.169.254` (AWS, Azure, GCP, OpenStack), `fd00:ec2::254` (AWS IPv6), `metadata.google.internal`, `100.100.100.200` (Alibaba), `169.254.170.2` (ECS task credentials); IMDSv2 required at the platform as defence in depth.
   *Look for:* allowlists that permit any `http://` host; no metadata-specific deny; containers fetching user URLs from the same network namespace as credentials.
   *Ref:* CWE-918

4. **Verify that** the IP validated is the IP connected to (resolution pinned via a custom resolver, `lookup` hook, dialer `Control` function or egress proxy), so DNS rebinding cannot swap it between check and connect; use a vetted library or proxy (e.g. ssrf-req-filter, ssrf_filter gem, advocate, Smokescreen-style egress proxy) rather than ad-hoc parsing.
   *Look for:* `dns.lookup|socket.gethostbyname|InetAddress.getByName|net.LookupIP` used for the check followed by a fetch of the original hostname.
   *Ref:* CWE-918, CWE-367

5. **Verify that** outbound clients do not follow redirects automatically for input-influenced URLs, or re-run the full validation on every hop with a small hop limit.
   *Look for:* defaults that follow (`fetch` `redirect: 'follow'`, axios `maxRedirects` default 5, `requests` `allow_redirects=True` default, Go `http.Client` default `CheckRedirect`, Java `HttpClient.Redirect.ALWAYS|NORMAL`, .NET `AllowAutoRedirect = true` default, PHP `CURLOPT_FOLLOWLOCATION, true`, Ruby `open-uri`).
   *Ref:* CWE-918, ASVS 15.3.2

6. **Verify that** only `http` and `https` (or the exact schemes required) are accepted; `file:`, `gopher:`, `dict:`, `ftp:`, `ldap:`, `jar:`, `netdoc:`, `php://`, `data:`, `smb:` and UNC paths are rejected.
   *Look for:* `urlopen` or `file_get_contents` with arbitrary input; libcurl without `CURLOPT_PROTOCOLS`; Java `URL.openConnection` on user strings.
   *Ref:* CWE-918, CWE-73

7. **Verify that** outbound requests set connect and read timeouts and a response-size cap, and do not stream unbounded bodies into memory or disk.
   *Look for:* clients created without `timeout` (Python `requests` has none by default; Go `http.DefaultClient` has none); `res.text\(\)|res.json\(\)|io.ReadAll\(resp.Body\)|response.content` without length limits.
   *Ref:* CWE-400, CWE-770

8. **Verify that** fetch results, upstream status codes and upstream error messages are not reflected raw to the requester (full-read and semi-blind SSRF data leaks).
   *Look for:* `res.send\(upstream.data\)|return response.text|c.String\(.*body\)`; error handlers echoing `err.message` from the HTTP client.
   *Ref:* CWE-918, CWE-209

9. **Verify that** URL-preview, image proxy, avatar-from-URL, PDF/HTML-to-image, screenshot, import-from-URL and "test this webhook" features run sandboxed or behind an egress filter, and that headless browsers block navigation and subresources to internal ranges.
   *Look for:* `puppeteer.launch|chromium.launch|page.goto\(.*user|wkhtmltopdf|weasyprint|HTML\(string=|ImageMagick.*url:|ffmpeg -i http` on user content; `--no-sandbox` flags.
   *Ref:* CWE-918, CWE-441

10. **Verify that** TLS certificate and hostname verification are never disabled on outbound calls, and minimum TLS 1.2 is enforced.
    *Look for:* `verify=False|rejectUnauthorized: false|NODE_TLS_REJECT_UNAUTHORIZED|InsecureSkipVerify: true|ServerCertificateValidationCallback.*=> true|ServerCertificateCustomValidationCallback.*true|CURLOPT_SSL_VERIFYPEER.*(0|false)|CURLOPT_SSL_VERIFYHOST.*0|trustAllCerts|TrustAllStrategy|NoopHostnameVerifier|OpenSSL::SSL::VERIFY_NONE|danger_accept_invalid_certs\(true\)`.
    *Ref:* CWE-295

11. **Verify that** credentials attached to outbound calls go only to the intended host: auth headers are stripped on cross-host redirects, tokens never travel in query strings, and client-supplied tokens are not forwarded downstream.
    *Look for:* default headers containing `Authorization` on a shared client used for arbitrary URLs; `?access_token=|?api_key=` in outbound URLs; incoming `Authorization` copied into outbound requests.
    *Ref:* CWE-522, CWE-441, CWE-598

12. **Verify that** responses from third-party APIs are treated as untrusted: schema-validated, size-limited, never executed, deserialised natively, rendered as raw HTML or used as instructions.
    *Look for:* `await res.json\(\)` fields written straight to the DB or the page; `eval|Function|pickle.loads|yaml.load|innerHTML` on API data; upstream-provided URLs fetched without re-validation (second-order SSRF).
    *Ref:* API10, CWE-20

13. **Verify that** redirects issued by the component (after login, logout, OAuth, "next" or "returnTo" parameters) accept only relative paths or an exact host allowlist, and reject `//evil`, `/\evil`, `https:evil`, backslashes, encoded slashes and `javascript:`.
    *Look for:* `redirect\(req\.(query|params|body)\.(next|url|return|returnTo|redirect|continue|dest)|res.redirect\(req.query|HttpResponseRedirect\(request.GET|redirect\(request.args.get|http.Redirect\(w, r, r.URL.Query|return Redirect\(returnUrl\)` without `Url.IsLocalUrl|url_has_allowed_host_and_scheme`; `redirect_to params\[:`; `header\("Location: " \. \$_GET`.
    *Ref:* CWE-601

14. **Verify that** OAuth/OIDC metadata discovery, JWKS and `jku` fetches, client ID metadata documents and token endpoints learned at runtime are restricted to HTTPS (loopback only in development), re-validated on each redirect hop, and subject to the same IP-range blocking.
    *Look for:* `.well-known/openid-configuration|oauth-authorization-server|resource_metadata|authorization_servers|jwks_uri|jku` URLs taken from tokens, headers or remote documents and fetched directly.
    *Ref:* CWE-918

15. **Verify that** integrations request least-privilege scopes and reject tokens or keys that carry more scopes than expected when least privilege is a requirement.
    *Look for:* scope lists with `write|manage|admin|\*` where only reads are used; no check of granted scopes after token exchange.
    *Ref:* CWE-250, CWE-272

16. **Verify that** outbound webhooks sent to user-configured URLs are signed (HMAC with a per-subscriber secret), carry no internal data beyond the contract, and target URLs are validated at registration and at send time.
    *Look for:* webhook senders posting to stored URLs with no IP check at send time; payloads including internal IDs, tokens or full records.
    *Ref:* CWE-918, CWE-200

## Not a finding here
- Outbound calls to constant, repo-defined hosts with no input influence over scheme, host or port (still check TLS and timeouts).
- Path-only or query-only influence on a fixed, trusted host, unless the path can reach a sensitive internal route on that host or the host is internal.
- URLs supplied only by the operator in a config file of a single-operator tool, unless the threat model treats config as attacker-controlled.
- `verify=False` or `rejectUnauthorized: false` confined to tests, local mocks or explicit dev-only flags that cannot be enabled in production.
- Redirects to constant paths or to values validated against an exact allowlist.
- Missing timeouts on CLI tools run interactively by the operator (hardening note).
- SSRF to destinations the caller could already reach directly with the same privileges (e.g. a public URL fetcher running outside any private network, with no credentials attached).

## Severity anchors
- **Critical:** unauthenticated or any-user input makes the server fetch cloud metadata or an unauthenticated internal admin service, yielding credentials or code execution (full-read SSRF in a cloud or internal network), I4/E3.
- **High:** any user reaches internal services or private ranges with read access (full-read SSRF without metadata), auth headers leaked to attacker hosts via redirects, TLS verification disabled on calls carrying credentials or personal data over the internet, I3/E3.
- **Medium:** blind SSRF enabling internal port scanning or state-changing GETs on internal hosts; open redirect usable in OAuth or phishing flows; third-party data stored unvalidated and rendered elsewhere, I2/E3 or I3/E2.
- **Low:** open redirect on a non-auth page; missing timeouts or size caps on outbound calls with trusted destinations; overly broad integration scopes not exercised by any code path.
- **Info:** egress proxy absent where all destinations are constant; IMDSv2 not verifiable from the repository.
