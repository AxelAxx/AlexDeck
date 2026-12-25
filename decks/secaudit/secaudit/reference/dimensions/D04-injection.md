# D04 · Injection & output encoding

- **id:** `injection` · **runs:** always
- **standards:** ASVS 5.0 V1 · OWASP Top 10:2025 A05 · API Top 10:2023 API10 (injection via third-party data; the 2023 list has no standalone injection item) · CWE-79, CWE-89, CWE-78, CWE-77, CWE-88, CWE-94, CWE-95, CWE-917, CWE-1336, CWE-90, CWE-643, CWE-113, CWE-117, CWE-943, CWE-1236

## Scope
- Every interpreter sink fed with data: SQL and NoSQL, OS shell and process arguments, `eval`-style code execution, server-side templates, LDAP, XPath, expression languages, HTTP headers, log lines, CSV/spreadsheet exports, email headers.
- Output encoding for HTML, attribute, JavaScript, CSS and URL contexts, including DOM XSS in the browser.
- LLM output reaching these sinks counts as untrusted input here; prompt injection itself → D15 (if present).
- Native deserialisation, XXE and unsafe YAML → D09. Path traversal → D09. SSRF and open redirect → D08. CSP and headers as mitigations → D06 (record them as compensating controls here).
- Input schema validation and business rules → D05.

## How to hunt
- Build the source list from the threat model: request params, bodies, headers, cookies, path segments, uploaded file contents and names, queue messages, third-party API responses, database fields written by other users (stored injection), environment and CLI args when an untrusted actor controls them, LLM output.
- Grep sinks first (patterns below), then trace each sink backwards to a source. A sink with only constants or repo-owned values is not a finding.
- At each sink, identify the control: parameter binding, argument arrays, auto-escaping, sanitizer, allowlist. Confirm the control applies to *this* call (raw-query escape hatches, `|safe`, `shell=True` defeat it).
- Check encoding matches the output context (HTML body vs attribute vs `<script>` vs URL vs CSS). HTML-escaping a value placed in a JS string or an `href` is not enough.
- Follow second-order paths: data stored safely and later concatenated into a query, template, report or log by a job or admin screen.
- Check wrappers: a project helper like `runQuery(sql)` or `exec(cmd)` used in many places is one sink; audit its callers.
- Stop at depth 5 from the sink backwards; if the source is still unclear, record confidence as medium and say which hop is unresolved.

## Checks
1. **Verify that** SQL uses parameterised queries or ORM bindings and never concatenates or interpolates untrusted data.
   *Look for:* ``execute\(f"|execute\(".*%s.*" %|cursor.execute\(.*\+|\.raw\(|\.extra\(|RawSQL\(|text\(f"|query\(`.*\$\{|sequelize.query\(.*\$\{|knex.raw\(.*\$\{|prisma.\$queryRawUnsafe|\$executeRawUnsafe|db.Query\(fmt.Sprintf|db.Exec\(.*\+|createQuery\(".*" \+|createNativeQuery\(.*\+|FromSqlRaw\(\$"|SqlCommand\(.*\+|mysqli_query\(.*\$_|->query\(".*\$|find_by_sql\(".*#\{|where\(".*#\{|sqlx::query\(&format!``.
   *Ref:* CWE-89

2. **Verify that** identifiers that cannot be bound (table, column, `ORDER BY`, sort direction, `LIMIT` when interpolated) are mapped through an allowlist.
   *Look for:* `ORDER BY \$\{|order_by\(request\.|\.order\(params\[|sort=.*\+|orderBy\(req.query`.
   *Ref:* CWE-89

3. **Verify that** NoSQL queries cannot receive operator objects (`$where`, `$ne`, `$gt`, `$regex`) from JSON bodies or query strings, and that server-side JavaScript in queries is off.
   *Look for:* `find\(req.body\)|find\(\{.*: req\.(body|query)|findOne\(req.query|\$where|mapReduce|aggregate\(req`; Express `qs` parsing `a[$ne]=` into objects.
   *Ref:* CWE-943

4. **Verify that** OS commands run without a shell, with argument arrays, and that untrusted input cannot inject options (`--` separator, leading `-` rejected).
   *Look for:* ``exec\(|execSync|spawn\(.*shell: true|child_process|system\(|popen\(|subprocess.*shell=True|os.system|Runtime.getRuntime\(\).exec\(.*\+|ProcessBuilder\("(ba)?sh", "-c"|exec.Command\("sh", "-c"|Process.Start\(.*\+|shell_exec|passthru|proc_open|`.*\$|Kernel.system\(".*#\{|%x\(|Command::new\("sh"\).arg\("-c"\)|Invoke-Expression|Start-Process.*-ArgumentList.*\$`` (the lone backtick alternative is Perl/Ruby/PHP/shell backtick execution).
   *Ref:* CWE-78, CWE-77, CWE-88

5. **Verify that** no dynamic code evaluation receives untrusted data.
   *Look for:* ``eval\(|new Function\(|setTimeout\(["'`]|setInterval\(["'`]|vm.runIn|exec\(compile|exec\(|ScriptEngine.eval|GroovyShell|CSharpScript.EvaluateAsync|create_function|preg_replace\(.*/e|instance_eval|class_eval|send\(params``; dynamic `import\(|require\(|__import__\(|importlib.import_module\(|Class.forName\(` with user input.
   *Ref:* CWE-94, CWE-95

6. **Verify that** server-side templates are never compiled from user input (SSTI) and template names are not user-selected.
   *Look for:* `render_template_string\(|Template\(.*request|Environment\(\).from_string|Handlebars.compile\(req|ejs.render\(req|pug.compile\(|Velocity.evaluate|FreeMarker.*new Template\(.*user|ERB.new\(params|Liquid::Template.parse\(params|template.New\(.*\).Parse\(user|Razor.Parse|Twig.*createTemplate`.
   *Ref:* CWE-1336

7. **Verify that** HTML output relies on context-aware framework escaping, and every raw-HTML escape hatch is justified and passes through a maintained sanitizer (DOMPurify, bleach-successor/nh3, OWASP Java HTML Sanitizer, HtmlSanitizer, sanitize-html) with a strict config.
   *Look for:* `dangerouslySetInnerHTML|v-html|\[innerHTML\]|innerHTML\s*=|outerHTML|document.write|insertAdjacentHTML|\|safe|mark_safe|Markup\(|autoescape false|\{\{\{|\{!! |@Html.Raw|th:utext|<%- |html_safe|raw\(|bypassSecurityTrust|template.HTML\(`.
   *Ref:* CWE-79

8. **Verify that** URLs placed in `href`, `src`, `action`, `formaction` or navigation are scheme-allowlisted (`http`, `https`, `mailto` as needed) so `javascript:`, `data:` and `vbscript:` are blocked.
   *Look for:* `href=\{.*(url|link|website)|:href="|href="\{\{|window.location\s*=|location.href\s*=|location.assign\(|window.open\(` with user data.
   *Ref:* CWE-79, CWE-83

9. **Verify that** DOM sinks do not receive `location.*`, `document.referrer`, `window.name`, `postMessage` data or URL fragments unsanitised.
   *Look for:* `location.hash|location.search|URLSearchParams|document.referrer|event.data` flowing into sinks from check 7 or `\$\(.*\)\.html\(|\.append\(` (jQuery).
   *Ref:* CWE-79

10. **Verify that** values interpolated into inline `<script>`, event-handler attributes or `<style>` are JSON/JS-encoded for that context, not HTML-escaped only.
    *Look for:* `<script>var x = "\{\{|onclick="\{\{|JSON.stringify` output without `</script>` escaping; `style=".*\$\{`.
    *Ref:* CWE-79

11. **Verify that** response headers, cookies and redirect locations reject CR/LF from input.
    *Look for:* `setHeader\(.*req\.|res.header\(.*req\.|header\(".*" \. \$_|Response.AddHeader\(.*Request|w.Header\(\).Set\(.*r.URL|response.setHeader\(.*getParameter`.
    *Ref:* CWE-113

12. **Verify that** logs neutralise CR/LF and control characters or use structured logging with request data in separate fields.
    *Look for:* ``log(ger)?\.(info|warn|error)\(.*\+ ?req\.|logging.info\(f".*request|console.log\(`.*\$\{req|log.Printf\(".*%s", r.``.
    *Ref:* CWE-117

13. **Verify that** LDAP filters, XPath queries and expression languages (SpEL, OGNL, MVEL, JEXL, EL, Jinja sandbox) never embed unescaped input.
    *Look for:* `DirContext.search\(.*\+|ldap_search\(.*\$_|ldap.search_s\(.*%|DirectorySearcher.Filter = .*\+|xpath.evaluate\(.*\+|XPathExpression.*\+|SpelExpressionParser|parseExpression\(|OgnlUtil|ValueStack|MVEL.eval|JexlEngine`.
    *Ref:* CWE-90, CWE-643, CWE-917

14. **Verify that** CSV and spreadsheet exports prefix or quote cells starting with `=`, `+`, `-`, `@`, tab or carriage return.
    *Look for:* `csv.writer|to_csv|csv-stringify|papaparse.unparse|CSVPrinter|fputcsv|openpyxl|xlsx|exceljs` writing user-controlled fields with no neutralisation.
    *Ref:* CWE-1236

15. **Verify that** email headers (To, Cc, Subject, Reply-To) and SMTP commands cannot receive CR/LF or extra recipients from input.
    *Look for:* `mail\(\$_|setHeader\('To'|headers\['Subject'\] = req|smtplib.*sendmail\(.*request`.
    *Ref:* CWE-93

16. **Verify that** output from LLMs, third-party APIs and other users' stored content is treated as untrusted before reaching any sink above (no direct `innerHTML`, SQL, shell, template or `eval`).
    *Look for:* model or API response variables (`completion|response.text|message.content|choices\[0\]`) passed to `exec|eval|query\(|innerHTML|marked\(|render_template_string`.
    *Ref:* CWE-94, CWE-79

## Not a finding here
- Framework auto-escaping already applies to the sink (React JSX text, Vue `{{ }}`, Angular bindings, Jinja2/Twig/Razor with autoescape on) and no escape hatch is used.
- Query builders and ORMs called with bound parameters, even when the SQL string is built dynamically from constant fragments.
- Shell commands built only from constants, repo-owned config or values validated against a strict allowlist (enum) before use.
- `eval`/`new Function` in build tooling, test code or vendored minified libraries not reachable from untrusted input.
- Data that only comes from the repository's own code or from the operator's own config file in a single-operator tool, unless the threat model makes that config attacker-controlled.
- Raw HTML from a trusted CMS editor role when the threat model treats editors as trusted; still note it if editors are low-trust.
- Log injection in purely structured (JSON) logging pipelines.

## Severity anchors
- **Critical:** unauthenticated or any-user network input reaches SQL, shell, `eval` or SSTI with code execution or full DB read/write, I4/E3.
- **High:** stored XSS on authenticated pages viewed by other users or admins; SQL/NoSQL injection limited to one tenant's data; command injection requiring an authenticated low-privilege account, I3/E3 or I4/E2.
- **Medium:** reflected or DOM XSS that needs a crafted link (user interaction) with no strong CSP; header injection enabling response splitting; CSV formula injection in exports opened by staff, I2/E3 or I3/E2.
- **Low:** injection reachable only by an operator or admin who already has equivalent power; log forging in plain-text logs; XSS fully blocked by a verified nonce-based CSP (−1 band, never below Low).
- **Info:** raw-HTML helpers fed only by constants; missing defence-in-depth sanitisation behind correct escaping.
