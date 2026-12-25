# D09 · Files, paths, parsers & deserialization

- **id:** `files-parsers` · **runs:** always
- **standards:** ASVS 5.0 V5, V1 (parsers) · OWASP Top 10:2025 A08, A05 · CWE-22, CWE-73, CWE-434, CWE-502, CWE-611, CWE-776, CWE-409, CWE-59, CWE-377

## Scope
- Every place untrusted bytes become a filesystem path, a stored file, an extracted archive or an in-memory object graph: uploads, downloads, static serving, import/export folders, archive handling, temp files.
- Parsers of structured formats: XML, YAML, TOML, INI, JSON, CSV/Excel, images, PDF, office documents, media, and native serialisation (pickle, Java/.NET/PHP/Ruby object formats).
- Decompression and parser bombs stay here; generic body-size and rate limits belong to D05 (`input-logic-abuse`).
- Not here: SQL/shell/template sinks and CSV formula injection on export (D04 `injection`), fetching a file from a URL (D08 `outbound-ssrf`), who may download which file (D03 `authorization`), ML model loading policy (D15, though pickle mechanics are shared).

## How to hunt
- Start from sources: upload handlers, multipart parsers, CLI arguments that take paths, queue messages naming files, watched import directories, archive inputs, URL segments mapped to disk, config files that name paths.
- Trace each source to its sink (open, read, write, delete, rename, extract, serve, parse) and confirm who can control the value: a remote user, another local process, a lower-trust job that writes the folder.
- For each path sink, find the canonicalisation and containment check. Confirm it runs after decoding and immediately before use (symlink swaps make an early check worthless).
- For each parser, find the library, its version in the lockfile and its construction-time options; secure defaults differ by version, so never assume.
- Check Windows/Linux differences: backslash separators, drive letters, UNC paths, alternate data streams, reserved device names, case-insensitive filesystems. A check written for `/` only is a lead.
- Follow files written by one component and read by another (import folders, caches, generated reports, shared temp dirs): the writer may be less trusted than the reader.
- Secret hygiene: never open `.env`, private keys, keystores, credential stores, backups, database files or data exports to "check" them. Report path, existence and whether it is tracked (`git ls-files <path>`) or ignored (`git check-ignore -v <path>`). Any secret seen is reported by file:line only, never quoted or copied.

## Checks
1. **Verify that** paths built from input are resolved to a canonical absolute form and confirmed to lie inside an allowed base directory, or that the input is an opaque ID mapped to a server-chosen path.
   *Look for:* Node `path.join(`/`path.resolve(` with request data, `res.sendFile(`, `res.download(`, `fs.readFile(`; Python `os.path.join(`, `open(`, `send_file(`, `Path(...) /`; Java `new File(`, `Paths.get(`, `Files.newInputStream(`; .NET `Path.Combine(`, `File.ReadAll*`; Go `filepath.Join(`, `os.Open(`, `http.ServeFile(`; PHP `fopen(`, `file_get_contents(`, `include(`; Ruby `File.read(`, `send_file`. A `startsWith(base)` check before normalisation is a red flag.
   *Ref:* CWE-22, CWE-73, ASVS V5
2. **Verify that** traversal variants are rejected: `..`, absolute paths, single and double URL encoding, overlong UTF-8, backslashes on Windows, NUL bytes, device names (`CON`, `NUL`), `::$DATA` streams and UNC paths.
   *Look for:* blocklists that only strip `../` once; `replace("../", "")`; decoding after validation.
   *Ref:* CWE-22, CWE-23, CWE-36
3. **Verify that** archive extraction rejects entries with `../` or absolute names and does not create symlink or hardlink entries (Zip Slip).
   *Look for:* Python `ZipFile.extractall`, `tarfile.extractall(` without `filter="data"`; Java `ZipEntry.getName()` concatenated to a dir; Node `adm-zip`, `unzipper`, `tar` without path checks; Go `archive/zip` + `filepath.Join(dest, f.Name)`.
   *Ref:* CWE-22, CWE-59
4. **Verify that** decompression is capped by total size, ratio, entry count and nesting depth (zip, gzip, brotli, nested archives, image decompression).
   *Look for:* `zlib.decompress(`, `gunzip`, `GZIPInputStream`, `io.ReadAll(gzip.NewReader(` with no `LimitReader`/max size.
   *Ref:* CWE-409
5. **Verify that** symlinks and hardlinks cannot redirect reads or writes, and that check-then-open sequences use file-descriptor based operations.
   *Look for:* `exists()`/`stat()` followed by `open()`; missing `O_NOFOLLOW`/`lstat`; writes into user-writable shared directories.
   *Ref:* CWE-59, CWE-367
6. **Verify that** temporary files are created securely with unpredictable names and restrictive permissions.
   *Look for:* `os.tmpdir() + name`, `/tmp/` + constant, `tempnam`, `mktemp(`, `File.createTempFile` in shared dirs without permission set; prefer `mkstemp`, `NamedTemporaryFile`, `fs.mkdtemp`.
   *Ref:* CWE-377
7. **Verify that** uploads are validated by content (magic bytes) plus an extension allowlist, size-limited, and renamed server-side; the client-supplied MIME type is never the deciding factor.
   *Look for:* `file.mimetype`, `content_type`, `getContentType()` used alone; original filename used as storage name.
   *Ref:* CWE-434, ASVS V5
8. **Verify that** uploaded files cannot execute: stored outside the web root or in object storage, never in directories handled by PHP/JSP/ASPX/CGI, and HTML/SVG/XML not served inline from the application origin.
   *Look for:* upload dirs under `public/`, `static/`, `wwwroot/`; `.htaccess`, `.php`, `.svg`, `.html` accepted.
   *Ref:* CWE-434
9. **Verify that** file downloads set `Content-Disposition: attachment`, an explicit `Content-Type` and `X-Content-Type-Options: nosniff` for user-supplied content.
   *Ref:* CWE-434, ASVS V5
10. **Verify that** no untrusted data reaches a native object deserialiser.
    *Look for:* `pickle.loads`, `cPickle`, `shelve`, `marshal.loads`, `jsonpickle`, `joblib.load`; `ObjectInputStream`, `readObject(`, `XMLDecoder`; `BinaryFormatter`, `NetDataContractSerializer`, `LosFormatter`, `SoapFormatter`; PHP `unserialize(` without `allowed_classes`; Ruby `Marshal.load`; Node `node-serialize`, `serialize-javascript` eval paths.
    *Ref:* CWE-502, OWASP A08
11. **Verify that** polymorphic typing is disabled for JSON/YAML/XML binders that receive untrusted input.
    *Look for:* Jackson `enableDefaultTyping`, `activateDefaultTyping`, `@JsonTypeInfo(use = Id.CLASS)`; Json.NET `TypeNameHandling.(All|Auto|Objects)`; fastjson `autoType`; SnakeYAML `new Yaml()` on old versions or custom `Constructor`; Python `yaml.load(` without `SafeLoader`, `yaml.unsafe_load`; Ruby `YAML.load` on Psych < 4; js-yaml < 4 with the full schema.
    *Ref:* CWE-502
12. **Verify that** XML parsers disable DTDs, external entities, XInclude and external schema/stylesheet resolution.
    *Look for:* `DocumentBuilderFactory`, `SAXParserFactory`, `XMLInputFactory`, `TransformerFactory` without `disallow-doctype-decl`; Python `lxml.etree.parse` with `resolve_entities=True` or stdlib `xml.*` on untrusted data (prefer `defusedxml`); .NET `DtdProcessing.Parse`, `XmlResolver` set; PHP `LIBXML_NOENT`; libxml2 `XML_PARSE_NOENT`; OOXML/SVG/SAML inputs count as XML.
    *Ref:* CWE-611, CWE-776
13. **Verify that** YAML/TOML/INI/JSON parsing of untrusted input uses safe modes, bounded size and depth, and that duplicate keys cannot split a security decision between two components.
    *Ref:* CWE-20, ASVS V1
14. **Verify that** image, PDF, office and media processing uses maintained library versions, runs with time and memory limits (ideally sandboxed), and that converters cannot fetch remote resources.
    *Look for:* ImageMagick without a restrictive `policy.xml`, Ghostscript, LibreOffice headless, `wkhtmltopdf`, headless browsers rendering user HTML/SVG, Pillow/libvips without size caps.
    *Ref:* CWE-400, CWE-918 (hand SSRF details to D08)
15. **Verify that** metadata is stripped where privacy requires it (EXIF GPS, document author, embedded file paths).
    *Ref:* CWE-212 (privacy impact goes to D11)
16. **Verify that** download and static-file features cannot read application secrets or VCS data: `.env`, config directories, `~/.ssh`, `/proc/self/environ`, `web.config`, `.git/`, backup files.
    *Look for:* static servers with dotfiles allowed, directory listing on, the repo root as static root.
    *Ref:* CWE-538, CWE-22
17. **Verify that** CSV/Excel/JSON imports are treated as untrusted: row and field caps, encoding validation, macro-enabled formats rejected, and values re-validated before reuse.
    *Ref:* CWE-20, CWE-1236 (export side: D04)
18. **Verify that** filenames shown to users or placed in headers are sanitised (CR/LF, quotes, Unicode right-to-left override, path components).
    *Ref:* CWE-113, CWE-451

## Not a finding here
- Path joins whose variable part is a constant, an enum, or a server-generated name such as a UUID.
- A CLI or local tool reading a path typed by the operator who owns the process, unless the tool runs with higher privilege than the caller or the path comes from a file others can edit.
- `yaml.safe_load`, `SafeLoader`, Python 3.12+ `extractall(filter="data")`, Java parsers with `disallow-doctype-decl` set, .NET Core `XmlReader` defaults (DTD prohibited): these are the fix, not the bug.
- pickle/joblib on files the application wrote into a location only it can write. Mention as hardening if that location is shared.
- JSON deserialised into plain DTOs or schemas without type metadata.
- Missing upload size limit when the framework applies a documented default cap; cite the default.
- Archive handling in build scripts over trusted artefacts produced by the same pipeline.
- Test fixtures and test-only parsers that are not shipped.
- Parser DoS in a localhost-only single-user tool fed only by the operator.

## Severity anchors
- Remote unauthenticated input reaches a native deserialiser, unsafe YAML, or an upload into an executable directory → RCE → **critical**.
- Remote user achieves arbitrary file read that includes secrets or keys, or arbitrary write (Zip Slip over code or config) → **high**; **critical** when unauthenticated and it yields key theft or code execution.
- XXE with file read or SSRF reachable by any authenticated user → **high**; entity-expansion DoS only → **medium**.
- User-uploaded HTML/SVG served inline on the app origin to other authenticated users (stored XSS) → **high**; **medium** if a verified CSP blocks script.
- Remote decompression or parser bomb that stalls one feature → **medium**; same in a local single-user tool → **low**.
- Predictable temp names, missing metadata stripping, missing `nosniff` on downloads with no exploit path → **low**.
