# D10 · Cryptography & secrets

- **id:** `crypto-secrets` · **runs:** always
- **standards:** ASVS 5.0 V11, V13 (secret storage) · OWASP Top 10:2025 A04 · CWE-327, CWE-328, CWE-326, CWE-330, CWE-338, CWE-321, CWE-323, CWE-329, CWE-347, CWE-798, CWE-916, CWE-759, CWE-760, CWE-208, CWE-312, CWE-257

## Scope
- Algorithms, modes, key sizes, nonces and IVs, randomness, MACs and signatures, KDFs, encryption at rest, crypto agility.
- Secret lifecycle: where secrets live (source, config, env files, CI, images, client bundles, mobile resources, git history), how they are loaded, compared, rotated and revoked.
- Password hashing primitive and parameters; D01 (`authentication`) owns the login flow around them.
- Not here: JWT/OAuth validation logic (D02 `sessions-tokens`), TLS deployment, certificates and HSTS (D13 `config-deploy`), TLS verification on outbound calls (D08 unless it lives in a shared crypto helper), secrets written to logs (D12 owns the sink; D10 owns the secret source), PII encryption policy (D11).

## How to hunt
- **Secret hygiene (non-negotiable):** report secrets by file:line (or commit:path:line) only. Never quote, print, copy, hash or partially mask a secret value in any field. Never open `.env*`, private keys (`*.pem`, `*.key`, `id_*`), keystores (`*.jks`, `*.p12`, `*.pfx`, `*.kdbx`), credential stores, kubeconfigs, `*.tfvars`, backups or data exports. Report their existence and tracked/ignored status instead: `git ls-files | grep -Ei '\.env|\.pem$|\.key$|\.p12$|\.pfx$|\.jks$|keystore|id_rsa|id_ed25519|credentials|kubeconfig|\.tfvars$|\.kdbx$'` and `git check-ignore -v <path>`.
- Inventory crypto use by imports: Node `crypto`, `node-forge`, `jose`, `tweetnacl`, `bcrypt`, `argon2`; Python `cryptography`, `hashlib`, `hmac`, `secrets`, `random`, `Crypto.` (PyCryptodome), `nacl`, `passlib`; Java `javax.crypto`, `java.security`, BouncyCastle; .NET `System.Security.Cryptography`; Go `crypto/*`, `math/rand`, `golang.org/x/crypto`; Rust `ring`, `rustls`, `aes-gcm`, `rand`; PHP `openssl_*`, `sodium_*`, `mcrypt_*`, `password_hash`; Ruby `OpenSSL::`, `Digest::`.
- For each use, name the purpose first (confidentiality, integrity, token, password, identifier, checksum). A weak hash for a cache key is fine; the same hash for passwords or signatures is not.
- Trace every key back to its origin: literal, env var, file, KMS/OS keystore, or derived from a password. Note where it is stored relative to the data it protects.
- Use a locally installed secret scanner as a candidate generator only: gitleaks or betterleaks with `--redact`, trufflehog only with `--no-verification`. Never use validation/verify modes: they send the secret to the provider. Pipe scanner output through a filter that keeps rule, file and line only.
- History without printing content: `git log --all --format=%h -S'<literal-prefix>' -- <path>` lists commits; `git grep -l -E '<regex>' $(git rev-list --all)` lists commit:path. Never use `git log -p` or `git show` on suspected secret files.
- A secret removed from HEAD but present in history is still compromised: report the commit and path.

## Checks
1. **Verify that** only current algorithms are used: AES-GCM or ChaCha20-Poly1305 for symmetric encryption; RSA ≥ 3072 with OAEP/PSS, or P-256+/Ed25519/X25519; SHA-256+/SHA-3/BLAKE2; HMAC-SHA-256+.
   *Look for:* `DES`, `3DES`, `TripleDES`, `RC4`, `Blowfish`, `MD5`, `SHA1` in security roles, `PKCS1v15` encryption, `NoPadding`, `getInstance("AES")` (defaults to ECB in Java).
   *Ref:* CWE-327, CWE-328, CWE-326, ASVS V11
2. **Verify that** cipher modes are authenticated: no ECB, and CBC/CTR only with encrypt-then-MAC.
   *Look for:* `AES/ECB`, `MODE_ECB`, `aes-*-ecb`, `AES/CBC` with no MAC, Node `crypto.createCipher(` (deprecated, no IV).
   *Ref:* CWE-327
3. **Verify that** nonces/IVs are never reused under the same key (random 96-bit for GCM with rotation limits, or a counter) and CBC IVs are unpredictable.
   *Look for:* constant IVs (`iv = b"\x00"*16`, `new byte[16]`, `"0000000000000000"`), IV derived from the key, a fixed nonce in config.
   *Ref:* CWE-329, CWE-323
4. **Verify that** all security-relevant randomness (tokens, IDs used as secrets, nonces, salts, reset codes, passwords) comes from a CSPRNG.
   *Look for:* `Math.random`, Python `random.` (vs `secrets`/`os.urandom`), `rand(`/`mt_rand(`, `java.util.Random`, `new Random(`, Go `math/rand`, `uuid1`/`uuid.v1`, time-seeded generators.
   *Ref:* CWE-330, CWE-338
5. **Verify that** no keys, passwords, tokens or connection strings are hard-coded in source, config or tests that ship.
   *Look for:* `(key|secret|token|passwd|password|iv|salt)\s*[:=]\s*["'][A-Za-z0-9+/=_\-]{16,}["']`; `-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY`; `AKIA[0-9A-Z]{16}`; `ghp_`, `github_pat_`, `xox[baprs]-`, `sk-`, `sk_live_`, `AIza`, `glpat-`; `(postgres|mysql|mongodb(\+srv)?|redis|amqp)://[^:]+:[^@]+@`. Report file:line only.
   *Ref:* CWE-798, CWE-321
6. **Verify that** files that usually hold secrets are not tracked and are ignored, and that history contains no committed copies.
   *Look for:* the `git ls-files` query above; `.gitignore` lacking `.env*`; `.npmrc`/`.pypirc`/`.netrc`/`.docker/config.json` with auth lines (report line numbers only).
   *Ref:* CWE-538, CWE-798
7. **Verify that** secrets are not baked into build outputs: Docker `ENV`/`ARG`/layers, client bundles, mobile resources, source maps, CI logs.
   *Look for:* `ENV .*(KEY|SECRET|TOKEN|PASSWORD)`, `ARG .*TOKEN`; public-prefixed env vars holding secrets (`VITE_`, `NEXT_PUBLIC_`, `REACT_APP_`, `EXPO_PUBLIC_`); `echo $SECRET`, `set -x` in CI steps; secrets in `strings.xml`/`Info.plist`.
   *Ref:* CWE-312, CWE-532
8. **Verify that** secrets are loaded at runtime from a secrets manager, OS keystore or orchestrator mount, with env vars as last resort and no insecure fallback values.
   *Look for:* `process.env.X || "..."`, `os.getenv("X", "changeme")`, `${X:default}`; plaintext secrets in committed YAML/JSON config.
   *Ref:* CWE-798, CWE-1188, ASVS V13
9. **Verify that** MACs, signatures, API keys and tokens are compared in constant time.
   *Look for:* `==`, `===`, `.equals(`, `strcmp(` on digests or tokens; prefer `crypto.timingSafeEqual`, `hmac.compare_digest`, `MessageDigest.isEqual`, `subtle.ConstantTimeCompare`, `CryptographicOperations.FixedTimeEquals`, `hash_equals`.
   *Ref:* CWE-208
10. **Verify that** signatures and MACs are verified before data is used, verification results are checked, and decryption failures abort.
    *Look for:* ignored `verify()` return values, parse-then-verify, decrypt without tag check, `catch` around verify that continues.
    *Ref:* CWE-347, CWE-345
11. **Verify that** field-level encryption at rest uses AEAD with associated data binding the ciphertext to its record or tenant, and the key is stored apart from the data.
    *Ref:* CWE-311, CWE-312, ASVS V11
12. **Verify that** no home-made crypto exists: XOR "encryption", base64 or hex as protection, custom token formats, hand-rolled padding or KDFs.
    *Ref:* CWE-327
13. **Verify that** password hashing and password-derived keys use argon2id (e.g. m=19 MiB, t=2, p=1), scrypt (N=2^17, r=8, p=1), bcrypt (cost ≥ 10, 72-byte input limit enforced) or PBKDF2-HMAC-SHA256 (≥ 600,000 iterations), with a unique salt per item and an optional pepper stored apart.
    *Look for:* `md5(`/`sha1(`/`sha256(` near `password`, `hashlib.sha256(password`, `createHash(` on passwords, static salts, low iteration counts.
    *Ref:* CWE-916, CWE-759, CWE-760
14. **Verify that** key sizes and HMAC secrets are adequate: HMAC keys ≥ 256 random bits, not human passwords; RSA ≥ 3072 for new keys; EC curves P-256 or better.
    *Ref:* CWE-326
15. **Verify that** shared TLS/crypto helpers enforce TLS ≥ 1.2 with certificate and hostname verification on.
    *Look for:* `verify=False`, `rejectUnauthorized: false`, `InsecureSkipVerify: true`, `trustAllCerts`, `ServerCertificateValidationCallback = ... true`, `CURLOPT_SSL_VERIFYPEER, false`.
    *Ref:* CWE-295 (outbound call sites: D08; deployment: D13)
16. **Verify that** crypto agility exists: algorithm and parameters stored with each hash or ciphertext (PHC string, key ID), rehash on login when parameters change, keys rotatable.
    *Ref:* ASVS V11 (L3 items are hardening)
17. **Verify that** a leak-response path exists: documented revocation and rotation, a secret scanner in pre-commit and CI, and leaked secrets treated as compromised rather than just deleted.
    *Ref:* OWASP Secrets Management CS, ASVS V13
18. **Verify that** secrets do not leak through error messages, `toString()`/`__repr__` of config objects, or crash dumps.
    *Ref:* CWE-209, CWE-532 (sink side: D12)

## Not a finding here
- MD5/SHA-1 used for non-security purposes: cache keys, ETags, dedup, accidental-corruption checksums, git object IDs. Confirm the purpose before dismissing.
- Non-CSPRNG randomness for jitter, sampling, shuffling UI, backoff or test data.
- Obvious placeholders in `.env.example`, docs or tests (`changeme`, `xxx`, `<your-key>`), unless the same value is a runtime fallback (then it is a finding, also D13). Obvious means by the value's shape: a comment or a word in the value saying "fake" does not make a real-looking key a placeholder.
- Public-by-design identifiers: publishable keys (`pk_live_`/`pk_test_`), Firebase web API keys, OAuth client IDs, public DSNs, referrer-restricted map keys. Note them; flag only if docs say they must stay private.
- Secrets referenced by name only (`process.env.API_KEY`, vault paths).
- Scanner hits on lockfile integrity hashes, base64 images, minified vendor code, known-answer test vectors, or keys generated at runtime inside tests.
- TLS verification disabled only in a test harness that talks to a local test server.
- RSA 2048 on short-lived signatures: Info, unless policy demands more.

## Severity anchors
- Live production credential with privileged scope in the repo or its history (even if since deleted) → **critical**; any real-looking secret → at least **high**, whatever the code reachability, and also when its only consumer here is never called (the value may be deployed elsewhere): rotate it, move it out of source and say what the owner must check. Only a placeholder by shape is **info**.
- Forgeable tokens (hard-coded or weak signing key, signature not verified) that bypass authentication remotely → **critical**; requires an account → **high**.
- Predictable randomness in session, reset or API tokens reachable remotely → **high**.
- Fast or unsalted password hashing → **medium** (impact needs a database leak first); **high** if a leak path already exists.
- ECB, static IV or unauthenticated CBC on sensitive data at rest → **medium**; **high** when a padding or tampering oracle is remotely reachable.
- Non-constant-time comparison without a measurable channel, missing agility, RSA 2048, no rotation runbook → **low** or **info**.
