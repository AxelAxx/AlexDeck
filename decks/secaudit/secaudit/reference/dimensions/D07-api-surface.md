# D07 · API & service surface

- **id:** `api-surface` · **runs:** when the component exposes HTTP/REST, GraphQL, gRPC/Thrift, WebSocket/SSE, SOAP, JSON-RPC, WebRTC signalling, webhook receivers, or a local API consumed by another process
- **standards:** ASVS 5.0 V4, V17, V15.3.1, V15.3.3 · OWASP Top 10:2025 A02, A01 · API Top 10:2023 API3, API8, API9 · CWE-915, CWE-749, CWE-1059, CWE-436, CWE-345, CWE-213, CWE-650

## Scope
- The contract and inventory of what is exposed: routes, operations, versions, methods, content types, error format, debug/doc endpoints.
- Protocol-specific controls: GraphQL introspection/depth/batching, gRPC exposure, WebSocket/SSE per-message authorization, webhook signature verification, WebRTC signalling and TURN credentials.
- Response shaping (DTOs) and request binding (mass assignment) as contract hygiene; when the leaked or writable field crosses a user or tenant boundary, report the impact under D03 and cross-reference.
- Authentication of callers → D01; object-level authorization → D03; injection inside handlers → D04; size/rate limits → D05; CORS/CSRF → D06; outbound calls and webhooks *sent* → D08; stack traces in errors as logging hygiene → D12 (report here when the API contract itself returns them).

## How to hunt
- Build the real inventory from code: route registrations, controller annotations, GraphQL schema files and resolvers, `.proto` service definitions, WebSocket event handlers, OpenAPI/Swagger specs. Diff it against any documented spec; undocumented routes are leads.
- For each route, record method, auth requirement, input schema, output type. Missing input schema or "returns the ORM entity" are leads.
- Search for leftovers: old versions, beta/test/debug/admin routes, framework actuators, doc UIs, profiling endpoints, mounted by default or by environment flag.
- For GraphQL, read server construction options (introspection, playground, validation rules, depth/complexity plugins) and spot-check resolvers for authorization at field level.
- For WebSocket/SSE, follow connect → subscribe → message handlers, checking authentication at connect and authorization per subscription and message.
- For webhook receivers, read the handler top to bottom: signature check before parsing, constant-time compare, timestamp window, replay store.
- Confirm environment gating: an endpoint "disabled in production" must be gated by a reliable config value that defaults to off.
- Stop at the handler boundary; deeper logic belongs to other dimensions.

## Checks
1. **Verify that** every exposed route and operation appears in an inventory or spec, and no forgotten version, beta, test or debug endpoint is reachable.
   *Look for:* `/v0|/v1|/beta|/test|/debug|/dev|/_internal|/internal|/actuator|/env|/heapdump|/graphiql|/playground|/swagger|/api-docs|/openapi.json|/metrics|/debug/pprof|/__debug__|/phpinfo|/elmah.axd|/rails/info|/telescope|/horizon`.
   *Ref:* API9, CWE-1059

2. **Verify that** framework debug and management endpoints (Spring Actuator, Django debug toolbar, Laravel Telescope, Go `net/http/pprof`, ASP.NET developer exception page, Werkzeug debugger) are disabled or authenticated in production, defaulting to off.
   *Look for:* `management.endpoints.web.exposure.include=\*|import _ "net/http/pprof"|UseDeveloperExceptionPage\(\)` outside `IsDevelopment`; `DEBUG_TOOLBAR`; `app.run\(debug=True`.
   *Ref:* CWE-489, CWE-215

3. **Verify that** unused HTTP methods are rejected and method-override mechanisms are disabled or limited to safe mappings.
   *Look for:* `app.all\(|router.all\(|@RequestMapping` without `method=`; `[AcceptVerbs]` broad; `methodOverride\(|X-HTTP-Method-Override|_method` handling; `HiddenHttpMethodFilter`.
   *Ref:* CWE-650, CWE-749

4. **Verify that** each endpoint checks request `Content-Type` and uses only the parser it expects (a JSON endpoint does not also accept form-encoded, XML or multipart).
   *Look for:* global `urlencoded|text|xml|raw` parsers alongside JSON; `consumes` absent; `[FromForm]` and `[FromBody]` both accepted; XML parsers enabled by default (`jackson-dataformat-xml` on the classpath).
   *Ref:* CWE-436

5. **Verify that** responses are built from explicit DTOs, serializers or projections, never by returning whole ORM entities or database rows.
   *Look for:* `res.json\(entity\)|return entity|c.JSON\(200, model\)|Ok\(dbEntity\)|jsonify\(row\)|render json: @model|serializer fields = '__all__'|exclude = \[`.
   *Ref:* API3, CWE-213, ASVS 15.3.1

6. **Verify that** request binding uses allowlisted input DTOs so callers cannot set unexpected properties (internal flags, IDs, timestamps, relations).
   *Look for:* `Model.create\(req.body\)|\*\*request.data|@ModelAttribute|BindJSON\(&dbModel\)|permit!|\$request->all\(\)`; ASP.NET actions binding entity types without DTOs or `[Bind]`; Rust `serde` structs without `deny_unknown_fields` mapped straight to storage.
   *Ref:* CWE-915, ASVS 15.3.3

7. **Verify that** filter, sort, field-selection and `include`/`expand` parameters are allowlisted so callers cannot filter on or retrieve hidden columns or relations.
   *Look for:* `?filter\[.*\]=` passed to the ORM; `where: req.query`; `fields=` or `select=` mapped directly; `include: req.query.include`; OData `$expand`/`$select` unrestricted.
   *Ref:* API3, CWE-200

8. **Verify that** GraphQL disables introspection and playground in production (or protects them), limits depth, complexity, aliases and batched operations, disables or bounds query batching, and authorizes in resolvers or a field-level directive.
   *Look for:* `introspection: true|playground: true|graphiql: true` without environment gating; no `depthLimit|createComplexityLimitRule|graphql-armor|max_depth|MaxDepth|QueryDepthLimiter`; resolvers that return data without checking the context user.
   *Ref:* API4, API3, CWE-200

9. **Verify that** gRPC, Thrift, JSON-RPC and other internal RPC services require authentication (mTLS, tokens via interceptors) and bind to internal interfaces; server reflection is off in production.
   *Look for:* `grpc.NewServer\(\)` with no `UnaryInterceptor|creds`; `ServerBuilder.forPort` with `usePlaintext`; `reflection.Register\(|AddGrpcReflection`; RPC servers on `0.0.0.0`.
   *Ref:* CWE-306, CWE-749

10. **Verify that** WebSocket and SSE channels authenticate at connect, authorize each subscription/room and each message type, and validate message schemas.
    *Look for:* `socket.on\(` handlers reading `data.userId|data.room` without checking the connection's principal; `socket.join\(data.room\)` unchecked; SSE endpoints keyed by guessable IDs.
    *Ref:* CWE-862, CWE-20

11. **Verify that** incoming webhooks are authenticated by an HMAC signature (or provider-specific signature) computed over the raw body, compared in constant time, checked before parsing, with a timestamp tolerance and replay protection.
    *Look for:* webhook routes with no `signature|X-Hub-Signature-256|Stripe-Signature|X-Signature` check; `==|===|equals` on signatures (use `timingSafeEqual|hmac.compare_digest|hmac.Equal|MessageDigest.isEqual|CryptographicOperations.FixedTimeEquals|hash_equals|secure_compare`); body parsed and re-serialised before verification.
    *Ref:* CWE-345, CWE-208, CWE-294

12. **Verify that** API errors follow one uniform format and do not return stack traces, SQL errors, internal hostnames, file paths or library versions.
    *Look for:* `res.status\(500\).json\(\{.*err(or)?\.(message|stack)|res.send\(err\)|traceback.format_exc\(\)|e.printStackTrace\(\)` in responses; `includeStackTrace|IncludeExceptionDetailInFaults=true|server.error.include-stacktrace=always`.
    *Ref:* CWE-209

13. **Verify that** superseded API versions are removed or carry the same fixes and controls as current ones.
    *Look for:* duplicate handlers under `/v1/` and `/v2/` where only one has validation, authorization or rate limits.
    *Ref:* API9

14. **Verify that** OpenAPI/Swagger UIs, schema files and Postman collections exposed by the service do not reveal internal-only operations, example credentials or production hosts.
    *Look for:* `swagger-ui` mounted unconditionally; specs containing `internal|admin` tags or `example:` with real-looking keys.
    *Ref:* API9, CWE-200

15. **Verify that** WebRTC (if present) uses authenticated signalling, short-lived TURN credentials generated server-side, and does not expose internal IPs or relay arbitrary destinations.
    *Look for:* static TURN username/password in client code; signalling socket without auth; `iceTransportPolicy` defaults where IP leakage matters; TURN servers allowing relay to private ranges.
    *Ref:* ASVS V17, CWE-200

16. **Verify that** local APIs consumed by other processes (CLI-to-daemon, desktop UI-to-backend, sidecars) define their contract with typed schemas, authenticate the peer, and expose only the operations the client needs.
    *Look for:* generic `exec|query|eval|proxy` operations on local HTTP or IPC servers; named pipe or Unix socket servers with permissive ACLs.
    *Ref:* CWE-749, CWE-306

## Not a finding here
- Health endpoints returning only status (`ok`, version-free) without authentication.
- Introspection or playground enabled only behind a development flag that defaults to off and is not set in production configs.
- Public, read-only APIs with intentionally broad responses where every field is public data.
- Versioned routes that are thin aliases to the same handler and middleware chain.
- Errors that include a correlation ID or a generic message.
- gRPC on a Unix socket or loopback with OS-level access control, when the threat model excludes other local users.
- Missing per-route rate limits (→ D05) or missing CSRF (→ D06): do not report twice.

## Severity anchors
- **Critical:** an unauthenticated remote actor reaches a management or debug endpoint that yields code execution, secrets or full data (exposed actuator `/env`/`heapdump`, Werkzeug debugger, unauthenticated admin RPC), I4/E3.
- **High:** unsigned or `==`-compared webhooks that trigger value-moving or privileged actions; any user reads other users' sensitive fields through an unrestricted filter or `expand`; WebSocket subscription to other users' channels, I3/E3.
- **Medium:** GraphQL introspection plus missing depth limits on an internet-facing API; mass assignment of non-security internal fields; legacy API version missing a validation fix that needs an account, I2/E3 or I3/E2.
- **Low:** permissive content-type parsing with no reachable parser vulnerability; stack traces returned only to authenticated operators; swagger UI exposed on an internal service.
- **Info:** missing inventory document when code inventory is clean; reflection enabled on a loopback-only gRPC service.
