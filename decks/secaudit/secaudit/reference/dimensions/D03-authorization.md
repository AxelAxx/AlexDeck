# D03 · Authorization & access control

- **id:** `authorization` · **runs:** always
- **standards:** ASVS 5.0 V8 (+ V15.3.1, V15.3.3) · OWASP Top 10:2025 A01 · API Top 10:2023 API1, API3, API5 · CWE-862, CWE-863, CWE-284, CWE-285, CWE-639, CWE-425, CWE-269, CWE-732, CWE-915

## Scope
- Object-level (BOLA/IDOR), property-level (reading or writing restricted fields, mass assignment) and function-level (admin/privileged operations) authorization.
- Multi-tenancy isolation, ownership checks, role and permission models, privilege changes, invitations, tenant switching.
- Authorization in non-HTTP paths: background jobs, queues, webhooks, CLI/admin scripts, MCP or reporting tools, read-only components.
- Whether the caller is authenticated at all → D01. Token claim validation → D02. CORS and client-side route guards → D06 (only cross-reference here when the API relies on them).
- File path traversal → D09; serializer leaks of internal fields as an API-contract issue → D07 (report here when the leak crosses a user or tenant boundary).

## How to hunt
- From the threat model, list the principals (anonymous, user, tenant admin, operator, service, agent) and what each may touch. Every check is "can principal A reach asset B owned by principal C?".
- Find the central authorization layer (policy classes, guards, `can()`, permission decorators, row-level security, query scopes). Then find handlers that bypass it: raw queries, direct repository calls, "internal" services.
- For every handler that takes an identifier (path, query, body, header, GraphQL argument, message field), trace the ID to the data access and confirm the query is constrained by the authenticated principal or tenant.
- Derive identity only from the verified session/token. Any `user_id`, `tenant_id`, `role` read from the request is a lead.
- Compare siblings: single read vs list/search/export/count, GET vs PUT/DELETE on the same resource, v1 vs v2, REST vs GraphQL resolver, UI path vs bulk import.
- Walk multi-step flows (wizard, checkout, approval) and confirm each step re-checks authorization rather than trusting an earlier step.
- Stop at depth 4 past the handler; if the check might live deeper (repository scope, DB policy), read that layer once and record it as an existing control.

## Checks
1. **Verify that** every handler taking an object ID checks ownership or tenancy against the authenticated principal before reading, updating or deleting.
   *Look for:* `findById\(req\.(params|query|body)|findOne\(\{ ?id|get_object_or_404\(.*pk=|Model.objects.get\(id=|repo.findById\(|db.First\(&.*id\)|Find\(id\)|WHERE id = \?` without `owner_id|tenant_id|user_id|account_id`; Rails `Model.find(params[:id])` instead of `current_user.models.find`.
   *Ref:* CWE-639, API1

2. **Verify that** authorization is enforced server-side in a central, deny-by-default layer, and that UI hiding is never the only control.
   *Look for:* `v-if="isAdmin"|\{isAdmin &&|\*ngIf="isAdmin"|hidden=` guarding actions whose API route has no role check.
   *Ref:* CWE-602, CWE-862

3. **Verify that** admin, internal, debug and management functions require a role or permission, not merely authentication.
   *Look for:* routes matching `/admin|/internal|/debug|/manage|/ops|/impersonate|/sudo` with only `isAuthenticated|login_required|[Authorize]` (no `Roles=`/policy).
   *Ref:* CWE-285, API5

4. **Verify that** identity, role and tenant come from the verified session or token, never from client-supplied fields or headers.
   *Look for:* `req\.(body|query|headers)\[?['"]?(user_?id|userId|role|is_?admin|tenant_?id|org_?id)`; `X-User-Id|X-Role|X-Tenant` trusted without a verified gateway; hidden form fields with `role`.
   *Ref:* CWE-639, CWE-290

5. **Verify that** writes use an allowlist of fields so callers cannot set restricted properties (role, owner, tenant, price, status, verified flags).
   *Look for:* `Object.assign\(entity, req.body\)|\{\.\.\.req.body\}|Model.create\(req.body\)|update\(req.body\)|\*\*request.data|\*\*request.json|serializer fields = '__all__'|@ModelAttribute|TryUpdateModelAsync|\$guarded = \[\]|permit!`; broad Laravel `$fillable`; Go `json.Unmarshal` straight into a DB model.
   *Ref:* CWE-915, API3

6. **Verify that** responses return only fields the caller may see (explicit DTO or serializer), not whole entities.
   *Look for:* `res.json\(user\)|return user|model_to_dict|to_json|toJSON\(\)|jsonify\(row\)|c.JSON\(.*model\)` exposing `password_hash|token|secret|email|is_admin|internal_*` to other users.
   *Ref:* CWE-213, API3, ASVS 15.3.1

7. **Verify that** list, search, export, count, aggregate and report endpoints apply the same principal/tenant filters as single-object reads, including nested GraphQL resolvers and `include`/`expand` relations.
   *Look for:* `findAll\(\)|Model.objects.all\(\)|SELECT \* FROM .* WHERE (?!.*tenant)`; resolvers for child fields that load by parent ID without re-checking.
   *Ref:* CWE-862

8. **Verify that** multi-step flows re-check authorization at every step and bind step state to the principal.
   *Look for:* step 2/3 handlers that read an object ID from the client without re-running the policy; state stored in client-controlled fields.
   *Ref:* CWE-841, CWE-863

9. **Verify that** file and blob access (download routes, signed URLs, static upload directories) is authorized and that signed URLs are short-lived and scoped to one object.
   *Look for:* uploads served by `express.static|StaticFiles|http.FileServer|UseStaticFiles` with guessable names; presigned URLs with `Expires` in days; download route that takes a key without an owner check.
   *Ref:* CWE-425, CWE-862

10. **Verify that** path or method based rules cannot be bypassed by case, trailing slash, double slash, encoded characters, `;` path parameters, method override (`X-HTTP-Method-Override`, `_method`) or HEAD vs GET.
    *Look for:* authorization middleware matching `req.path === '/admin'` or `startsWith` on raw paths; Spring `antMatchers` vs `mvcMatchers`; `methodOverride\(\)`.
    *Ref:* CWE-863, CWE-178

11. **Verify that** network position is not treated as authorization ("only reachable from localhost/VPN") and CORS is not used to restrict who can call an API.
    *Look for:* `if (req.ip === '127.0.0.1')|remote_addr in TRUSTED|X-Forwarded-For` used for authz; comments like "internal only, no auth needed".
    *Ref:* CWE-284, CWE-290

12. **Verify that** privilege changes (role grant, invite acceptance, tenant switch, ownership transfer, impersonation) are themselves authorized, cannot grant more than the granter holds, and are audited.
    *Look for:* `setRole|grant|invite|assignRole|addMember|switchTenant` handlers checking only authentication; invite tokens that carry a role chosen by the inviter without a ceiling.
    *Ref:* CWE-269

13. **Verify that** background jobs, queue consumers, webhooks and CLI/admin scripts enforce the same authorization as the API for the principal on whose behalf they act (no confused deputy).
    *Look for:* job payloads carrying `userId` + arbitrary `resourceId` processed with service privileges; Celery/Sidekiq/BullMQ/Hangfire handlers with no policy call.
    *Ref:* CWE-441, CWE-862

14. **Verify that** components meant to be read-only (reporting, analytics, replicas, MCP/agent tools) are opened read-only at the driver or database level, not by convention.
    *Look for:* DB connections without `readonly: true|mode=ro|?mode=ro|default_transaction_read_only|ApplicationIntent=ReadOnly`; a "read" tool that receives a connection with write grants.
    *Ref:* CWE-732, CWE-250

15. **Verify that** database-level controls claimed by the design (row-level security, tenant schemas, views) are actually enabled and the app connects with a role that cannot bypass them.
    *Look for:* RLS policies defined but `ALTER TABLE ... ENABLE ROW LEVEL SECURITY` missing; app connecting as table owner or superuser (`BYPASSRLS`).
    *Ref:* CWE-284

16. **Verify that** authorization fails closed when the policy engine errors, the user record is missing, or a permission lookup returns null.
    *Look for:* `catch.*return true|except.*:\s*return True|permissions \|\| \[\"\*\"\]|role ?? 'admin'`.
    *Ref:* CWE-636

## Not a finding here
- Objects that are public by design (published posts, public profiles) read without an ownership check.
- Unguessable IDs (UUIDv4) used *as well as* an ownership check; unguessable IDs *instead of* a check are still a finding, rated lower.
- Single-user, local-only tools where every caller is the owner, if the threat model confirms there is one principal; still report missing auth on network listeners under D01.
- Admin scripts that run only from an operator shell with the operator's own DB credentials.
- Internal fields returned only to the owning user (their own email) or to admins by design.
- Frontend role checks that mirror a server-side check already present.
- Test-only routes compiled out of production builds (verify the build flag).

## Severity anchors
- **Critical:** any authenticated (or anonymous) user reads or writes all tenants' data or performs admin functions (missing function-level check on `/admin`, tenant filter missing on bulk endpoint, role set via mass assignment), I4/E3.
- **High:** a low-privilege user reads or modifies another user's objects (IDOR on a main resource, export endpoint without owner filter, role from `X-User-Role` header), I3/E3.
- **Medium:** cross-user access that needs a leaked or guessed unguessable ID, a specific configuration, or a second account in the same tenant; property-level leak of non-sensitive internal fields; worker acting with service privileges on user input, I3/E2.
- **Low:** path normalisation quirks with no reachable protected resource; read-only component opened read-write but with no write path reachable from untrusted input.
- **Info:** missing audit trail on privilege changes with an otherwise correct check; policy layer not centralised but every handler verified.
