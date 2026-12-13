# ASTTA deployment and operations runbook

## Release targets and settings

Use separate Neon branches for Preview and Production. Treat the existing local
development connection as a separate target. Verify the selected Vercel scope,
project, Neon branch, and environment before changing any credentials or database
state. Save the deployment IDs, URLs, commit SHA, branch names, and verification
results in the release record. Store credentials only in the secret manager or
an ignored local environment file.

| Vercel project | Root | Framework | Build |
| --- | --- | --- | --- |
| `astta-api` | Repository root | FastAPI, Python 3.12 | Vercel detects `api/index.py`. Runtime dependencies are pinned in `requirements.txt`. |
| `astta-dashboard` | `frontend/` | Next.js, Node.js 22 | `npm ci` and `npm run build` |

New Vercel projects use Fluid compute. Keep the Python package within the standard
500 MB uncompressed limit and use the configured 60-second invocation duration.
The 25-second agent budget leaves time for the API and network. For the current
Singapore Neon project, deploy the API with `--regions sin1` in both
environments. The default Virginia region exceeded the preview readiness
timeout. Preview deployments can use Vercel Authentication with Standard Protection. Where
required, use a project-specific automation bypass from secret storage.
[Vercel FastAPI](https://vercel.com/docs/frameworks/backend/fastapi) · [Function limits](https://vercel.com/docs/functions/limitations) · [Deployment protection](https://vercel.com/docs/deployment-protection)

The registered Production aliases are `https://astta-api.vercel.app` and
`https://astta-dashboard.vercel.app`. Treat an assigned alias as a release
candidate until it serves a deployment that has passed the smoke test.

Set these values independently for Preview and Production.

| Project | Variables |
| --- | --- |
| API | Pooled `DATABASE_URL`, `DATABASE_REQUIRED=true`, unique `API_KEYS`, `LLM_PROVIDERS=mock`, `EMBEDDING_PROVIDER=fake`, `DEMO_MODE=true`, `DEMO_RATE_LIMIT=5`, `DEMO_GLOBAL_RATE_LIMIT=40`, `DEMO_TOKEN_BUDGET=4000`, and `LOG_LEVEL=INFO` |
| Dashboard | `ASTTA_API_URL` as the matching API origin, the corresponding `DASHBOARD_API_KEY`, and a separate randomly generated `DASHBOARD_PASSWORD` of at least 24 characters |
| Dashboard Preview only | `ASTTA_PREVIEW_API_BYPASS` if the API preview uses Vercel Deployment Protection |
| Release operator | Direct `DATABASE_URL_DIRECT` and pooled `DATABASE_URL` for the confirmed target, stored outside tracked files |

Public demo traffic uses only bundled alerts. Demo execution uses MockLLM,
fake embeddings, no telemetry export, and the lower of the agent budget and
the demo token budget. The API applies both client and shared quotas. The
dashboard relay uses the backend-observed peer for its client quota, which can
group users behind a coordinator or egress IP. Private traffic requires a
separate dashboard password, and the dashboard attaches the backend key only
on the server to its configured origin. Leave the CORS allowlist empty for the
same-origin dashboard relay.

## Database migration and ATT&CK seed

Use the pooled connection at runtime and the direct endpoint for schema changes
and seed writes. Keep `sslmode=require` and preserve any connection options
provided by Neon. Apply the release in Preview before repeating the process in
Production. Prefer isolated branches that contain no copied incident data.
[Neon pooling](https://neon.com/docs/connect/connection-pooling) · [Neon branching](https://neon.com/docs/introduction/branching) · [pgvector](https://neon.com/docs/extensions/pgvector)

From `backend/`, inject the approved connection pairs through the environment
without printing them. Use a scoped shell where `DATABASE_URL` equals the
approved direct URL for the seed step, then close that shell or restore the
pooled value before starting the API.

```console
uv run --locked alembic upgrade head
uv run --locked python -m scripts.check_db
uv run --locked python -m scripts.seed_mitre --offline
```

Verify the `vector` extension, Alembic head, and visible application tables.
Confirm the seed completed against the intended branch. `--offline` seeds the
bundled fixture with the fake embedding space. For an approved full catalog
reseed, select the matching ATT&CK revision and embedding space, supply the
reviewed STIX bundle with `--stix-file`, and confirm the resulting count before
switching runtime configuration. The production mock continues to use its
bundled tool fixture. The database seed is available to configured database-backed retrieval.

## Deploy and roll back

1. Verify green CI and confirm the exact commit. Deploy a clean checkout or
   tracked-only archive to each confirmed Preview project. Keep the branch
   settings and the frontend API origin paired. Vercel can classify a new
   project’s first deploy as Production. For a new project, bootstrap with
   `vercel deploy --prod --skip-domain`, then deploy Preview explicitly with
   `vercel deploy --target preview`. Leave the staged bootstrap unpromoted.
2. Run the small smoke test against both Preview origins. Keep preview bypass
   credentials in the process environment and send them only to their own origin.
3. Apply the validated migration and seed on the confirmed Production branch.
   Stage Production builds with `vercel deploy --prod --skip-domain` so they use
   Production variables without replacing the public aliases. Verify the API,
   promote it with `vercel promote`, and verify the staged dashboard against the
   promoted API. Promote the dashboard and repeat the smoke test against both
   public aliases.
4. If smoke fails after promotion, restore prior known-good deployments using
   `vercel rollback`. Verify the restored dashboard points to the matching API
   and smoke both. A first deployment has no earlier deployment to restore.
   Application rollback does not reverse database migrations. Restore data or
   reverse migrations only with a reviewed database recovery plan.

[Vercel deploy](https://vercel.com/docs/cli/deploy) · [Promotion](https://vercel.com/docs/deployments/promoting-a-deployment) · [Instant rollback](https://vercel.com/docs/instant-rollback)

With the verified API and dashboard origins in `ASTTA_SMOKE_API_ORIGIN` and
`ASTTA_SMOKE_DASHBOARD_ORIGIN`, run the release smoke test from `frontend/`.
Optional `ASTTA_SMOKE_API_BYPASS` and `ASTTA_SMOKE_WEB_BYPASS` are scoped to
their respective origins.

```console
npx playwright install chromium
node scripts/smoke.mjs
```

## Signals and troubleshooting

| Signal | First checks |
| --- | --- |
| Health fails | Vercel deployment status, build logs, host routing, and required runtime env |
| Readiness returns 503 | Check the pooled URL, TLS settings, Neon compute state, and rate-limit migration against the selected branch |
| Public demo returns 429 | Observe `Retry-After` and compare client and shared quotas before adjusting either |
| Stream ends without a report | Check API and dashboard invocation durations, response streaming, and correlated trace events |
| Operator gets 401 or 503 | Verify the dashboard password and currently accepted backend key in the same environment |
| Rising failures, fallback, or trace writes | Check process-local metrics and correlated `trace_id` logs before changing provider settings |

## Rotate credentials and clear caches

For API key rotation, add the new key alongside the old one in `API_KEYS`, deploy
the API, point the dashboard at the new key, then redeploy and verify both.
Remove the old key from the API and redeploy after clients have switched. Rotate
dashboard passwords independently and reauthenticate dashboard tabs. For Neon,
stage the new credential on the correct branch, update the matching pooled
runtime and direct maintenance connections, verify readiness, and revoke the
old credential according to the database change plan.

Prefer TTL expiry for routine cache maintenance. For approved invalidation,
check the target and affected row counts first, then delete only the affected
rows from `semantic_cache` or `tool_cache` in a reviewed transaction. Scope
filters to the affected namespace or expiry as appropriate. For example, inspect
expired rows before authorizing a cleanup:

```sql
SELECT count(*) FROM semantic_cache WHERE expires_at < now();
SELECT count(*) FROM tool_cache WHERE expires_at < now();
```

Use those same predicates for an approved delete. Keep traces for evaluation
and incident review.

## Security and capacity verification

CI audits the locked Python and Node dependency sets and scans Git history
with redacted output. Release checks cover advisory output, defanged indicators,
untrusted log framing, passive reputation endpoints, request bounds, allowed
origins, response headers, and authorization. Check the latest CI results
before release.

Run the isolated loopback fixture from `backend/` with
`uv run --locked python -m scripts.release_fixture`. From the repository root,
run `k6 run --quiet scripts/load_k6.js`. It primes one cache entry, measures
12 cache hits and 12 distinct misses at four concurrent virtual users, then
probes the demo quota with four requests. Restart the fixture before repeating
it. The release smoke test uses a separate, small browser workflow.

### Measured local results

Measured with k6 2.4.0 against the Windows loopback fixture and MockLLM.
24 measured requests at four virtual users produced no errors. The PRD p95
limits were met in this run.

| Report cache | Requests | p50 | p95 |
| --- | ---: | ---: | ---: |
| Hit | 12 | 10.02 ms | 498.07 ms |
| Miss | 12 | 2,666.85 ms | 3,032.83 ms |

The demo admitted three requests and returned 429 with a positive Retry-After
on the fourth. The local hit p95 was close to the 500 ms target. Network,
serverless cold starts, and Neon latency are outside this measurement.


### First verified release

On December 13, 2026, application commit `a765c82` was deployed to separate
Vercel environments in `animawatch786-6796`. The API runs in Singapore near
Neon. Both branches passed Alembic upgrade and database readiness checks,
including pgvector, and each was seeded with 40 offline ATT&CK techniques.

| Environment | Dashboard | API | Neon branch |
| --- | --- | --- | --- |
| Preview | [Protected dashboard](https://astta-dashboard-4t13xubs2-animawatch786-6796.vercel.app) | [Protected API](https://astta-nb5anvawm-animawatch786-6796.vercel.app) | `astta-preview` |
| Production | [Public dashboard](https://astta-dashboard.vercel.app) | [Public API](https://astta-api.vercel.app) | `production` |

The release smoke test passed in Preview, against the staged Production
Dashboard, and against both Production aliases after promotion. It verified
health, readiness, the bundled SSH sample stream, report, demo trace, and
anonymous denial for private traces and metrics. An uncached Production
phishing sample used 567 mock tokens against a 4,000-token demo budget.
Production verification was a smoke test. The performance and rate-limit
measurements above were collected locally.
