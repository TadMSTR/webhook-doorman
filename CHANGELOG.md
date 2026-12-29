# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).


## [Unreleased]

## [0.8.0] — 2026-12-29

A Gitea parser and a NATS key-value sink, so Gitea's commit statuses and branch pushes can be
kept in a JetStream KV bucket that a dashboard reads without a Gitea token. Configs load
unchanged, and the database schema is unchanged.

### Added
- **`gitea` parser** for the `status` and `push` events. `status` exposes `repo`, `sha`,
  `state`, `context`, `target_url`, `description`, `status_id`, `updated_at` and `sender`.
  `push` exposes `repo`, `ref`, `branch` (empty for a tag), `after`, `before` and `pusher`. Any
  other Gitea event gets `repo` and a summary. The event name comes from `X-Gitea-Event-Type`,
  then `X-Gitea-Event`, never the body. Every text field is marked untrusted, and a field of the
  wrong type is dropped rather than coerced. Gitea's `X-Gitea-Signature` is the existing
  `hmac_sha256` strategy with `encoding: hex`, so no new strategy was needed.
- **`nats_kv` sink.** One key per event in an existing JetStream KV bucket. `key_template` is
  rendered and then validated: only `-/_=.a-zA-Z0-9`, no empty token, at most 1024 bytes, not
  `_kv…`. A bad key is refused into the DLQ, never rewritten. The value is JSON built from
  `value_fields`; there is no value template. An optional `monotonic_field` skips a put that is
  not newer than the stored value, as one compare-and-set on the key's revision, so a retried
  old status cannot overwrite a newer one. The sink **never creates the bucket**: a missing one
  retries, then dead-letters. Credentials come from `user_env` and `password_env`. There is no
  anonymous mode, so an unset one disables the sink. A server URL carrying credentials (any
  `@`) is refused: at load for `servers`, at the first delivery for `servers_env`, which
  `--check` cannot see. Only `nats://` and `tls://` are accepted; `nats://` is for a server on
  doorman's container network only. A permissions violation is permanent, and on the shared
  connection it is charged to the delivery whose key it names; one that names no key is
  connection-wide, and keys that differ only in case share one (docs/configuration.md). The README lists the NATS
  permissions the sink needs, traced against a real server. Validation does not make keys
  unique: a `.` inside a field can make two events render one key (docs/configuration.md).
- **`nats` extra** (`pip install 'webhook-doorman[nats]'`, nats-py 2.17+). A config with a
  `nats_kv` sink and no extra fails at load. The image includes it.
- **`webhook_doorman_sink_stale_total{sink}`**: monotonic skips. Non-zero means deliveries
  arrive out of order.
- `DeliveryOutcome.note`, logged on `delivery_ok`. A sink uses it to say why a successful
  delivery did less than a plain send (`stale: kept rev 4`).

### Changed
- `Engine.stop()` calls `aclose()` on any sink that has one, so a sink holding its own
  connection releases it at shutdown. A sink whose close raises is logged and skipped.
- `build_sink` takes the delivery timeout, for sinks that open their own connection.
- CI runs the `nats_kv` integration tests against a pinned, checksum-verified `nats-server`
  (v2.12.6) and fails if the binary is missing. The image verification asserts that `nats`
  imports.

### Security
- **opentelemetry 1.45.1 → 1.45.2** in `uv.lock` (the API, SDK and the 0.66b2 instrumentation
  that moves with them), for CVE-2026-126360 in `opentelemetry-api`. It is the `[otel]` extra, so
  the image ships it. A patch bump only. The 1.46 line stays with Dependabot.
  `opentelemetry-api>=1.45.2` is now a declared dependency as well, so a pip install into an
  environment that already holds 1.45.1 upgrades it rather than keeping it. FastAPI already
  pulls `opentelemetry-api` into every install, so this adds no package.
- **Base image refreshed:** `python:3.14-slim` is re-pinned to the current digest, which carries
  Debian 13's updates for openssl, zlib, zstd and shadow (`login`/`passwd`). The old digest
  failed the image's Trivy gate with nine HIGH findings, all fixed upstream.
- **filelock 4.2.4 → 4.3.0** (dev only, through `pip-audit[filecache]`), for the advisories the
  dev-dependency audit reports against 4.2.4. Not in the image.

### Fixed
- `tests/test_tracing.py` reset the logs provider through `opentelemetry._logs._internal`, which
  opentelemetry 1.46 removed: the API moved to `opentelemetry.logs`. The test job installs from
  the declared ranges, so it picked up 1.46 and failed. It now imports from either layout.

## [0.7.1] — 2026-11-06

A content-safety fix for Apprise's Markdown mode, a filter fix, and publish-pipeline
hardening. **Upgrading is recommended** if any source routes to an Apprise sink with
`body_format: markdown`. Configs load unchanged, and the database schema is unchanged.

### Security
- **Apprise `body_format: markdown` no longer passes link syntax through.** Escaping the angle
  brackets stopped raw HTML but not Markdown links: apprise-api's Python-Markdown does not
  sanitise link URLs, so link and image syntax in an interpolated value rendered as a live
  link or image on any target that renders the HTML. Interpolated values now also get a
  backslash escape on `\`, `[` and `]`, which
  stops every inline, reference and image link form. The text still reads the same, through the
  converter and in a native Markdown renderer. A value that the template itself places inside a
  link target (`[details]({{ url }})`) cannot be made safe by escaping. The docs now say so.
- **CI tools are pinned and hash-checked.** `pip install pip-audit` / `pip install build`
  resolved whatever PyPI served, including in the publish job that holds `packages: write`.
  Both now come from a new `ci-tools` dependency group in `uv.lock`, installed with
  `pip install --require-hashes --no-deps` (`.github/ci/install-ci-tools.sh`).
- **Publishing is gated on CI.** `publish.yml` calls `ci.yml` (tests, lint, lock check,
  dependency audit, mutation gate) and the image job `needs` it, so a tag on a commit whose CI
  fails no longer publishes.

### Fixed
- **A filter can match a JSON `null`.** `deny: {x: ["null"]}` never refused `x: null`, and
  `require: {x: ["null"]}` always refused it, because a null and a missing path both resolved
  to "absent". A missing path still fails `require` and passes `deny`. A null at the path is
  now the value `"null"`, as it already was inside a list. Configs that do not name `"null"`
  behave as before.
- **The GitHub release job no longer overwrites existing release notes**, and its pull command
  names the real image tag. Images are tagged `0.7.1`, not `v0.7.1`, so every release since
  the job was added printed a `docker pull` that failed. The job now creates a release only if
  none exists (and fails closed if it cannot tell), and creates it as a draft, so a mistaken
  tag push cannot publish one.
- **Base image digest bumped** (`python:3.14-slim`) for a fixable HIGH in the OS layer's `apt`
  (3.0.3 → 3.0.4), which the image gate's Trivy scan now reports.

## [0.7.0] — 2026-10-27

Per-sink filters, a full review of the codebase, and an image with no pip. **Upgrading is
recommended**: this release fixes security issues in the verification, admin, replay and
content-safety paths (below). Every existing config loads unchanged. Three behaviours do change
and are worth checking before you deploy: a source listing the same sink twice, or with a
`{`/`}` in its `path`, is now a startup error; and `/docs` and `/openapi.json` are gone. The
database migrates to schema v3 on first start (one column and one small table, in a
transaction); back up `/data` first if you want a way back to 0.6.0.

### Added
- **Per-sink filters.** A source's `sinks:` entry may be `{name, filter}` as well as a name. The
  filter has the same `event_types` / `require` / `deny` gates as a source filter, applied after
  it, and decides only whether that sink gets a delivery. One Vikunja webhook can now send a chat
  room tasks created and completed, and a phone only new high/urgent ones. See
  `docs/configuration.md` and `examples/vikunja-chat-and-push.yml`. An event every route refuses
  is stored as `filtered` (reason `sink`). Refusals are logged as `delivery_filtered` and counted in
  `webhook_doorman_deliveries_filtered_total{source,sink,reason}`. Replay and release apply the
  routes again.
- `webhook_doorman_delivery_attempts_total{outcome="error"}`: the engine failing around an attempt
  (a store write that raised). The delivery is handed back to `pending` instead of being stranded.
- CI gates: a Trivy scan of the built image (HIGH/CRITICAL with a fix, no ignore file); a
  pip-absent check; gitleaks over full history with a prover that it can fail; a mutation gate on
  `verification.py`, `secrets.py` and `filtering.py`; and a test-suite guard that fails any test
  touching the network.

### Security
- Every credential comparison (webhook verification, admin token, `/metrics` token) is one
  constant-time comparison over UTF-8 bytes. A non-ASCII credential is an ordinary 401, counted
  and logged, never a 500.
- `POST /admin/replay` refuses events the detector dropped or quarantined, or the source filter
  refused (`not_replayable`). Quarantined events leave through `/admin/release` only.
- `/admin/release` is atomic: concurrent releases of one event queue one set of deliveries.
- Fence-tag stripping catches every spelling of the tag, including ones that form when another
  is removed, and stays linear on adversarial input. The detector's `fence_forgery` rule matches
  the tag's opening in every spelling, so its version is now `2`: stored verdicts say which rule
  set scored them.
- On an agent-readable sink, `summary` and `payload` are always fenced, whatever the parser
  declared or the source's trust was when the event was stored.
- The detector reads structured fields as their text, sanitised, rather than their Python repr.
- Secrets are redacted in their JSON-escaped spellings, and again in the decoded `payload` at
  delivery.
- A blank admin or metrics token never enables anything, whatever `min_token_length` says.
- Matrix messages carry an empty `m.mentions`, so event text cannot ping a room.
- No `/docs`, `/redoc` or `/openapi.json`. They listed every ingest path, unauthenticated.
- The runtime image ships no pip, in the venv or the base image.
- Locked dependencies refreshed past two published advisories: certifi 2026.7.22 → 2026.10.23
  (PYSEC-2026-4320) and the OpenTelemetry family 1.45.0 → 1.45.1 / 0.66b0 → 0.66b1
  (CVE-2026-114603). Dev-only: filelock 3.32.5 → 4.2.4 (CVE-2026-112907, CVE-2026-112913,
  CVE-2026-112940) and msgpack 1.2.2 → 1.2.4 (CVE-2026-114613).

### Fixed
- An event whose deliveries were not queued (a failure between storing it and queueing them) is
  resumed when the producer redelivers it, instead of being answered as a duplicate and lost.
  Only events that were meant to reach sinks are resumed, to the sinks recorded when they were
  stored.
- A delivery is never left `in_flight` with no log line after a store error. The error is
  logged, counted, and counts as an attempt, so a failure that repeats reaches the DLQ.
- A detector verdict never downgrades a withheld event.
- Matrix transaction ids include a per-database id, so a re-created database cannot reuse one.
- DLQ entries and failed attempts record the destination's status code and latency, not null
  and 0.
- ntfy titles are folded onto one line, and a request httpx refuses to send is dead-lettered at
  once instead of retried. A multi-line title used to fail every attempt.
- Matrix retries reuse the delivery's transaction id, so the homeserver collapses a retry of a
  send that did succeed.
- A body Python cannot decode (an integer over the conversion limit, deep nesting) and a parser
  meeting a field of an unexpected type are stored as unparseable events (200), not 500s.
- Tracing exports to the endpoint `configure()` chose; `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` still
  wins.

### Changed
- Config: a sink listed twice in one source, and a source `path` containing `{` or `}`, are
  startup errors.
- fastapi 0.142.2 → 0.143.2, pydantic 2.13.5 → 2.14.1, pydantic-settings 2.15.0 → 2.16.0,
  ruff 0.16.10 → 0.17.0. fastapi 0.143.0 makes its own OpenTelemetry exporter setup opt-in, which
  this router already turned off. fastapi 0.143 also makes `opentelemetry-api` a dependency of
  every install, and opentelemetry-exporter-otlp-proto-http 1.45.1 adds `requests` (and
  `charset_normalizer`) to the image.
- Actions: checkout 7.0.1 and setup-python 7.0.0 (Node 24), codeql-action 4.38.3,
  upload-artifact 7.0.2, scorecard-action 2.5.0, login-action 4.7.0, setup-uv 10.3.2. No checkout
  persists credentials.
- Docs: the coverage floor is 95%; what protects `/admin/` is the token; the 32-character token
  minimum is the default of `min_token_length`; README's quickstart image tag was 0.1.1.

## [0.6.0] — 2026-10-07

Python 3.14 image, and a fix for FastAPI 0.142 exporting telemetry on its own. Minor rather
than patch because the image's interpreter changes (3.13 → 3.14). **Redeploying clears the
8 fixable OS HIGH/CRITICAL findings in the 0.5.1 image** (vikunja#1033), including a CRITICAL
in perl-base.

### Fixed
- **FastAPI 0.142 no longer gets to export telemetry on its own.** 0.142 added native
  OpenTelemetry. On lifespan startup it reads `OTEL_EXPORTER_OTLP_ENDPOINT`, which is the variable
  this router already uses as its tracing switch, and attaches its own OTLP exporter to the
  installed TracerProvider without deduplicating. With tracing on, that doubled every exported
  span (span processors 1 → 2). It also installed SDK meter and logger providers and started a
  metrics stream to the collector that nothing here configured. `create_app` now passes
  `telemetry={"auto_configure": False}`. Before 0.142 that keyword lands in `app.extra` and is
  inert, so the declared range is unchanged. A regression test asserts the provider still has
  exactly one processor after lifespan startup, and that no SDK meter or logger provider appears.
  Without the fix, the test fails on that assertion.

### Added
- **CI: `Image Python is in the test matrix`.** Fails when any `FROM python:X.Y` in the
  Dockerfile has no matching matrix entry, so a base-image bump cannot land without a test leg
  for it (vikunja#729). Both lists have a non-empty floor, so an unparsed file fails instead of
  agreeing vacuously.

### Changed
- **Image base: `python:3.13-slim` → `python:3.14-slim`**, digest-pinned to today's multi-arch
  index (`sha256:f85c5697…`) in both stages. Supersedes Dependabot #7, whose digest dated from
  2026-09-07. The move also clears every OS-level finding in the published 0.5.1 image: Trivy
  (`HIGH,CRITICAL --ignore-unfixed`) reports 8 fixable OS packages there (perl-base CRITICAL,
  openssl/libssl3t64, libsqlite3-0, gzip, libpcre2-8-0) and none on the new base.
- **CI matrix gains 3.14**, so the interpreter the image ships is one the suite runs on.
  669 tests pass on 3.14.8.
- **fastapi 0.141.1 → 0.142.2** in `uv.lock`, which supersedes Dependabot #31. It brings
  `opentelemetry-api` in as a base dependency of fastapi. That's the API only, with no SDK or
  exporter. 0.142.1 and 0.142.2 are bug fixes (router endpoint wrapping, and startup when
  auto-configuration fails).

### Known
- pip's vendored bundle still carries msgpack 1.1.2, setuptools 70.3.0 and urllib3 2.7.0
  (pip 26.2.1, the current release), in both the base image's pip and the venv's. They are
  identical on 3.13 and 3.14, so this change neither adds nor removes them. The image's own
  urllib3 is 2.8.0. This repo has no Trivy gate, which is why the OS findings above shipped.

## [0.5.1] — 2026-10-06

Dependency release. No application code changed.

### Changed
- **OpenTelemetry 1.44.0 → 1.45.0** (instrumentation 0.65b0 → 0.66b0), the whole family in
  one group PR (#34). Two new transitive packages arrive with it:
  `opentelemetry-exporter-otlp-common` and `opentelemetry-exporter-http-transport` 0.66b0.
- **CI actions:** docker/build-push-action 7.3.0 → 7.4.0, docker/setup-buildx-action
  4.3.0 → 4.4.1, docker/setup-qemu-action 4.3.0 → 4.4.0, astral-sh/setup-uv 10.0.1 → 10.2.0.
  ruff 0.16.6 → 0.16.10 (dev only).
- **Dependabot `uv`: `opentelemetry` and `dev-tools` groups.** Every per-package OTel PR
  already moved the whole family in `uv.lock`, so they were one change filed several times.
  `dev-dependencies` never caught the tools because `dev` is an optional-dependencies extra,
  not a `[dependency-groups]` table, so ruff arrived on its own. Both groups sit above
  `dev-dependencies`, since a dependency joins the first group it matches (vikunja#1031).
- **Dependabot `github-actions`: explicit `open-pull-requests-limit: 13` and a narrow
  `github/codeql-action*` group on both update channels.** The ecosystem sat at the default
  cap of 5, where Dependabot stops raising further bumps without saying so. codeql-action's
  `init` / `analyze` / `upload-sarif` were being bumped as separate PRs, splitting a set that
  must move together (CodeQL aborts `neutral`, not `failure`). The group is repeated with
  `applies-to: security-updates` because a group without `applies-to` covers version updates
  only. Supersedes Dependabot PRs #19, #21 and #22.
- **codeql-action v4.37.9 → v4.38.2**, all three subpaths on one SHA in one commit.

### Security
- **urllib3 2.7.0 → 2.8.0 in `uv.lock`** (PYSEC-2026-4175/4176/4177). Transitive, so no
  Dependabot PR touched it. It failed both `Dependency audit` and `Image build and
  verification`, which audits the built image's site-packages (vikunja#1031).

## [0.5.0] — 2026-09-07

Supply-chain release. **No behavioural change to the service** — an existing 0.4.0 config runs
identically. What changed is what the project can prove about the image it publishes.

### The dependency tree that ships is now pinned and audited

`Dockerfile` ran `pip install '.[otel]'`: a fresh resolve at image-build time. The CI audit job
separately extracted the declared version *ranges* and ran `pip-audit -r` on them, which
re-resolves again. Those were two different resolutions at two different moments, and neither
was the tree in the published image — so the multi-arch image on GHCR had a dependency set that
nothing had audited.

- `uv.lock` is committed and is the source of truth. The image installs from it with
  `--require-hashes --no-deps`, so the build resolves nothing.
- The audit reads the lock through an exported PEP 751 `pylock.toml` with `pip-audit --locked`,
  which also resolves nothing. `-r` is not an alternative: it runs a pip dry-run resolution even
  with `--no-deps`.
- Split into **runtime** and **dev** gates. Dev dependencies were previously unaudited entirely.
- Declared ranges are bounded (`>=x,<next-major`) rather than bare floors.
- Dependabot maintains the lock, on the `uv` ecosystem — `pip` would update `pyproject.toml`
  and leave `uv.lock` frozen.

No vulnerabilities were found in the 0.4.0 image while making this change; the gap was that
nothing was looking.

### The published image is verified before it is pushed

`publish.yml` built and pushed in a single step, so nothing tested the artefact until after it
was public. It now builds amd64, verifies it, then pushes multi-arch. The arm64 leg is built
from the same Dockerfile and lock but is not itself smoke-tested — noted in the workflow rather
than left to assumption.

CI and the publish path now run the *same* script, `.github/ci/verify-image.sh`, so a gate
cannot apply to one path and silently not the other.

### CI asserts the service contract, not liveness

The image job checked contents, runtime uid and `--version`. It never asserted what the service
does. It now asserts, against the running container: an unsigned request is refused, a wrongly
signed request is refused, and **a correctly signed request is accepted**. The accept case is
the load-bearing one — without it a build whose verification rejected everything would pass
identically to one that works.

### Also

- Build provenance attestation on the published image.
- Both `python:3.13-slim` base stages pinned by digest as well as tag, matching the uv build
  stage. A floating tag can be repointed at new content with nothing in git recording it, and
  Dependabot's tag-only tracking does not see that. The rebuilt image is byte-identical, so
  the pin records what was already being pulled rather than changing it.
- CodeQL (`python` and `actions`), OSSF Scorecard, `CODEOWNERS`, `dependabot.yml`.
- `packages: write` moved from workflow level to the single job that pushes.
- Coverage floor 80 → 95, with the measured figure (96.95%, 669 tests) and date recorded beside
  it; the flat 80 permitted a silent seventeen-point regression.
- `webhook-doorman --check` runs over every shipped example in CI, through the installed wheel.
- `docs/` is now a navigable set with an `index.md`; the configuration reference and the
  security model moved out of a 451-line README into `docs/configuration.md` and
  `docs/security.md`.

## [0.4.0] — 2026-08-30

A content-safety layer for destinations that feed an LLM agent, and the schema migration path
this project never had.

Everything in the safety layer is **opt-in**. `agent_readable` defaults false, `detector.backend`
defaults `none`, `filter` is empty, and `trust` defaults to `untrusted` — which is safe to
default precisely because it does nothing until a sink opts in. An existing 0.3.0 config renders
byte-identically on 0.4.0.

### Migration

**This release contains the first schema migration in the project's history, and it is applied
automatically on first start.** Read this section before upgrading.

`SqliteStore.connect()` had no migration path. It ran `CREATE TABLE IF NOT EXISTS` and then wrote
`PRAGMA user_version` without ever reading it — so on an existing database a new column was never
created *and* the version was bumped anyway. Any database written by 0.1.0 through 0.3.0 reports
a version it does not necessarily have.

0.4.0 replaces that with a real migrator:

- The version is **read** first, and a database with an `events` table but a zero `user_version`
  is treated as version 1 rather than as fresh. Structure decides, because the version field
  written by earlier releases cannot be trusted.
- Each migration runs in its own transaction with the `user_version` write inside it. SQLite
  journals the pragma with the DDL, so a crash mid-upgrade rolls both back and the next start
  re-runs that step cleanly.
- **A database whose version is newer than the running build now refuses to open**, raising
  `StoreError`. Rolling back from 0.4.0 to 0.3.0 will therefore fail to start rather than writing
  0.3.0 statements to a 0.4.0 file. That is deliberate: a downgrade that writes is silent
  corruption. Restore a backup taken before the upgrade, or stay on 0.4.0.

Three nullable/defaulted columns are added to `events`. Existing rows are preserved and read
back with sane defaults; no data is rewritten. **Take a copy of your database file before
upgrading**, as you would for any first-of-its-kind migration.

### Added

- **Structural event filtering.** `filter.event_types` allowlists against the parser's
  `event_type`; `filter.require` and `filter.deny` match dotted paths into the *decoded payload*,
  so they work under `parser: generic` too. A path that does not resolve **fails** a `require`
  and **passes** a `deny` — the asymmetry is what makes both usable. `deny` is evaluated first.
  A filtered event is stored with status `filtered` and zero deliveries, and answered **200**:
  a non-2xx makes a well-behaved producer retry harder over a decision that will not change.
- **`filter.max_field_bytes`**, a per-string-field byte cap on the stored summary and parser
  context, cut on a UTF-8 character boundary. Deliberately not applied to `payload`, which is
  re-derived from the stored body on every read.
- **Source `trust` and sink `agent_readable`.** Together they fence attacker-authored fields in
  rendered output as `<untrusted source="..." field="...">`. Structural fields — `source`,
  `event_type`, `delivery_id`, `event_id`, and parser-derived values like `repo` — stay outside
  the fence. Forged fence tags in content — opening or closing, with or without attributes — are
  removed before wrapping, and `detect.py`'s `fence_forgery` rule scores the same shape so an
  attempt is still recorded after it has been neutralised.
- **`{{ event_id }}`** in the template context, as a stable idempotency key for a downstream
  agent.
- **Unicode sanitization** on any `untrusted` source, regardless of destination: the tag block
  `U+E0000-U+E007F`, bidi overrides, zero-width characters, and C0/C1 controls other than tab,
  newline and return are removed, and the text is NFKC-normalised.
- **A pluggable detector interface** with a dependency-free heuristic backend. `score()` returns
  `None` for "could not evaluate", which is surfaced as `verdict="unavailable"` and **never**
  conflated with `clean`. `on_error` has no `drop` member — discarding an event because the
  detector failed is not something the config language can express.
- **`GET /admin/held`** and **`POST /admin/release/{event_id}`**, behind the existing admin
  bearer token. `/admin/held` returns failure metadata only, on the same rule as `/admin/dlq`.
  Releasing an already-released event is a no-op, not a second enqueue.
- **`/health` gains a `detector` block** (`configured`, `backend`, `available`, `last_error`). A
  degraded detector stays **200** — a router whose detector is down still routes, and the
  documented 503 conditions are unchanged.
- **Five new metric series**, all with bounded label cardinality:
  `webhook_doorman_events_filtered_total{source,reason}`,
  `webhook_doorman_content_sanitized_total{source,class}`,
  `webhook_doorman_detection_total{source,verdict}`,
  `webhook_doorman_detection_latency_seconds{backend}`,
  `webhook_doorman_events_quarantined_total{source,rule}`, and the
  `webhook_doorman_held_events` **gauge**. Nothing producer-controlled is ever a label — a
  detector reports rule *names*, never matched text.
- **`examples/github-to-agent.yml`**, a worked agent-facing configuration.

### Changed

- `EventStatus` gains `filtered`, `quarantined` and `dropped`. `quarantined` is releasable;
  `dropped` deliberately is not, which is the whole difference between them.
- `Store` gains `record_detection`, `release_event` and `list_held`. `store.stats()` gains
  `events_quarantined`.
- `Metrics.observe()` generalises the histogram machinery to more than one family.
  `Metrics.initialise()` gains optional `untrusted_sources` and `detector_enabled` arguments, so
  series are only created where they can be non-zero.
- `Engine.replay` and the new `Engine.release` share sink resolution, so they cannot disagree
  after a config change.

### Fixed

- **`SqliteStore` applies schema migrations.** See the Migration section above.
  `SCHEMA_VERSION` is now derived from the migration table rather than declared beside it, so
  the two cannot drift — which was the defect the migrator was added to fix.
- `store/base.py` documented a migration contract that nothing implemented, for three releases.
  The docstring and the implementation now agree.

### Security

- No new runtime dependencies. The image is unchanged in size.
- `SECURITY.md` gains a section stating the boundary plainly: the detector is defence in depth
  and is evadable, and a detector miss is expected rather than a vulnerability. The fence being
  escapable *is* a vulnerability, and is now a listed design commitment.

## [0.3.0] — 2026-08-20

Observability. The logging half of this project was always good — structured JSON, stable event
names — but there was no numeric telemetry at all, and the dead-letter queue was write-only: the
repo shipped a replay endpoint with no way to discover what to replay.

**Read the Changed section before upgrading.** A 3xx response is no longer counted as a
successful delivery, which is a behaviour change for every sink.

### Added

- **`GET /admin/dlq`.** Lists dead-lettered deliveries, newest first, behind the same bearer
  token as replay and checked before any database read. This is how you find the `event_id` for
  `POST /admin/replay/{event_id}`. Returns **failure metadata only** — `event_id`, `source`,
  `sink`, `attempt`, `response_code`, `error`, `exhausted_at` — and never the payload; the event
  body stays retrievable only by deliberately replaying it. Keyset pagination on `id` rather
  than `OFFSET`, because the retention sweep deletes rows underneath a paging client and
  `OFFSET` silently skips one for every deletion behind the cursor. `limit` is clamped
  server-side at 100.
- **`GET /metrics`.** Prometheus text exposition, emitted directly — **no `prometheus_client`
  dependency**; the default install stays at nine. Counters for events received, deduplicated,
  verification failures, pre-verification rejections and delivery attempts by outcome; gauges
  for the current events, deliveries-by-status and DLQ counts; `build_info` and
  `process_start_time_seconds`. Every config-derived series is initialised at zero, so "no
  failures yet" is distinguishable from "target not reporting".

  The gauges are point-in-time and deliberately **not** named `_total` — they go down when the
  retention sweep runs, and a counter that goes down is a reset to Prometheus. No label is
  producer-controlled: `event_type` and `response_code` are unbounded and stay in the log line.

  Unauthenticated by default, which is the scrape convention — a mandatory token breaks a stock
  `scrape_config`. It exposes source and sink names and traffic volume, never a payload or a
  secret. Deny it at the reverse proxy alongside `/admin/`, or set `metrics.token_env`.
- **`webhook_doorman_delivery_latency_seconds`**, a histogram with fixed buckets, labelled by
  sink. Observed on **every settled attempt including failures** — a destination that is slow
  *and* failing is the case you most want to see, and a histogram fed only by successes improves
  its own p99 as the destination gets worse. Timeouts and transport errors carry their real
  elapsed time rather than zero.
- **Optional OpenTelemetry**, behind a `[otel]` extra and off unless
  `OTEL_EXPORTER_OTLP_ENDPOINT` is set. One span per ingest and one per delivery attempt,
  correlated by `delivery_id` rather than parented — a retry runs in the background worker
  minutes after its request finished. Spans carry only config-derived and structural attributes;
  no payload content, headers or rendered template output. The published Docker image includes
  the extra, so enabling tracing there is one environment variable.
- **`metrics.token_env`** and **`metrics.min_token_length`** config keys.

### Changed

- **A `3xx` response is now a permanent failure, not a successful delivery.** The engine sets
  `follow_redirects=False` on purpose — a Discord or Slack webhook URL embeds its own credential,
  and following an attacker-influenced `Location` would hand it over — so an un-followed redirect
  delivers nothing. It was being recorded as a success: no retry, no DLQ row, nothing above
  debug. An operator who typed `http://` at an instance redirecting to `https://` had a sink
  reporting every delivery as successful while notifying nobody. The dead-letter reason names the
  `Location` header.

  **If your destination legitimately answers 3xx, it will now dead-letter.** Point the sink at
  the final URL. This is why 0.3.0 is a minor release.
- A source `path` may no longer start with `/metrics`, for the same reason it may not start with
  `/admin`: both are expected to be denied at the reverse proxy, and an ingest path under either
  would be silently blocked by that rule.
- The destination response body carried in a delivery error is truncated to 80 characters,
  down from 200.

### Fixed

- **Delivery error text reached the dead-letter queue unredacted.** Redaction runs at the ingest
  boundary, so it covers what a producer sent — it never covered what a *destination* sent back,
  and `HttpSinkBase._send` puts part of that response body into the error message that
  `mark_exhausted` persists verbatim. A destination echoing a submitted credential into its own
  `400` page wrote that credential into the DLQ, where it survived every backup of the SQLite
  file. Redaction now also runs at the engine boundary, on both store-writing paths and on the
  log line. Fixed **before** `GET /admin/dlq` shipped, so the column was never exposed over HTTP
  unredacted.
- **Sink credentials would have been exported on trace spans.** Enabling tracing also enables
  OTel's automatic `httpx` instrumentation, which records the full request URL on every client
  span — and for Discord and Slack the webhook URL *is* the credential, while for Apprise it is
  the `key` path segment. Resolved secrets are now scrubbed from span attributes before export,
  matching by value rather than by attribute name so the guard survives OTel's in-progress
  `http.url` → `url.full` rename. Found in the pre-release audit; never shipped.

  Note the limit: this covers credentials declared through a `*_env` field, which is how every
  bundled sink declares one. A `type: http` sink with an authenticated URL written inline as
  `url:` is not a resolved secret and is redacted nowhere — use `url_env`.

## [0.2.0] — 2026-08-20

Three new sinks. Discord and Slack were already reachable through `type: http`, and that was the
problem: it required hand-templating raw JSON, and `GenericHttpSink` dead-letters a body that
does not parse — so an issue title containing a quote or a newline was lost unless the operator
remembered `| tojson`. Apprise was not expressible at all.

Nothing existing changes behaviour. Upgrading is a version bump.

### Added

- **`discord` sink.** Posts to an incoming webhook. Sends `allowed_mentions: {"parse": []}` on
  every request, which is not configurable: message content is attacker-authored on any public
  repo, and without it an issue titled `@everyone pwned` mass-pings the server. Discord's own
  webhook documentation recommends exactly this for user-generated strings. Content is
  truncated to Discord's 2000-character limit with a trailing `…` — over the limit Discord
  answers `400`, which is permanent, so a long release-notes payload would otherwise be lost
  rather than shortened. Optional `username`, `avatar_url` and `thread_id`.
- **`slack` sink.** Posts to an incoming webhook, escaping `&`, `<` and `>` in interpolated
  values. Slack's `mrkdwn` reads `<http://evil|your bank>` as a link whose visible label the
  writer chose, and `<!channel>` as a broadcast; escaping the angle brackets neutralises both.
  Also not configurable. Markup written in the template itself still renders, so `*{{ source }}*`
  works as expected.
- **`apprise` sink.** Fans out through an apprise-api instance via the stateful
  `POST {base}/notify/{key}` endpoint, so downstream credentials stay in Apprise's store rather
  than in doorman's config and in every outbound request. Options: `notify_type`, `body_format`,
  `tag`.

  **Each `body_format` gets the escaping its renderer needs, and all three were checked rather
  than defaulted.** `html` is HTML-escaped. `markdown` has its angle brackets escaped, because
  apprise-api converts Markdown to HTML through an unsanitised Python-Markdown and standard
  Markdown passes raw HTML through by design — an unescaped `<script>` in an issue title would
  otherwise arrive intact at every destination the key fans out to. `text` is left alone,
  because apprise-api runs its own `escape_html` on that path and escaping twice would show
  entities to the reader. Note that Discord's Markdown content is *not* escaped, for the same
  reason inverted: its flavour does not render raw HTML.

  **Two response codes are reclassified, and this is the substance of the sink.** `204` means
  Apprise notified *nothing* — an unknown key, or a key with no valid URLs — and because it is
  below 400 the generic HTTP rule reads it as a successful delivery. A typo'd key would swallow
  every event with no retry, no DLQ row and nothing above debug in the log. It is now permanent.
  `424` ("at least one notification failed") is permanent too, deliberately: retrying re-notifies
  the destinations that already succeeded, so the DLQ row is the honest outcome.
- `render_slack()` and `render_markdown()` in `templating.py`, joining `render()` and
  `render_html()`. Both are implemented as Jinja's `finalize` hook rather than an autoescape
  policy, because autoescape is hardwired to `markupsafe.escape` and that rewrites more than
  either destination wants — `"` and `'` for Slack, which renders them literally.

  Two of the four environments now serve Markdown destinations that need opposite treatment
  (Discord unescaped, apprise-api escaped), which is the clearest available statement that
  escaping follows the renderer rather than the format.
- `HttpSinkBase._classify()`, an overridable hook returning a `Verdict`, for destinations whose
  status codes disagree with HTTP's. Also the right seam for a destination that reports failure
  in the body of a `200` — Slack's `chat.postMessage` Web API does, should token posting ever
  be added.
- `examples/github-to-discord.yml`, routing one GitHub source to Discord and Slack together.

### Notes for adopters

`discord` and `slack` take **`webhook_url_env`**, not `url` / `url_env`, and have no inline
form. Their webhook URL embeds its own token, so the URL *is* the credential: an inline field
would invite committing a live secret to `config.yml` and would keep the value out of the
redaction set. This depends on the `sink_secret_env_names()` fix released in 0.1.1 — on 0.1.0
these sinks would report `enabled: true` with the variable unset.

## [0.1.1] — 2026-08-20

A correctness pass. Four places where the documented behaviour and the shipped behaviour had
drifted apart, all of them in the fail-closed direction the project exists to guarantee.

### Changed

- **`/health` now returns `503` when the router cannot do its job**, with `"status": "degraded"`
  and a `degraded` list naming why. It previously returned `200` and `"status": "ok"`
  unconditionally, which meant the image's `HEALTHCHECK` could not fail for any reason short of
  the process dying. **This is the one change an existing adopter's monitoring could notice.**

  Degraded means *no source is enabled*, or *the store is unreachable*. A partially degraded
  router — one source disabled out of several — still returns `200`, because a disabled source
  is usually a deliberate operator state and flapping a container on it would be a worse answer
  than the silence it replaces. The disabled source is named in the body either way.
- `sink_secret_env_names()` derives a sink's credentials from the model instead of a hardcoded
  `("token_env", "room_env", "topic_env", "url_env")` tuple. Any `*_env` field is now found
  automatically. A sink with a credential field outside that tuple was reported `enabled: true`
  at `/health` with its variable unset, and its value never entered the redaction set — so it
  was never redacted from the stored event. No bundled sink was affected; every sink added from
  here on is.
- A retryable response carrying `Retry-After` now schedules the next attempt against the
  advertised delay instead of the exponential curve. Both RFC 9110 forms are accepted. The
  value is clamped to `delivery.max_backoff_seconds` and still jittered — an unclamped delay
  would let a destination park a delivery indefinitely without it ever reaching the DLQ.
- `/health` includes a `stats` block (event, delivery and DLQ counts) when an engine is
  attached. `stats()` was implemented at three layers and called from nowhere but tests.

### Fixed

- **The `ntfy` sink no longer fails on a non-ASCII title.** An em-dash, curly quote, accented
  name or emoji in the rendered `title_template` raised `UnicodeEncodeError` inside httpx,
  escaped the sink's error handling, and burned every retry on a failure that could never
  succeed. Titles are now RFC 2047 encoded-words (`=?UTF-8?B?…?=`) when — and only when — they
  contain non-ASCII, which ntfy documents and decodes.
- `HttpSinkBase` treats any `UnicodeError` as a permanent failure, so an unencodable request
  reaches the DLQ on the first attempt rather than after `max_attempts` of identical failures.

### Added

- `LOG_FORMAT=console` selects structlog's `ConsoleRenderer` for local development. The default
  stays `json`; anything unrecognised falls back to `json` rather than to a surprise.
- Request-scoped log context: every line emitted while handling a request carries `source`, and
  `delivery_id` once it is known. A `verification_failed` or `body_too_large` line previously
  carried a source name and nothing else, so a 401 could not be correlated with the request
  that caused it.

## [0.1.0] — 2026-08-20

First release. Security-audited before tagging: one Medium finding, resolved below.

### Added

- Declarative configuration (`config.yml`): sources, sinks and routing as data. Secrets are
  referenced by environment variable name and have no inline form.
- Verification strategies: `hmac_sha256` (hex or base64, configurable header and prefix),
  `bearer`, `basic`, and a guarded `none`.
- Startup guard for `strategy: none` — requires `server.allow_unverified`, a per-source
  `unverified_reason`, and a non-empty `allow_from` CIDR list. Matched against the socket peer,
  never a forwarded-for header.
- Per-source enabled state: an unset secret disables that source and rejects with 503 rather
  than skipping verification.
- Credential redaction before persistence, by header name and by secret value, over both
  headers and body.
- `/health` reporting per-source and per-sink state, named unverified sources, and whether the
  replay endpoint is enabled.
- Request body cap enforced from the declared `Content-Length` and again while streaming.
- Durable delivery on SQLite in WAL mode: event log, dedup on `(source, delivery_id)`, retry
  with jittered exponential backoff, a dead-letter queue, and a retention sweep.
- Re-queue of any `pending`/`in_flight` delivery at startup, so a process killed mid-delivery
  resumes rather than stranding the event.
- A duplicate delivery is answered `200` with `deduplicated: true`. Never `4xx` — a producer
  reads a non-2xx as failure and retries harder.
- `POST /admin/replay/{event_id}`, authenticated with a bearer token of at least 32 characters
  and disabled entirely without one.
- Sinks: `matrix`, `ntfy`, `vikunja_task` and a generic `http`, each rendering a Jinja2 template
  in a sandboxed, text-only environment. Sinks are independent of sources.
- Retryable and permanent sink failures are distinguished: 5xx, 408, 429 and transport errors
  back off; other 4xx and template errors go straight to the DLQ.

- Multi-stage Dockerfile on `python:3.13-slim`, running as a fixed non-root UID 10001, with a
  stdlib `HEALTHCHECK` on `/health` and `/data` as a volume.
- Multi-arch publish (amd64 + arm64) to `ghcr.io/tadmstr/webhook-doorman` on push to `main` and
  on tags, using the workflow's built-in `GITHUB_TOKEN` — no PAT, no repository secret.
- `docker-compose.yml` with hardened defaults: `read_only`, `no-new-privileges`, `cap_drop: ALL`,
  and a loopback-only publish.
- CI job that builds the image and asserts on its actual filesystem that no `.env`, `config.yml`
  or test fixture reached the published layers, and that the runtime UID is not root.
- Parsers for `vikunja` and `grafana` alongside `github` and `generic`.
- `ARCHITECTURE.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `docs/deployment.md`, Mermaid
  diagrams for verification enforcement and the delivery lifecycle, three worked examples,
  `.pre-commit-config.yaml`, and issue and PR templates.
- Tests that every shipped example config loads, contains no inline credential, and contains no
  real hostname, address or room ID — the public-repo guard runs on every PR rather than at
  review time, because a leaked value stays in the git history whatever the next commit does.

### Security

- **Webhook content reaching a rich-text destination is now escaped.** The `vikunja_task` sink
  rendered its `description` — which Vikunja renders as HTML — with autoescape off, so a GitHub
  issue title or body from a public repo became stored XSS against whoever opened the task.
  Templating now has two environments: `render_html` (autoescape on) for destinations that
  render rich text, and `render` (autoescape off) for chat, push and JSON bodies, where escaping
  would corrupt the output. The Vikunja `title` remains unescaped — it is a plain-text field.
  Found by security audit `forge-webhook-router-2026-08` (Medium, the only finding).

### Fixed

- A secret echoed into a payload field could reach the event log through a parser's `context`,
  which was persisted without redaction while the body it came from was redacted. Redaction now
  happens once at the ingest boundary and everything downstream — `payload`, `summary`,
  `context`, the dedup id — is derived from the redacted bytes. Caught by a test that reads the
  SQLite file and its WAL sidecar as raw bytes.
- `dedup.id_header` naming a credential header is now a startup error. It would have been
  redacted before storage, collapsing every event onto one dedup id and silently discarding all
  but the first.

[0.8.0]: https://github.com/TadMSTR/webhook-doorman/releases/tag/v0.8.0
[0.7.1]: https://github.com/TadMSTR/webhook-doorman/releases/tag/v0.7.1
[0.7.0]: https://github.com/TadMSTR/webhook-doorman/releases/tag/v0.7.0
[0.6.0]: https://github.com/TadMSTR/webhook-doorman/releases/tag/v0.6.0
[0.5.1]: https://github.com/TadMSTR/webhook-doorman/releases/tag/v0.5.1
[0.5.0]: https://github.com/TadMSTR/webhook-doorman/releases/tag/v0.5.0
[0.4.0]: https://github.com/TadMSTR/webhook-doorman/releases/tag/v0.4.0
[0.3.0]: https://github.com/TadMSTR/webhook-doorman/releases/tag/v0.3.0
[0.2.0]: https://github.com/TadMSTR/webhook-doorman/releases/tag/v0.2.0
[0.1.1]: https://github.com/TadMSTR/webhook-doorman/releases/tag/v0.1.1
[0.1.0]: https://github.com/TadMSTR/webhook-doorman/releases/tag/v0.1.0
