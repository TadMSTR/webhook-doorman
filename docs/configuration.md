# Configuration

Every option webhook-doorman reads, and the reasoning behind the ones that are easy to get
wrong. Worked configurations live in [`examples/`](../examples/); each of them is parsed by
`--check` in CI on every pull request, so anything here that stopped working would fail a build
rather than sit in the docs.

Validate a config before deploying it:

```bash
webhook-doorman --config config.yml --check
```

## Configuration

Two layers, and the split is the point:

- **`config.yml`** — topology. Which sources exist, how each is verified, where events go.
  Non-secret, safe to commit.
- **The environment** — secrets. YAML names the variable; the value never appears in the file.
  There is no inline form of any credential field.

```yaml
sources:
  - name: github
    path: /webhook/github
    verify:
      strategy: hmac_sha256
      header: X-Hub-Signature-256
      prefix: "sha256="
      encoding: hex
      secret_env: GITHUB_WEBHOOK_SECRET   # a name, never a value
    dedup:
      id_header: X-GitHub-Delivery
    parser: github
    sinks: [team-chat]

sinks:
  - name: team-chat
    type: matrix
    url_env: MATRIX_HOMESERVER
    token_env: MATRIX_TOKEN
    room_env: MATRIX_ROOM
    template: "{{ summary }}"
```

See [`config.example.yml`](../config.example.yml) for a fully commented file and
[`examples/`](../examples/) for worked configurations.

### Sinks

| Type | Credential | Notes |
|---|---|---|
| `matrix` | `token_env`, `room_env` | `url`/`url_env` is the homeserver base |
| `ntfy` | `topic_env`, optional `token_env` | non-ASCII titles are RFC 2047 encoded |
| `vikunja_task` | `token_env` | `description` is HTML-escaped; `title` is not |
| `http` | optional `token_env` | the escape hatch — any endpoint that speaks JSON |
| `discord` | **`webhook_url_env`** | mentions disabled on every message; 2000-char truncation |
| `slack` | **`webhook_url_env`** | `&<>` escaped in interpolated values |
| `apprise` | `key_env` | `url`/`url_env` is the apprise-api base; 204 and 424 dead-letter; escaping follows `body_format` |
| `nats_kv` | `user_env`, `password_env` | not HTTP: one key per event in a JetStream KV bucket; needs the `nats` extra; see below |

Discord and Slack take `webhook_url_env` rather than `url`/`url_env`, and have no inline form:
their webhook URL embeds its own token, so the URL *is* the credential and belongs in the
environment with the rest of them.

Escaping is per-sink and not configurable, because it is a property of the destination rather
than of the data — Discord disables mention resolution, Slack escapes `&`, `<` and `>`, Vikunja
escapes its HTML description field, and the chat sinks escape nothing. Webhook content is
attacker-authored on any public repo; a flag that defaults safe still lets someone switch it off
without knowing what it was for.

It follows the *renderer*, not the format. Discord's content is Markdown and is left unescaped
because Discord does not render raw HTML; Apprise's `body_format: markdown` is escaped because
apprise-api converts it through an unsanitised Markdown-to-HTML step. Same format, opposite
rule. `ARCHITECTURE.md` has the reasoning. That escape covers raw HTML (`<` and `>`) and link
syntax (`\`, `[` and `]`, so link and image syntax in a value stays text). It cannot cover a
value the template places inside a link target, as in `[details]({{ url }})`: don't put
untrusted values there.

### NATS key-value (`nats_kv`)

Writes one key per event into an existing JetStream key-value bucket. Install it with
`pip install 'webhook-doorman[nats]'` (the image has it). A config that uses the sink without the
extra fails `--check` and startup.

| Field | Required | Meaning |
|---|---|---|
| `servers` / `servers_env` | exactly one | comma-separated `nats://` or `tls://` URLs. A URL with credentials in it (any `@`) is refused: use the two fields below. `servers` is checked at load; a `servers_env` value is checked at the first delivery, so a bad one dead-letters and `--check` does not see it. `ws://` and `wss://` are not accepted: nats-py's websocket transport needs aiohttp, which the `nats` extra does not install |
| `user_env`, `password_env` | yes | the NATS user. No anonymous mode: an unset variable disables the sink, and `/health` says which |
| `bucket` | yes | letters, digits, `_` and `-`. **Never created**: a missing bucket retries, then dead-letters |
| `key_template` | yes | Jinja, rendered against the event like any other template, then validated |
| `value_fields` | yes | the context fields written as the value: `json.dumps({field: value, ...})`. There is no value template |
| `monotonic_field` | no | one of `value_fields`, numeric. A put whose value is not greater than the stored one is skipped |

**The key rule.** The rendered key must be a plain NATS KV key: only `-/_=.a-zA-Z0-9`, at most
1024 bytes, no empty token (a leading, trailing or doubled `.`), and not starting with `_kv`. A key
that breaks the rule is a permanent failure, so it goes to the DLQ with the reason. It is never
rewritten into a different key. The fields a template interpolates are producer-supplied, so
the rule stops a wildcard (`*`, `>`) or an empty token. **It does not make keys unique**: see
the `.` bullet below.

What that means in practice:

- **`/` is kept.** It is legal in a key and is not a token separator, so
  `sha.acme/widgets.<sha>.ci/woodpecker/push/woodpecker` is one key with four tokens.
- **`.` in a field adds a token, so two events can render the same key.** `.` is legal in
  Gitea repository names, branch names and status contexts. Repo `acme/my.lib` on branch `main`
  and repo `acme/my` on branch `lib.main` both render `head.acme/my.lib.main`, and the second
  overwrites the first. A key is therefore only as trustworthy as every holder of the webhook
  secret and every user who can create a repository or push a branch the webhook covers. A
  reader that splits on `.` cannot recover the fields.
- **A space, or anything else outside the set, is refused.** GitHub-style contexts such as
  `CI / build (push)` dead-letter. If you want them stored, transform the field in the template
  yourself (`{{ context | replace(' ', '_') | replace('(', '') | replace(')', '') }}` turns
  `CI / build (push)` into `CI_/_build_push`). Then the change is your decision, written in
  your config, not a substitution the sink makes without telling anyone.
- **An empty field makes an empty token**, which is refused. A tag push has an empty `branch`,
  so `head.{{ repo }}.{{ branch }}` refuses it rather than recording a tag under a branch key.

**The monotonic guard** is a compare-and-set on the key's revision. The sink reads the current
value, skips the put if the stored `monotonic_field` is at least the new one, and otherwise
writes on condition that the key is still at the revision it read. A conflict re-reads once,
then retries through the normal backoff. A skip is a successful delivery logged with
`note: stale: kept rev <n>` and counted in `webhook_doorman_sink_stale_total{sink}`. A stored
value that is not a JSON object carrying the field (written by something else, or before the
guard was configured) is overwritten once. An event without a numeric `monotonic_field` is a
permanent failure, not an unguarded write.

**Use `tls://` unless the NATS server is on doorman's container network.** `nats://` is
plaintext, the connection carries the password, and nothing checks who answers it. The examples
use `nats://nats:4222` because there the server is a container on the same Docker network as
doorman. A port published on `127.0.0.1` is not the same: while the NATS container is stopped or
restarting, any local user can bind it, and the sink's next retry sends the password there.

**Failures.** No server, a timeout, a missing bucket or JetStream unavailable is retried. Bad
credentials, a permissions violation, a refused key or a value over the server's size limit is
permanent. A violation is charged to the delivery whose key its subject names (deliveries share
one connection); one that names no key is taken as connection-wide. Connect and request timeouts
are `delivery.timeout_seconds`. The connection is opened
on the first delivery and reused. A dropped connection is replaced on the next delivery rather
than reconnected in the background.

The permissions the sink's NATS user needs are listed, traced, in the
[README](../README.md#gitea-ci-status-into-a-nats-key-value-bucket).

### Parsers

| Parser | Events | Context |
|---|---|---|
| `generic` (default) | any | `payload`, the whole decoded body |
| `github` | newly opened issues and PRs | `repo`, `number`, `title`, `url`, `author`, `body`, `kind` |
| `vikunja` | task events | `title`, `task_id`, `done` |
| `grafana` | Alertmanager-shaped alerts | `status`, `title`, `message`, `alert_count`, `firing_count`, `external_url` |
| `gitea` | `status` | `repo`, `sha`, `state`, `context`, `target_url`, `description`, `status_id`, `updated_at`, `sender` |
| `gitea` | `push` | `repo`, `ref`, `branch` (empty for a tag), `after`, `before`, `pusher` |

The `gitea` parser takes the event name from `X-Gitea-Event-Type`, then `X-Gitea-Event`, never
from the body. Any other Gitea event gets `repo` and a summary. Every text field it exposes is
marked untrusted (`status_id` is an integer or absent, and fencing applies to text). A field of the wrong type is dropped, not coerced: a string `id` is not a
`status_id`.

### Per-sink filters

A source's `sinks:` entries are sink names, or `{name, filter}`. A filter sends that one sink a
subset of the source's events:

```yaml
sources:
  - name: vikunja
    # ... path, parser, verify ...
    sinks:
      - name: task-room             # tasks created and completed
        filter:
          event_types: [task.created, task.done]
      - name: phone                 # only new high/urgent tasks
        filter:
          event_types: [task.created]
          require:
            data.task.priority: ["3", "4"]
      - audit-log                   # a bare name: every admitted event, as before
```

- **Two layers, in order.** The source's `filter:` decides whether an event is admitted and
  stored. A route's `filter:` decides only whether *that* sink gets a delivery.
- **Same gates.** A route filter has `event_types`, `require` and `deny`, which behave exactly
  as they do on a source (see [security.md](security.md#1-filter-what-the-destination-sees-at-all)).
  `max_field_bytes` is source-only, because every sink shares the one stored event.
- **Values are compared as text.** Paths resolve into the decoded payload. A JSON integer `3`
  matches `"3"`, `true` matches `"true"`, and a JSON `null` matches `"null"` (a path that does
  not resolve at all is missing, not null). Vikunja's priority is the integer at
  `data.task.priority`: 0 unset, 1 low, 2 medium, 3 high, 4 urgent, 5 "DO NOW".
- **Nothing is dropped silently.** An event that every route refuses is stored with status
  `filtered` and reason `sink`, and the producer gets `200`, like any filtered event. The
  response lists the refusing sinks.
- **Observable per sink.** Each refusal logs `delivery_filtered` (source, sink, gate and path) and
  increments `webhook_doorman_deliveries_filtered_total{source,sink,reason}`. Both happen after
  the dedup check, so a producer's retry is not counted twice.
- **Replay and release apply the routes again,** against the stored payload. A replayed event
  does not reach a sink whose filter refuses it.

A config with only bare names behaves exactly as it did before routes existed.
[`examples/vikunja-chat-and-push.yml`](../examples/vikunja-chat-and-push.yml) is the worked
version.

### Verification strategies

| Strategy | Fields | Typical producer |
|---|---|---|
| `hmac_sha256` | `header`, `secret_env`, `prefix`, `encoding` | GitHub, GitLab, Vikunja, most vendors |
| `bearer` | `secret_env`, `header`, `prefix` | Grafana, internal producers |
| `basic` | `user_env`, `pass_env`, `header` | Grafana's other option |
| `none` | `unverified_reason`, `allow_from` | Loopback-only internal producers |

### `none` is guarded, not free

`strategy: none` accepts a request on reachability alone, so it takes three things to enable and
the server **refuses to start** without all of them:

1. Top-level `server.allow_unverified: true`.
2. A per-source `unverified_reason` — write down why, for the next person.
3. A non-empty `allow_from` CIDR list. There is no allow-all form; an omitted or empty list is a
   startup error.

`allow_from` matches the **socket peer address**, never `X-Forwarded-For` — an allowlist a caller
can bypass by setting a header is not an allowlist. Run behind a proxy and you want a real
strategy instead.

---

See also: [security.md](security.md) for the exposure model and the content-safety layer,
[deployment.md](deployment.md) for file permissions and reverse-proxy setup.
