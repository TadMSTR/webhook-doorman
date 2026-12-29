"""Declarative configuration: sources, sinks and routing.

Two layers, and the split is deliberate:

* **`config.yml`** holds topology — which sources exist, how each is verified, where its events
  go. It is non-secret and safe to commit.
* **The environment** holds secrets. YAML references them *by variable name* (`secret_env`,
  `token_env`, ...), never by value. There is no inline-secret form of any credential field, so
  a leaked `config.yml` leaks nothing but structure.

Adding a source is a YAML entry, not a Python function. That is the whole point of the design:
resist special-casing, or the abstraction stops being real.

Structural problems (unknown sink name, duplicate path, a `none` source without its guard fields)
are **startup** failures — `load_config` raises `ConfigError` naming the file, the source and the
field. A *missing secret* is different: it disables that one source at runtime and is reported by
`/health`, because "verification skipped" must never be reachable but one unset variable should
not take the whole router down.
"""

from __future__ import annotations

import importlib.util
import ipaddress
import re
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from .errors import ConfigError
from .redaction import SENSITIVE_HEADERS

MAX_BODY_BYTES_DEFAULT = 1_048_576  # 1 MiB


class _Strict(BaseModel):
    """Base for every config model: unknown keys are an error, not a silent no-op.

    A typo'd key that is quietly ignored is how a verification setting ends up not applied
    while the file still looks correct.
    """

    model_config = ConfigDict(extra="forbid")


# --------------------------------------------------------------------------------------
# Verification strategies
# --------------------------------------------------------------------------------------


class HmacVerify(_Strict):
    """HMAC-SHA256 over the raw request body.

    Covers GitHub (`sha256=` + hex), Vikunja (bare hex) and most vendors that sign at all.
    """

    strategy: Literal["hmac_sha256"]
    header: str
    secret_env: str
    prefix: str = ""
    encoding: Literal["hex", "base64"] = "hex"

    @field_validator("header", "secret_env")
    @classmethod
    def _non_blank(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("must not be blank")
        return v


class BearerVerify(_Strict):
    """A shared bearer token in a header. Grafana's usable option, and agent-bus's."""

    strategy: Literal["bearer"]
    secret_env: str
    header: str = "Authorization"
    prefix: str = "Bearer "

    @field_validator("secret_env")
    @classmethod
    def _non_blank(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("must not be blank")
        return v


class BasicVerify(_Strict):
    """HTTP Basic credentials. Grafana's other option."""

    strategy: Literal["basic"]
    user_env: str
    pass_env: str
    header: str = "Authorization"


class NoneVerify(_Strict):
    """No cryptographic verification — reachability is the only control.

    Three guards, all enforced at startup, because inside a container the old
    "only on a loopback bind" rule is meaningless: the app always binds `0.0.0.0` and exposure
    is a property of the port publish and network membership. A check that cannot fail is a
    control in name only.

    1. The top-level `server.allow_unverified` must be `true`.
    2. This source must carry a non-blank `unverified_reason`.
    3. `allow_from` must be present and non-empty. There is no allow-all form: an omitted or
       empty list is a startup error, not a wildcard. Use `["127.0.0.1/32"]` unless you have a
       specific reason to widen it.

    `allow_from` is matched against the **socket peer address**, never `X-Forwarded-For` — a
    forwarded-for header is set by the client on a direct connection and would make the
    allowlist trivially forgeable.
    """

    strategy: Literal["none"]
    unverified_reason: str
    allow_from: list[str]

    @field_validator("unverified_reason")
    @classmethod
    def _reason_non_blank(cls, v: str) -> str:
        if not v.strip():
            raise ValueError(
                "must state why this source is unverified — a blank reason defeats the guard"
            )
        return v

    @field_validator("allow_from")
    @classmethod
    def _valid_cidrs(cls, v: list[str]) -> list[str]:
        if not v:
            raise ValueError(
                "must list at least one CIDR — an empty allow_from is a startup error, "
                "not an allow-all"
            )
        for entry in v:
            try:
                ipaddress.ip_network(entry, strict=False)
            except ValueError as exc:
                raise ValueError(f"{entry!r} is not a valid CIDR: {exc}") from exc
        return v

    def networks(self) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        """Parsed form of `allow_from`, for peer matching."""
        return [ipaddress.ip_network(entry, strict=False) for entry in self.allow_from]


VerifySpec = Annotated[
    HmacVerify | BearerVerify | BasicVerify | NoneVerify,
    Field(discriminator="strategy"),
]


def secret_env_names(spec: VerifySpec) -> list[str]:
    """Every environment variable this strategy needs. Empty for `none`.

    Checked against `sink_secret_env_names`'s failure mode and it is exhaustive over today's
    union — but only because every member is named here. A fifth strategy carrying a `*_env`
    field would fall through to `return []` and be just as silently invisible, so
    `test_verify_union_env_coverage` asserts exhaustiveness rather than leaving it to review.
    """
    if isinstance(spec, HmacVerify | BearerVerify):
        return [spec.secret_env]
    if isinstance(spec, BasicVerify):
        return [spec.user_env, spec.pass_env]
    return []


# --------------------------------------------------------------------------------------
# Sources
# --------------------------------------------------------------------------------------


class DedupConfig(_Strict):
    """How to derive the delivery ID that dedup keys on.

    When `id_header` is unset, or the producer omits it, the ID falls back to a SHA-256 of the
    raw body. That keeps dedup universal rather than a per-vendor privilege — a producer that
    does not send a delivery header still cannot double-post an identical payload.
    """

    id_header: str | None = None
    enabled: bool = True


class _EventFilter(_Strict):
    """The three match gates shared by a source's filter and a sink route's filter."""

    event_types: list[str] | None = None
    require: dict[str, list[str]] = Field(default_factory=dict)
    deny: dict[str, list[str]] = Field(default_factory=dict)

    @field_validator("event_types")
    @classmethod
    def _no_empty_allowlist(cls, v: list[str] | None) -> list[str] | None:
        if v is not None and not v:
            raise ValueError(
                "event_types is an empty list, which would admit nothing at all. Omit the key "
                "(or set it to null) to admit every event type."
            )
        return v

    @field_validator("require", "deny")
    @classmethod
    def _no_empty_value_lists(cls, v: dict[str, list[str]]) -> dict[str, list[str]]:
        for path, values in v.items():
            if not values:
                raise ValueError(
                    f"{path!r} maps to an empty list of values, which can never match. Remove "
                    f"the entry, or name the values it should match."
                )
        return v


class SinkFilter(_EventFilter):
    """Which of a source's admitted events one sink receives.

    The same three gates as `SourceFilter`, with the same semantics (see `filtering.evaluate`),
    applied **after** it. The source filter decides whether an event is admitted at all; this
    decides only whether this one sink gets a delivery. There is no `max_field_bytes` here: the
    stored event is shared by every sink, so a per-sink size cap has nothing to cap.

    Values are compared as text. A JSON integer `3` matches `"3"`, and `true` matches `"true"`.
    """


class SinkRoute(_Strict):
    """One entry in a source's `sinks:` list: a sink name, optionally with a filter.

    A bare string in YAML (`sinks: [chat]`) is the same as `{name: chat}` with no filter, so every
    config written before routes existed means exactly what it meant.
    """

    name: str
    filter: SinkFilter | None = None


class SourceFilter(_EventFilter):
    """Which of a source's events are admissible, and how large their fields may be.

    Empty by default, so a config that does not mention it behaves exactly as it did before this
    model existed. Every field is an independent gate; see `filtering.evaluate` for the order
    they are applied in and for the missing-path asymmetry between `require` and `deny`.

    Attributes:
        event_types: allowlist matched against the parser's `event_type`. `None` admits every
            type. This is a *second*, independent gate from a parser's own idea of what is
            actionable — `parse_github` already declines to act on anything but a newly opened
            issue or PR, and merging the two would make one of them unstateable.
        require: dotted payload path -> values, at least one of which must be present. A path
            that does not resolve **fails** the requirement.
        deny: dotted payload path -> values, none of which may be present. A path that does not
            resolve **passes**.
        max_field_bytes: byte cap per string field in the stored summary and parser context.
    """

    max_field_bytes: int | None = None

    @field_validator("max_field_bytes")
    @classmethod
    def _positive(cls, v: int | None) -> int | None:
        if v is not None and v <= 0:
            raise ValueError("must be positive")
        return v


class SourceConfig(_Strict):
    name: str
    path: str
    verify: VerifySpec
    sinks: list[SinkRoute]
    """Where this source's admitted events go. Each entry is a sink name, or `{name, filter}`.

    See `SinkRoute`. Read `sink_names` for the names alone.
    """
    parser: str = "generic"
    dedup: DedupConfig = Field(default_factory=DedupConfig)
    filter: SourceFilter = Field(default_factory=SourceFilter)
    trust: Literal["trusted", "untrusted"] = "untrusted"
    """Whether this source's content is authored by someone you trust.

    **Defaults to `untrusted`**, which is safe to default because it changes nothing on its own:
    a source is only treated differently when a sink opts in with `agent_readable: true`. The
    distinction it captures is the one a signature cannot: HMAC proves GitHub sent the request,
    not that a stranger did not write the issue body inside it.

    Set `trusted` for a source whose content originates with you - your own CI, your own
    monitoring - and leave it alone for anything the public can write into.
    """
    enabled: bool = True

    @field_validator("path")
    @classmethod
    def _leading_slash(cls, v: str) -> str:
        if not v.startswith("/"):
            raise ValueError(f"path must start with '/' (got {v!r})")
        if "{" in v or "}" in v:
            # The path is registered as a FastAPI route, and braces make it a template.
            # `/{rest:path}` would match every request, `/admin/...` included, and source routes
            # are registered first, so the reservations below would mean nothing.
            raise ValueError(
                f"path must be literal; '{{' and '}}' make it a route template ({v!r})"
            )
        if v.startswith("/admin"):
            raise ValueError(
                "path must not live under /admin — that prefix is reserved for the "
                "authenticated admin API and is expected to be blocked at the reverse proxy"
            )
        if v.startswith("/metrics"):
            raise ValueError(
                "path must not live under /metrics — that prefix is reserved for the Prometheus "
                "endpoint and is expected to be blocked at the reverse proxy"
            )
        return v

    @field_validator("name")
    @classmethod
    def _name_non_blank(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("must not be blank")
        return v

    @field_validator("sinks", mode="before")
    @classmethod
    def _names_are_routes(cls, v):
        if isinstance(v, list):
            return [{"name": item} if isinstance(item, str) else item for item in v]
        return v

    @field_validator("sinks")
    @classmethod
    def _at_least_one_sink(cls, v: list[SinkRoute]) -> list[SinkRoute]:
        if not v:
            raise ValueError("must route to at least one sink")
        names = [r.name for r in v]
        repeated = sorted({n for n in names if names.count(n) > 1})
        if repeated:
            # Each entry is one delivery, so a repeat sends every event twice. With route
            # filters it is also ambiguous: one entry could admit what the other refuses.
            raise ValueError(
                f"sink(s) {repeated} listed more than once; combine their filters into one entry"
            )
        return v

    @property
    def sink_names(self) -> list[str]:
        return [route.name for route in self.sinks]

    @model_validator(mode="after")
    def _dedup_header_is_not_a_credential(self):
        """The dedup key must not be a credential header.

        Two things go wrong if it is. The value is redacted before storage, so every event
        would dedup to the same key and the second one onwards would be silently discarded —
        a dedup config that deletes traffic. And if it were *not* redacted, the credential
        would be written to the event log as the delivery id.
        """
        header = (self.dedup.id_header or "").lower()
        if not header:
            return self
        verify_header = getattr(self.verify, "header", "").lower()
        if header in SENSITIVE_HEADERS or (verify_header and header == verify_header):
            raise ValueError(
                f"dedup.id_header {self.dedup.id_header!r} is a credential header; it is "
                f"redacted before storage, so using it as the dedup key would collapse every "
                f"event onto one id. Use the producer's delivery-id header, or omit dedup."
            )
        return self


# --------------------------------------------------------------------------------------
# Sinks
# --------------------------------------------------------------------------------------


class _SinkBase(_Strict):
    name: str
    agent_readable: bool = False
    """This destination feeds an LLM rather than a person.

    **Defaults to false**, which is what makes every v0.3.0 config render byte-identically:
    fencing and its costs apply only where an operator has said the reader is a machine. Turning
    it on wraps the fields an `untrusted` source's parser marked as attacker-authored - see
    `fencing`, including what it costs a template that reaches into `payload`.

    A person reading a chat room supplies this distinction themselves. An agent does not, and
    nothing else in the rendered message tells it which words were written by a stranger.
    """

    @field_validator("name")
    @classmethod
    def _name_non_blank(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("must not be blank")
        return v


class _EndpointMixin(BaseModel):
    """Exactly one of `url` / `url_env` on a sink that talks to an HTTP endpoint.

    A plain URL is not a secret, so an adopter may write it inline. Keeping the `url_env` form
    available lets a deployment hold its topology in the environment alongside its credentials —
    which is what makes this repo publishable while the operator's own endpoints stay private.
    """

    url: str | None = None
    url_env: str | None = None

    @model_validator(mode="after")
    def _exactly_one_url(self):
        if bool(self.url) == bool(self.url_env):
            raise ValueError("set exactly one of 'url' or 'url_env'")
        return self


class MatrixSink(_SinkBase, _EndpointMixin):
    """Post a message into a Matrix room.

    The room ID is a `*_env` reference rather than an inline value because a room ID is
    deployment topology, and leaking one into a public repo has a real precedent.
    """

    type: Literal["matrix"]
    token_env: str
    room_env: str
    template: str = "{{ summary }}"


class NtfySink(_SinkBase, _EndpointMixin):
    type: Literal["ntfy"]
    topic_env: str
    token_env: str | None = None
    title_template: str = "{{ source }}"
    template: str = "{{ summary }}"
    tags: str = "bell"


class VikunjaTaskSink(_SinkBase, _EndpointMixin):
    type: Literal["vikunja_task"]
    token_env: str
    project_id: int
    title_template: str = "{{ summary }}"
    description_template: str = "{{ summary }}"

    @field_validator("project_id")
    @classmethod
    def _positive(cls, v: int) -> int:
        if v <= 0:
            raise ValueError("must be a positive project id")
        return v


class HttpSink(_SinkBase, _EndpointMixin):
    """Generic POST with a rendered body. The escape hatch that keeps bespoke sinks unnecessary."""

    type: Literal["http"]
    method: Literal["POST", "PUT", "PATCH"] = "POST"
    content_type: str = "application/json"
    template: str = "{}"
    token_env: str | None = None
    headers: dict[str, str] = Field(default_factory=dict)


class DiscordSink(_SinkBase):
    """Post a message to a Discord channel via an incoming webhook.

    **No `_EndpointMixin`, deliberately.** A Discord webhook URL embeds its own token —
    `.../api/webhooks/{id}/{token}` — so unlike a Matrix homeserver base there is no
    non-secret inline form of it. Offering `url` here would invite an adopter to commit a
    live credential to their config file, and it would keep that credential out of
    `resolved.secret_values`, so it would never be redacted from the event log either.
    `config.yml` names the variable; the value stays in the environment.

    `username` and `avatar_url` override the webhook's configured identity per message.
    `thread_id` posts into an existing thread rather than the parent channel.
    """

    type: Literal["discord"]
    webhook_url_env: str
    template: str = "{{ summary }}"
    username: str | None = None
    avatar_url: str | None = None
    thread_id: str | None = None


class SlackSink(_SinkBase):
    """Post a message to a Slack channel via an incoming webhook.

    Same credential-in-URL rule as `DiscordSink`: the webhook URL is the entire secret, so
    there is no inline form.
    """

    type: Literal["slack"]
    webhook_url_env: str
    template: str = "{{ summary }}"


class AppriseSink(_SinkBase, _EndpointMixin):
    """Fan out a notification through an apprise-api instance.

    `url` / `url_env` is the apprise-api base, which is genuinely non-secret topology — so
    `_EndpointMixin` applies here where it does not for Discord and Slack. The key is the
    credential, and it is `*_env` only.

    Uses the **stateful** endpoint, `POST {base}/notify/{key}`. The stateless form takes a
    `urls` list in the request body, which would put every downstream credential — Pushover
    tokens, Discord webhook URLs, SMTP passwords — into doorman's config *and* into every
    request it sends. Stateful keeps them in Apprise's own store and leaves doorman holding
    one opaque key.
    """

    type: Literal["apprise"]
    key_env: str
    template: str = "{{ summary }}"
    title_template: str = "{{ source }}"
    notify_type: Literal["info", "success", "warning", "failure"] = "info"
    body_format: Literal["text", "markdown", "html"] = "text"
    tag: str | None = None


#: A JetStream bucket name, as the server accepts it. Anchored by `fullmatch` at every use.
NATS_BUCKET_RE = re.compile(r"[A-Za-z0-9_-]+")

#: `ws://` and `wss://` are left out: nats-py's websocket transport needs aiohttp, which the
#: `nats` extra does not install, so such a URL would load and then fail every delivery.
_NATS_SCHEMES = frozenset({"nats", "tls"})


def nats_server_urls(value: str) -> list[str]:
    """Split and check a comma-separated NATS server list. Raises ValueError on a bad entry.

    **A URL carrying credentials is refused.** nats-py reads `nats://user:pass@host` as the
    connection's credentials, which would make the URL itself a secret: it could not be written
    inline, and an error message quoting it would quote the password. The credentials have their
    own `*_env` fields, so there is no reason to accept them here. Any `@` in the URL is
    refused, before the URL is parsed: a password holding `/`, `?` or `#` ends `urlsplit`'s
    authority early and leaves the `@` in the path, query or fragment.

    **No message repeats the URL**, because when this runs on a `servers_env` value the URL came
    from the environment. That includes `urlsplit`'s own errors, which quote the netloc, so a
    parse failure (a bad host, a port that is not a number or is out of range) is re-raised with
    a fixed message. The port is read here so it fails at load, not at the first delivery.
    """
    urls = [part.strip() for part in value.split(",") if part.strip()]
    if not urls:
        raise ValueError("no NATS server URL given")
    for url in urls:
        if "@" in url:
            raise ValueError(
                "a server URL must not carry credentials; use user_env and password_env"
            )
        try:
            parts = urlsplit(url)
            parts.port  # noqa: B018 - raises ValueError on a bad or out-of-range port
        except ValueError:
            raise ValueError("a server URL is malformed (its host or port)") from None
        if parts.scheme not in _NATS_SCHEMES or not parts.hostname:
            raise ValueError(
                f"each server must be a {'/'.join(sorted(_NATS_SCHEMES))}:// URL with a host"
            )
    return urls


class NatsKvSink(_SinkBase):
    """Write one key per event into a NATS JetStream key-value bucket.

    The key comes from `key_template` and is validated after rendering (see
    `sinks.nats_kv.check_key`). The value is JSON **built, not templated**: an object of the
    `value_fields` named here, read from the event's context. A value template would put the
    escaping of every quote and newline in a status description on the operator.

    **The bucket is never created.** A missing bucket is a delivery failure that retries and then
    dead-letters, naming the bucket. Provisioning it (and its history, TTL and replication) is
    the operator's decision, and the NATS user this sink connects as should not hold the stream
    admin rights creating it would need.

    `monotonic_field`, when set, names a numeric field of the value. A put whose value is not
    greater than the stored one is skipped as stale, so a retried old event cannot overwrite a
    newer one. The compare and the write are one compare-and-set on the key's revision.

    `servers` / `servers_env`: exactly one, a comma-separated list of `nats://` or `tls://`
    URLs. A URL is not a secret, but it is topology, hence the `_env` form.
    """

    type: Literal["nats_kv"]
    servers: str | None = None
    servers_env: str | None = None
    user_env: str
    password_env: str
    bucket: str
    key_template: str
    value_fields: list[str]
    monotonic_field: str | None = None

    @field_validator("user_env", "password_env", "key_template")
    @classmethod
    def _non_blank(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("must not be blank")
        return v

    @field_validator("bucket")
    @classmethod
    def _bucket_name(cls, v: str) -> str:
        if not NATS_BUCKET_RE.fullmatch(v):
            raise ValueError(f"{v!r} is not a bucket name (letters, digits, '_' and '-' only)")
        return v

    @field_validator("value_fields")
    @classmethod
    def _fields(cls, v: list[str]) -> list[str]:
        if not v:
            raise ValueError("must name at least one field")
        if any(not name.strip() for name in v):
            raise ValueError("field names must not be blank")
        repeated = sorted({n for n in v if v.count(n) > 1})
        if repeated:
            raise ValueError(f"field(s) {repeated} listed more than once")
        return v

    @model_validator(mode="after")
    def _consistent(self):
        if bool(self.servers) == bool(self.servers_env):
            raise ValueError("set exactly one of 'servers' or 'servers_env'")
        if self.servers:
            nats_server_urls(self.servers)
        if self.monotonic_field is not None and self.monotonic_field not in self.value_fields:
            raise ValueError(
                f"monotonic_field {self.monotonic_field!r} must be one of value_fields, so the "
                f"stored value carries what the next put is compared against"
            )
        if self.agent_readable:
            # Fencing wraps a field in markers, and a fenced field rendered into the key would
            # make every key invalid. Fence where an agent reads the value, not here.
            raise ValueError("agent_readable is not supported on a nats_kv sink")
        if importlib.util.find_spec("nats") is None:
            # A startup failure, not a boot warning: a sink that is configured and cannot run
            # would dead-letter every event routed to it.
            raise ValueError(
                "the nats_kv sink needs the 'nats' extra: pip install 'webhook-doorman[nats]'"
            )
        return self


SinkSpec = Annotated[
    MatrixSink
    | NtfySink
    | VikunjaTaskSink
    | HttpSink
    | DiscordSink
    | SlackSink
    | AppriseSink
    | NatsKvSink,
    Field(discriminator="type"),
]


def sink_secret_env_names(sink: SinkSpec) -> list[str]:
    """Environment variables a sink needs before it can be used.

    Derived from the model rather than from a literal attribute list. A hardcoded tuple
    silently misses any new `*_env` field, and the resulting failure is quiet rather than
    loud: a sink whose credential is not discovered here is reported `enabled: true` at
    `/health` with its variable unset, and its value never enters `resolved.secret_values`,
    so it is never redacted from the event log. A sink author who adds `webhook_url_env`
    should not also have to remember to register it in a second place.
    """
    return [
        value
        for name in type(sink).model_fields
        if name.endswith("_env") and (value := getattr(sink, name, None))
    ]


# --------------------------------------------------------------------------------------
# Top level
# --------------------------------------------------------------------------------------


class ServerConfig(_Strict):
    max_body_bytes: int = MAX_BODY_BYTES_DEFAULT
    allow_unverified: bool = False

    @field_validator("max_body_bytes")
    @classmethod
    def _positive(cls, v: int) -> int:
        if v <= 0:
            raise ValueError("must be positive")
        return v


class StorageConfig(_Strict):
    """Where the event log lives.

    SQLite in WAL mode, embedded, one file. Postgres and Redis are named extension points in
    ARCHITECTURE.md, not options here — see `store.base.Store` for the seam they would plug into.
    """

    path: str = "/data/webhook-doorman.db"
    retention_days: int = 30
    dlq_retention_days: int = 90
    sweep_interval_seconds: float = 3600.0


class DeliveryConfig(_Strict):
    max_attempts: int = 5
    base_backoff_seconds: float = 2.0
    max_backoff_seconds: float = 300.0
    jitter: float = 0.25
    timeout_seconds: float = 10.0
    poll_interval_seconds: float = 1.0

    @field_validator("max_attempts")
    @classmethod
    def _at_least_one(cls, v: int) -> int:
        if v < 1:
            raise ValueError("must be at least 1")
        return v


class AdminConfig(_Strict):
    """The replay API.

    Disabled unless `token_env` is set *and* that variable holds a value — replay re-fires real
    events, so it fails closed in exactly the same way a source does.
    """

    token_env: str | None = None
    min_token_length: int = 32


class MetricsConfig(_Strict):
    """The Prometheus endpoint.

    **Unauthenticated by default, unlike everything else here.** That is a deliberate exception
    to this project's fail-closed posture and it is worth stating why: an unauthenticated
    `/metrics` is the scrape convention, and requiring a token breaks a stock Prometheus
    `scrape_config`, which is a real adoption cost paid by every operator to protect something
    that is not a credential.

    What it does expose is topology — the *names* of your sources and sinks, and your traffic
    volume. Never a payload, a header or a secret. Three things bound that:

    * `/metrics` is expected to be denied at the reverse proxy, exactly like `/admin/`, and
      `SourceConfig.path` refuses to shadow either prefix so the deny rule cannot be
      accidentally routed around.
    * `token_env` gates it for an operator who wants that, at the cost of a non-standard
      scrape config.
    * The endpoint is read-only and has no parameters.
    """

    token_env: str | None = None
    min_token_length: int = 32


class DetectorConfig(_Strict):
    """Prompt-injection detection: which backend, and what a hit is allowed to do.

    Off by default (`backend: none`), which is what keeps an existing config unchanged.

    **`on_error` has no `drop` member, and that is the point.** Discarding an event because the
    *detector* failed is the fail-open/fail-lossy trade this project refuses: it makes a
    dependency's outage into silent data loss, and it is the same shape as skipping verification
    when a secret is missing. Pydantic rejects it at load with the ordinary Literal error, so
    there is no path where an operator configures it and finds out later. `on_detect` does offer
    `drop`, for an operator who has decided that is what they want - it is named a footgun in
    the README and it is not the default.
    """

    backend: Literal["none", "heuristic"] = "none"
    threshold: float = 0.8
    on_detect: Literal["annotate", "quarantine", "drop"] = "annotate"
    on_error: Literal["annotate", "quarantine"] = "annotate"

    @field_validator("threshold")
    @classmethod
    def _within_range(cls, v: float) -> float:
        if not 0.0 <= v <= 1.0:
            raise ValueError("must be between 0.0 and 1.0")
        return v


class Config(_Strict):
    sources: list[SourceConfig]
    sinks: list[SinkSpec]
    server: ServerConfig = Field(default_factory=ServerConfig)
    storage: StorageConfig = Field(default_factory=StorageConfig)
    delivery: DeliveryConfig = Field(default_factory=DeliveryConfig)
    admin: AdminConfig = Field(default_factory=AdminConfig)
    metrics: MetricsConfig = Field(default_factory=MetricsConfig)
    detector: DetectorConfig = Field(default_factory=DetectorConfig)

    @model_validator(mode="after")
    def _cross_check(self):
        problems: list[str] = []

        if not self.sources:
            problems.append("sources: at least one source must be defined")

        problems.extend(_duplicates("source name", [s.name for s in self.sources]))
        problems.extend(_duplicates("source path", [s.path for s in self.sources]))
        problems.extend(_duplicates("sink name", [s.name for s in self.sinks]))

        known_sinks = {s.name for s in self.sinks}
        for source in self.sources:
            for sink_name in source.sink_names:
                if sink_name not in known_sinks:
                    problems.append(
                        f"source {source.name!r}: sinks references unknown sink {sink_name!r} "
                        f"(defined sinks: {sorted(known_sinks) or 'none'})"
                    )

        # The `none` guard. Collected across all sources so one startup reports every offender
        # rather than making the operator fix them one boot at a time.
        unverified = [s for s in self.sources if isinstance(s.verify, NoneVerify)]
        if unverified and not self.server.allow_unverified:
            names = ", ".join(repr(s.name) for s in unverified)
            problems.append(
                f"server.allow_unverified is false but these sources use strategy 'none': "
                f"{names}. Set server.allow_unverified: true to acknowledge this deliberately, "
                f"or give them a real verification strategy."
            )

        if problems:
            raise ValueError("; ".join(problems))
        return self

    def source_by_name(self, name: str) -> SourceConfig | None:
        return next((s for s in self.sources if s.name == name), None)

    def sink_by_name(self, name: str) -> SinkSpec | None:
        return next((s for s in self.sinks if s.name == name), None)

    def required_env_names(self) -> set[str]:
        """Every environment variable referenced anywhere in this config."""
        names: set[str] = set()
        for source in self.sources:
            names.update(secret_env_names(source.verify))
        for sink in self.sinks:
            names.update(sink_secret_env_names(sink))
        if self.admin.token_env:
            names.add(self.admin.token_env)
        if self.metrics.token_env:
            names.add(self.metrics.token_env)
        return names


def _duplicates(label: str, values: list[str]) -> list[str]:
    seen: set[str] = set()
    dupes: set[str] = set()
    for value in values:
        if value in seen:
            dupes.add(value)
        seen.add(value)
    return [f"duplicate {label}: {v!r}" for v in sorted(dupes)]


def load_config(path: str | Path) -> Config:
    """Parse and validate `config.yml`.

    Raises:
        ConfigError: the file is missing, is not a YAML mapping, or fails validation. The
            message names the file and every offending field, because a config error the
            operator has to bisect is barely better than no message at all.
    """
    path = Path(path)
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"cannot read config file {path}: {exc}") from exc

    try:
        data = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        raise ConfigError(f"{path} is not valid YAML: {exc}") from exc

    if data is None:
        raise ConfigError(f"{path} is empty")
    if not isinstance(data, dict):
        raise ConfigError(
            f"{path} must contain a mapping at the top level, got {type(data).__name__}"
        )

    try:
        return Config.model_validate(data)
    except ValidationError as exc:
        raise ConfigError(f"{path} is invalid:\n{_format_errors(exc)}") from exc


def _format_errors(exc: ValidationError) -> str:
    lines = []
    for err in exc.errors():
        location = ".".join(str(part) for part in err["loc"]) or "<root>"
        lines.append(f"  - {location}: {err['msg']}")
    return "\n".join(lines)
