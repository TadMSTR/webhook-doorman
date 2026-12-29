"""The `nats_kv` sink: key validation, config guards, and delivery against a real nats-server.

The integration half runs a real `nats-server -js` on loopback, never a mock. A mock of nats-py
would agree with whatever this sink assumes about it, and two of the things this sink depends on
were wrong when assumed: nats-py's initial connect ignores `allow_reconnect`, and a permissions
violation surfaces as a timeout, not an exception.

The server binary comes from `NATS_SERVER_BIN`, or `nats-server` on `PATH`. Without one the
integration tests skip, unless `DOORMAN_REQUIRE_NATS=1`, which CI sets so a missing binary is a
failure rather than a quietly smaller suite.

The users the server is configured with are built from `doorman_permissions`, the same list the
README documents, so these tests are what proves that list is enough. `test_trace_uses_every_
granted_subject` proves it is not more than enough.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import shutil
import socket
import subprocess
import time
from pathlib import Path

import pytest

from webhook_doorman.config import Config, NatsKvSink, load_config
from webhook_doorman.engine import Engine
from webhook_doorman.errors import ConfigError, PermanentSinkError, SinkError
from webhook_doorman.metrics import METRICS
from webhook_doorman.models import InboundEvent
from webhook_doorman.parsers import parse
from webhook_doorman.secrets import resolve
from webhook_doorman.sinks import build_sink
from webhook_doorman.sinks.nats_kv import NatsKvSink_, check_key
from webhook_doorman.store import SqliteStore

from .test_parsers import GITEA_PUSH, GITEA_STATUS

nats = pytest.importorskip("nats")

DIRECT_BUCKET = "ci-direct"  # allow_direct: true, which `nats kv add` sets by default
PLAIN_BUCKET = "ci-plain"  # allow_direct: false, which nats-py's create_key_value sets by default

USERS = {
    "admin": "admin-pw-0123456789",
    "doorman-direct": "direct-pw-0123456789",
    "doorman-plain": "plain-pw-0123456789",
    "lookup-only": "lookup-pw-0123456789",
    "deny-one": "deny-one-pw-0123456789",
}

#: The key `deny-one` may not write or read, in `DIRECT_BUCKET`. Every other key it may.
DENIED_KEY = "t.denied"

#: What nats-py 2.17 hands `error_cb` against nats-server 2.12.6, captured from the server below
#: (`test_a_denied_key_does_not_make_a_permitted_key_permanent` checks it still does). The
#: client lowercases the `-ERR` text, and a direct get's subject ends in the key's subject.
VIOLATION_PUT = 'nats: permissions violation for publish to "$kv.ci-status.{key}"'
VIOLATION_DIRECT_GET = (
    "nats: permissions violation for publish to "
    '"$js.api.direct.get.kv_ci-status.$kv.ci-status.{key}"'
)


def doorman_permissions(bucket: str, *, direct: bool) -> dict:
    """The NATS permissions the sink needs for one bucket. README.md lists the same subjects.

    `test_readme_lists_the_permissions_this_suite_grants` keeps the two in step.
    """
    read = f"$JS.API.DIRECT.GET.KV_{bucket}.>" if direct else f"$JS.API.STREAM.MSG.GET.KV_{bucket}"
    return {
        "publish": {"allow": [f"$JS.API.STREAM.INFO.KV_{bucket}", f"$KV.{bucket}.>", read]},
        "subscribe": {"allow": ["_INBOX.>"]},
    }


# -- unit: key validation ------------------------------------------------------------------


class TestCheckKey:
    @pytest.mark.parametrize(
        "key",
        [
            "sha.acme/widgets.9f2c1e0b.ci/woodpecker/push/woodpecker",
            "head.acme/widgets.main",
            "a",
            "a=b_c-d/e.f",
            "x" * 1024,
        ],
    )
    def test_valid_keys_pass(self, key):
        assert check_key(key) is None

    @pytest.mark.parametrize(
        ("key", "why"),
        [
            ("sha.acme/widgets.abc.ci/*", "characters outside"),
            ("sha.acme/widgets.abc.>", "characters outside"),
            ("sha.acme widgets.abc", "characters outside"),
            ("sha.acme/widgets..ci", "empty token"),
            (".sha.acme", "empty token"),
            ("sha.acme.", "empty token"),
            ("head.acme/widgets.", "empty token"),
            # nats-py's own check is `re.match(r"^[...]+$")`, and `$` matches before a trailing
            # newline. This one would pass it.
            ("head.acme/widgets.main\n", "characters outside"),
            ("head.acme\r\nPUB evil", "characters outside"),
            ("head.äcme.main", "characters outside"),
            ("_kv.anything", "reserved"),
            ("", "empty"),
            ("x" * 1025, "longer than"),
        ],
    )
    def test_invalid_keys_are_refused(self, key, why):
        reason = check_key(key)
        assert reason is not None
        assert why in reason


# -- unit: config ---------------------------------------------------------------------------


def sink_spec(**overrides) -> dict:
    spec = {
        "name": "kv",
        "type": "nats_kv",
        "servers": "nats://127.0.0.1:4222",
        "user_env": "NATS_DOORMAN_USER",
        "password_env": "NATS_DOORMAN_PASSWORD",
        "bucket": "ci-status",
        "key_template": "sha.{{ repo }}.{{ sha }}.{{ context }}",
        "value_fields": ["state", "status_id"],
        "monotonic_field": "status_id",
    }
    spec.update(overrides)
    return {k: v for k, v in spec.items() if v is not None}


def config_with(spec: dict) -> dict:
    return {
        "sources": [
            {
                "name": "gitea",
                "path": "/webhook/gitea",
                "parser": "gitea",
                "verify": {
                    "strategy": "hmac_sha256",
                    "header": "X-Gitea-Signature",
                    "secret_env": "GITEA_WEBHOOK_SECRET",
                },
                "dedup": {"id_header": "X-Gitea-Delivery"},
                "sinks": [spec["name"]],
            }
        ],
        "sinks": [spec],
    }


class TestConfig:
    def test_a_valid_sink_loads(self):
        config = Config.model_validate(config_with(sink_spec()))
        assert isinstance(config.sinks[0], NatsKvSink)

    @pytest.mark.parametrize(
        ("overrides", "message"),
        [
            ({"servers": None}, "exactly one of 'servers' or 'servers_env'"),
            ({"servers_env": "NATS_URL"}, "exactly one of 'servers' or 'servers_env'"),
            ({"servers": "nats://u:p@127.0.0.1:4222"}, "must not carry credentials"),
            ({"servers": "nats://u@127.0.0.1:4222"}, "must not carry credentials"),
            # A `/`, `?` or `#` in the password ends urlsplit's authority before the `@`.
            ({"servers": "nats://u:pa/ss@127.0.0.1:4222"}, "must not carry credentials"),
            ({"servers": "nats://u:p?x@127.0.0.1:4222"}, "must not carry credentials"),
            ({"servers": "nats://u:p#x@127.0.0.1:4222"}, "must not carry credentials"),
            ({"servers": "nats://127.0.0.1:bad"}, "malformed"),
            ({"servers": "nats://127.0.0.1:70000"}, "malformed"),
            # nats-py's websocket transport needs aiohttp, which the extra does not install.
            ({"servers": "ws://127.0.0.1:4222"}, "URL with a host"),
            ({"servers": "wss://127.0.0.1:4222"}, "URL with a host"),
            ({"servers": "http://127.0.0.1:4222"}, "URL with a host"),
            ({"servers": "nats://"}, "URL with a host"),
            ({"servers": " , "}, "no NATS server URL"),
            ({"bucket": "ci.status"}, "is not a bucket name"),
            ({"bucket": "ci status"}, "is not a bucket name"),
            ({"bucket": "ci-status\n"}, "is not a bucket name"),
            ({"value_fields": []}, "at least one field"),
            ({"value_fields": ["state", "state"]}, "more than once"),
            ({"value_fields": ["state", " "]}, "must not be blank"),
            ({"monotonic_field": "updated_at"}, "must be one of value_fields"),
            ({"key_template": "  "}, "must not be blank"),
            ({"password_env": ""}, "must not be blank"),
            ({"agent_readable": True}, "agent_readable is not supported"),
        ],
    )
    def test_structural_errors_fail_at_load(self, overrides, message, write_config):
        with pytest.raises(ConfigError, match=message):
            load_config(write_config(config_with(sink_spec(**overrides))))

    def test_credential_error_does_not_echo_the_url(self, write_config):
        spec = sink_spec(servers="nats://doorman:hunter2-secret@127.0.0.1:4222")
        with pytest.raises(ConfigError) as info:
            load_config(write_config(config_with(spec)))
        assert "hunter2-secret" not in str(info.value)

    @pytest.mark.parametrize(
        "url",
        [
            "nats://doorman:hunter2/secret@127.0.0.1:4222",
            "nats://doorman:hunter2#secret@127.0.0.1:4222",
            # urlsplit's own NFKC check raises a ValueError that quotes the netloc.
            "nats://hunter2\uff03secret.example:4222",
            "nats://hunter2-secret.example:99999",
        ],
    )
    def test_no_url_error_echoes_the_url(self, url, write_config):
        with pytest.raises(ConfigError) as info:
            load_config(write_config(config_with(sink_spec(servers=url))))
        assert "hunter2" not in str(info.value)

    def test_a_missing_extra_is_a_load_error(self, monkeypatch, write_config):
        import importlib.util

        real = importlib.util.find_spec
        monkeypatch.setattr(
            importlib.util, "find_spec", lambda name, *a: None if name == "nats" else real(name, *a)
        )
        with pytest.raises(ConfigError, match=r"needs the 'nats' extra"):
            load_config(write_config(config_with(sink_spec())))

    def test_servers_env_and_both_credentials_are_secret_names(self):
        config = Config.model_validate(
            config_with(sink_spec(servers=None, servers_env="NATS_DOORMAN_URL"))
        )
        assert {"NATS_DOORMAN_URL", "NATS_DOORMAN_USER", "NATS_DOORMAN_PASSWORD"} <= (
            config.required_env_names()
        )

    def test_an_unset_password_disables_the_sink(self):
        config = Config.model_validate(config_with(sink_spec()))
        state = resolve(
            config, {"GITEA_WEBHOOK_SECRET": "s" * 32, "NATS_DOORMAN_USER": "doorman"}
        ).sinks["kv"]
        assert state.enabled is False
        assert "NATS_DOORMAN_PASSWORD" in state.disabled_reason

    def test_health_reports_the_disabled_sink_and_why(self):
        from fastapi.testclient import TestClient

        from webhook_doorman.app import create_app

        async def ingest(event):  # pragma: no cover - not called
            return {}

        config = Config.model_validate(config_with(sink_spec()))
        env = {"GITEA_WEBHOOK_SECRET": "s" * 32, "NATS_DOORMAN_USER": "doorman"}
        client = TestClient(create_app(config=config, env=env, ingest=ingest))
        entry = client.get("/health").json()["sinks"]["kv"]
        assert entry["enabled"] is False
        assert "NATS_DOORMAN_PASSWORD" in entry["reason"]

    def test_the_stale_counter_exists_at_zero_for_a_guarded_sink(self):
        from fastapi.testclient import TestClient

        from webhook_doorman.app import create_app

        async def ingest(event):  # pragma: no cover - not called
            return {}

        METRICS.reset()
        config = Config.model_validate(config_with(sink_spec()))
        client = TestClient(create_app(config=config, env={}, ingest=ingest))
        assert 'webhook_doorman_sink_stale_total{sink="kv"} 0' in client.get("/metrics").text


# -- unit: delivery that never reaches a server ---------------------------------------------


# Low-entropy on purpose: gitleaks' generic-api-key reads a high-entropy value next to a
# `PASSWORD` key as a credential, and this repo allowlists fixtures by value, not by path.
SECRETS = {"NATS_DOORMAN_USER": "doorman", "NATS_DOORMAN_PASSWORD": "notasecretnotasecret"}


def unit_sink(**overrides) -> NatsKvSink_:
    spec = NatsKvSink.model_validate(sink_spec(**overrides))
    return NatsKvSink_(spec, dict(SECRETS), timeout_seconds=1.0)


STATUS_CONTEXT = parse("gitea", json.dumps(GITEA_STATUS).encode(), {"x-gitea-event": "status"})


class TestRefusedBeforeConnecting:
    """These fail before any connection is attempted, so `servers` is never dialled."""

    @pytest.mark.parametrize("context_value", ["ci/*", "ci/>", "ci build", "ci..x", "ci\nx", ""])
    async def test_a_hostile_context_cannot_aim_the_write(self, context_value):
        sink = unit_sink()
        context = {**STATUS_CONTEXT.context, "context": context_value}
        with pytest.raises(PermanentSinkError, match="rendered key"):
            await sink.deliver(context, None)
        assert sink._nc is None

    async def test_a_template_that_renders_a_wildcard_is_refused(self):
        sink = unit_sink(key_template="sha.{{ repo }}.*")
        with pytest.raises(PermanentSinkError, match="characters outside"):
            await sink.deliver(STATUS_CONTEXT.context, None)

    async def test_a_tag_push_renders_an_empty_token_and_is_refused(self):
        payload = {**GITEA_PUSH, "ref": "refs/tags/v1"}
        context = parse("gitea", json.dumps(payload).encode(), {"x-gitea-event": "push"}).context
        sink = unit_sink(
            key_template="head.{{ repo }}.{{ branch }}",
            value_fields=["after"],
            monotonic_field=None,
        )
        with pytest.raises(PermanentSinkError, match="empty token"):
            await sink.deliver(context, None)

    async def test_a_missing_monotonic_value_is_permanent(self):
        sink = unit_sink()
        with pytest.raises(PermanentSinkError, match="not a number"):
            await sink.deliver({**STATUS_CONTEXT.context, "status_id": None}, None)

    @pytest.mark.parametrize("mark", [True, "7", float("nan"), float("inf")])
    async def test_a_non_numeric_monotonic_value_is_permanent(self, mark):
        sink = unit_sink(value_fields=["state", "status_id"])
        with pytest.raises(PermanentSinkError):
            await sink.deliver({**STATUS_CONTEXT.context, "status_id": mark}, None)

    async def test_an_unserialisable_value_is_permanent(self):
        sink = unit_sink(monotonic_field=None)
        with pytest.raises(PermanentSinkError, match="not JSON-serialisable"):
            await sink.deliver({**STATUS_CONTEXT.context, "state": object()}, None)

    async def test_credentials_in_servers_env_are_refused_without_echoing_them(self):
        spec = NatsKvSink.model_validate(sink_spec(servers=None, servers_env="NATS_URL"))
        secrets = {**SECRETS, "NATS_URL": "nats://doorman:hunter2-secret@127.0.0.1:4222"}
        sink = NatsKvSink_(spec, secrets, timeout_seconds=1.0)
        with pytest.raises(PermanentSinkError) as info:
            await sink.deliver(STATUS_CONTEXT.context, None)
        assert "hunter2-secret" not in str(info.value)
        assert "NATS_URL" in str(info.value)

    async def test_an_unset_servers_env_is_permanent(self):
        spec = NatsKvSink.model_validate(sink_spec(servers=None, servers_env="NATS_URL"))
        sink = NatsKvSink_(spec, dict(SECRETS), timeout_seconds=1.0)
        with pytest.raises(PermanentSinkError, match="no NATS server URL"):
            await sink.deliver(STATUS_CONTEXT.context, None)

    async def test_unset_credentials_never_connect_anonymously(self):
        spec = NatsKvSink.model_validate(sink_spec())
        sink = NatsKvSink_(spec, {"NATS_DOORMAN_USER": "doorman"}, timeout_seconds=1.0)
        with pytest.raises(PermanentSinkError, match="credentials are unset"):
            await sink.deliver(STATUS_CONTEXT.context, None)

    def test_build_sink_passes_the_delivery_timeout(self):
        spec = NatsKvSink.model_validate(sink_spec())
        sink = build_sink(spec, dict(SECRETS), timeout_seconds=3.5)
        assert isinstance(sink, NatsKvSink_)
        assert sink.timeout == 3.5

    async def test_the_engine_builds_the_sink_with_the_configured_timeout(self, tmp_path):
        raw = config_with(sink_spec())
        raw["delivery"] = {"timeout_seconds": 3.5}
        env = {"GITEA_WEBHOOK_SECRET": "s" * 32, **SECRETS}
        engine = Engine(
            resolve(Config.model_validate(raw), env), store=SqliteStore(tmp_path / "t.db")
        )
        await engine.start()
        try:
            assert engine._sinks["kv"].timeout == 3.5
        finally:
            await engine.stop()

    async def test_a_long_refused_key_is_quoted_only_in_part(self):
        sink = unit_sink()
        context = {**STATUS_CONTEXT.context, "context": "x" * 300 + " y"}
        with pytest.raises(PermanentSinkError) as info:
            await sink.deliver(context, None)
        assert "x" * 81 not in str(info.value)
        assert len(str(info.value)) < 200


class TestErrorTranslation:
    """The mapping from nats-py's exceptions onto retryable and permanent.

    The cases a real server produces are covered again end to end below. These pin the rest,
    which a test server cannot be made to emit on demand.
    """

    @pytest.mark.parametrize(
        ("exc", "permanent", "text"),
        [
            (lambda: nats.js.errors.ServiceUnavailableError(), False, "JetStream unavailable"),
            (lambda: nats.js.errors.ServerError(), False, "JetStream unavailable"),
            (lambda: nats.js.errors.NoStreamResponseError(), False, "JetStream unavailable"),
            (lambda: nats.js.errors.BadRequestError(description="sealed"), True, "sealed"),
            (lambda: nats.js.errors.InvalidKeyError(), True, "InvalidKeyError"),
            (lambda: nats.js.errors.BadBucketError(), True, "BadBucketError"),
            (lambda: nats.errors.MaxPayloadError(), True, "max_payload"),
            (lambda: nats.errors.NoServersError(), False, "connection failed"),
            (lambda: nats.errors.ConnectionClosedError(), False, "connection failed"),
            (lambda: nats.errors.NoRespondersError(), False, "connection failed"),
            (lambda: ConnectionResetError(), False, "connection failed"),
            (lambda: nats.errors.TimeoutError(), False, "timeout"),
            (lambda: TimeoutError(), False, "timeout"),
            (lambda: RuntimeError("?"), False, "unexpected RuntimeError"),
        ],
    )
    def test_mapping(self, exc, permanent, text):
        sink = unit_sink()
        result = sink._translate(exc(), time.monotonic())
        assert isinstance(result, PermanentSinkError) is permanent
        assert isinstance(result, SinkError)
        assert text in str(result)

    def test_a_timeout_after_a_violation_is_permanent(self):
        sink = unit_sink()
        started = time.monotonic()
        sink._violation = (started + 0.01, "nats: permissions violation for publish to x")
        result = sink._translate(nats.errors.TimeoutError(), started)
        assert isinstance(result, PermanentSinkError)
        assert "permissions violation" in str(result)

    def test_server_text_is_bounded_in_the_reason_and_the_log(self, capsys):
        sink = unit_sink()
        started = time.monotonic()
        key = "k" * 1000
        long = VIOLATION_PUT.format(key=key)
        asyncio.run(sink._on_error(nats.errors.Error(long)))
        result = sink._translate(nats.errors.TimeoutError(), started - 1, key)
        assert isinstance(result, PermanentSinkError)
        assert len(str(result)) < 300
        assert "k" * 300 not in capsys.readouterr().out
        api = sink._translate(nats.js.errors.BadRequestError(description="d" * 5000), started)
        assert len(str(api)) < 300

    @pytest.mark.parametrize("form", [VIOLATION_PUT, VIOLATION_DIRECT_GET])
    def test_a_violation_on_another_key_does_not_make_this_timeout_permanent(self, form):
        """Deliveries share the connection, so the violation may be a concurrent one's."""
        sink = unit_sink()
        started = time.monotonic()
        sink._violation = (started + 0.01, form.format(key="sha.other"))
        mine = sink._translate(nats.errors.TimeoutError(), started, "sha.mine")
        assert not isinstance(mine, PermanentSinkError)
        # A key that is a prefix, or a suffix, of the refused one is not the refused one.
        prefix = sink._translate(nats.errors.TimeoutError(), started, "sha.oth")
        assert not isinstance(prefix, PermanentSinkError)
        suffix = sink._translate(nats.errors.TimeoutError(), started, "other")
        assert not isinstance(suffix, PermanentSinkError)
        theirs = sink._translate(nats.errors.TimeoutError(), started, "sha.other")
        assert isinstance(theirs, PermanentSinkError)

    @pytest.mark.parametrize(
        "text",
        [
            VIOLATION_PUT.format(key="head.acme/widgets.main"),
            # The server's own spelling, should a client version stop folding it.
            'Permissions Violation for Publish to "$KV.ci-status.head.Acme/Widgets.Main"',
        ],
        ids=["client-folded", "server-case"],
    )
    def test_the_match_ignores_case(self, text):
        """nats-py lowercases the server's text, so a mixed-case key still matches its own."""
        sink = unit_sink()
        started = time.monotonic()
        sink._violation = (started + 0.01, text)
        result = sink._translate(nats.errors.TimeoutError(), started, "head.Acme/Widgets.Main")
        assert isinstance(result, PermanentSinkError)
        other = sink._translate(nats.errors.TimeoutError(), started, "head.Acme/Widgets.Dev")
        assert not isinstance(other, PermanentSinkError)

    def test_the_longest_direct_get_violation_still_matches_its_key(self):
        """The kept text covers a maximal key behind a long bucket name, written twice."""
        bucket = "b" * 600
        sink = unit_sink(bucket=bucket)
        started = time.monotonic()
        key = "k" * 1024
        text = VIOLATION_DIRECT_GET.format(key=key).replace("ci-status", bucket)
        assert len(text) > 2 * 1024  # longer than a window sized for the key alone
        asyncio.run(sink._on_error(nats.errors.Error(text)))
        result = sink._translate(nats.errors.TimeoutError(), started - 1, key)
        assert isinstance(result, PermanentSinkError)

    def test_a_violation_naming_no_key_is_connection_wide(self):
        sink = unit_sink()
        started = time.monotonic()
        text = 'nats: permissions violation for publish to "$js.api.stream.msg.get.kv_ci-status"'
        sink._violation = (started + 0.01, text)
        result = sink._translate(nats.errors.TimeoutError(), started, "sha.mine")
        assert isinstance(result, PermanentSinkError)

    def test_an_old_violation_does_not_make_a_timeout_permanent(self):
        sink = unit_sink()
        sink._violation = (time.monotonic() - 60, "nats: permissions violation for publish to x")
        result = sink._translate(nats.errors.TimeoutError(), time.monotonic())
        assert not isinstance(result, PermanentSinkError)


class TestEngineClosesConnectedSinks:
    async def test_stop_calls_aclose_and_survives_one_that_raises(self, tmp_path):
        config = Config.model_validate(config_with(sink_spec()))
        engine = Engine(resolve(config, {}), store=SqliteStore(tmp_path / "e.db"))
        await engine.start()
        closed = []

        class Closes:
            async def aclose(self):
                closed.append("ok")

        class Raises:
            async def aclose(self):
                raise RuntimeError("boom")

        class Plain:
            pass

        engine._sinks = {"a": Raises(), "b": Closes(), "c": Plain()}
        await engine.stop()
        assert closed == ["ok"]
        assert engine._sinks == {}

    async def test_a_stalled_close_is_bounded_and_logged(self, capsys):
        sink = unit_sink()

        class Stalls:
            is_closed = False

            async def close(self):
                await asyncio.sleep(3600)

        sink._nc = Stalls()
        started = time.monotonic()
        await sink.aclose()
        assert time.monotonic() - started < 3
        assert sink._nc is None
        assert "nats_kv_close_failed" in capsys.readouterr().out

    async def test_a_failed_connect_closes_its_client(self, monkeypatch):
        import nats as nats_mod

        closed = []

        class Fails:
            is_closed = False

            async def connect(self, **kwargs):
                raise nats_mod.errors.NoServersError()

            async def close(self):
                closed.append(True)

        monkeypatch.setattr(nats_mod, "NATS", Fails)
        sink = unit_sink()
        with pytest.raises(SinkError, match="connection failed"):
            await sink.deliver(STATUS_CONTEXT.context, None)
        assert closed == [True]

    async def test_aclose_before_any_delivery_is_a_no_op(self):
        sink = unit_sink()
        await sink.aclose()
        await sink.aclose()
        assert sink._nc is None


# -- integration: a real nats-server -------------------------------------------------------


def _server_binary() -> str | None:
    return os.environ.get("NATS_SERVER_BIN") or shutil.which("nats-server")


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _server_config(port: int, store: Path) -> str:
    def user(name: str, permissions: dict | None) -> str:
        perms = f", permissions: {json.dumps(permissions)}" if permissions else ""
        return f'{{ user: "{name}", password: "{USERS[name]}"{perms} }}'

    users = [
        user("admin", None),
        user("doorman-direct", doorman_permissions(DIRECT_BUCKET, direct=True)),
        user("doorman-plain", doorman_permissions(PLAIN_BUCKET, direct=False)),
        user(
            "deny-one",
            {
                "publish": {
                    **doorman_permissions(DIRECT_BUCKET, direct=True)["publish"],
                    "deny": [
                        f"$KV.{DIRECT_BUCKET}.{DENIED_KEY}",
                        f"$JS.API.DIRECT.GET.KV_{DIRECT_BUCKET}.$KV.{DIRECT_BUCKET}.{DENIED_KEY}",
                    ],
                },
                "subscribe": {"allow": ["_INBOX.>"]},
            },
        ),
        user(
            "lookup-only",
            {
                "publish": {"allow": [f"$JS.API.STREAM.INFO.KV_{DIRECT_BUCKET}"]},
                "subscribe": {"allow": ["_INBOX.>"]},
            },
        ),
    ]
    return (
        f"listen: 127.0.0.1:{port}\n"
        f'jetstream {{ store_dir: "{store}" }}\n'
        f"authorization {{ users: [ {', '.join(users)} ] }}\n"
    )


class Server:
    def __init__(self, binary: str, root: Path) -> None:
        self.binary = binary
        self.root = root
        self.port = _free_port()
        self.url = f"nats://127.0.0.1:{self.port}"
        self.log = root / "trace.log"
        self.proc: subprocess.Popen | None = None

    def start(self) -> None:
        conf = self.root / "server.conf"
        conf.write_text(_server_config(self.port, self.root / "js"))
        # -DV traces every protocol line, which `test_trace_uses_every_granted_subject` reads.
        self.proc = subprocess.Popen(
            [self.binary, "-c", str(conf), "-DV", "-l", str(self.log)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            with socket.socket() as s:
                if s.connect_ex(("127.0.0.1", self.port)) == 0:
                    return
            time.sleep(0.05)
        self.stop()
        raise RuntimeError("nats-server did not start listening")

    def stop(self) -> None:
        if self.proc is not None:
            self.proc.terminate()
            self.proc.wait(timeout=10)
            self.proc = None


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    binary = _server_binary()
    if binary is None:
        if os.environ.get("DOORMAN_REQUIRE_NATS") == "1":
            pytest.fail("DOORMAN_REQUIRE_NATS=1 but no nats-server (set NATS_SERVER_BIN)")
        pytest.skip("no nats-server binary; set NATS_SERVER_BIN to run the integration tests")
    srv = Server(binary, tmp_path_factory.mktemp("nats"))
    srv.start()
    yield srv
    srv.stop()


@pytest.fixture
async def admin(server):
    """An admin connection with both buckets freshly created. Never the sink's user."""
    nc = await nats.connect(server.url, user="admin", password=USERS["admin"], name="test-admin")
    js = nc.jetstream()
    for bucket, direct in ((DIRECT_BUCKET, True), (PLAIN_BUCKET, False)):
        with contextlib.suppress(nats.js.errors.NotFoundError):
            await js.delete_key_value(bucket)
        await js.create_key_value(bucket=bucket, history=1, direct=direct)
    yield js
    await nc.close()


def live_sink(server, *, bucket=DIRECT_BUCKET, user="doorman-direct", **overrides) -> NatsKvSink_:
    spec = NatsKvSink.model_validate(sink_spec(servers=server.url, bucket=bucket, **overrides))
    secrets = {"NATS_DOORMAN_USER": user, "NATS_DOORMAN_PASSWORD": USERS.get(user, "wrong")}
    return NatsKvSink_(spec, secrets, timeout_seconds=1.0)


def status(**fields) -> dict:
    return {**STATUS_CONTEXT.context, **fields}


async def stored(js, bucket: str, key: str) -> tuple[dict, int]:
    entry = await (await js.key_value(bucket)).get(key)
    return json.loads(entry.value), entry.revision


KEY = "sha.acme/widgets.9f2c1e0b7a6d5c4b3a2918e7d6c5b4a3f2e1d0c9.ci/woodpecker/push/woodpecker"


@pytest.mark.parametrize(
    ("bucket", "user"), [(DIRECT_BUCKET, "doorman-direct"), (PLAIN_BUCKET, "doorman-plain")]
)
class TestGuardedPut:
    async def test_create_then_newer_update_then_stale_skip(self, server, admin, bucket, user):
        METRICS.reset()
        sink = live_sink(server, bucket=bucket, user=user)
        try:
            outcome = await sink.deliver(status(status_id=10, state="pending"), None)
            assert outcome.note is None
            assert await stored(admin, bucket, KEY) == ({"state": "pending", "status_id": 10}, 1)

            outcome = await sink.deliver(status(status_id=11, state="success"), None)
            assert outcome.note is None
            assert (await stored(admin, bucket, KEY))[0] == {"state": "success", "status_id": 11}

            # A retried `pending` arriving after the `success`: the case the guard exists for.
            outcome = await sink.deliver(status(status_id=10, state="pending"), None)
            assert outcome.note == "stale: kept rev 2"
            assert (await stored(admin, bucket, KEY))[0]["state"] == "success"

            # Equal is stale too: a duplicate delivery changes nothing.
            outcome = await sink.deliver(status(status_id=11, state="failure"), None)
            assert outcome.note == "stale: kept rev 2"
            assert 'webhook_doorman_sink_stale_total{sink="kv"} 2' in METRICS.render(version="t")
        finally:
            await sink.aclose()

    async def test_value_is_json_built_from_the_named_fields(self, server, admin, bucket, user):
        sink = live_sink(
            server,
            bucket=bucket,
            user=user,
            value_fields=["state", "description", "status_id"],
        )
        try:
            await sink.deliver(status(description='He said "no"\nthen left — ok'), None)
            value, _ = await stored(admin, bucket, KEY)
            assert value == {
                "state": "success",
                "description": 'He said "no"\nthen left — ok',
                "status_id": 4211,
            }
        finally:
            await sink.aclose()


class TestPut:
    async def test_unguarded_put_overwrites(self, server, admin):
        sink = live_sink(
            server,
            key_template="head.{{ repo }}.{{ branch }}",
            value_fields=["after", "pusher"],
            monotonic_field=None,
        )
        push = parse("gitea", json.dumps(GITEA_PUSH).encode(), {"x-gitea-event": "push"}).context
        try:
            await sink.deliver(push, None)
            await sink.deliver({**push, "after": "abc"}, None)
            value, revision = await stored(admin, DIRECT_BUCKET, "head.acme/widgets.main")
            assert value == {"after": "abc", "pusher": "alice"}
            assert revision == 2
        finally:
            await sink.aclose()

    async def test_a_stored_value_this_sink_did_not_write_is_replaced(self, server, admin):
        kv = await admin.key_value(DIRECT_BUCKET)
        await kv.put(KEY, b"not json")
        sink = live_sink(server)
        try:
            assert (await sink.deliver(status(status_id=1), None)).note is None
            assert (await stored(admin, DIRECT_BUCKET, KEY))[0]["status_id"] == 1
        finally:
            await sink.aclose()

    async def test_a_stored_nan_does_not_freeze_the_key(self, server, admin):
        # `json.loads` reads NaN, and every comparison with NaN is false. Read as a number it
        # would make the guard compare against a value nothing is greater than or equal to.
        kv = await admin.key_value(DIRECT_BUCKET)
        await kv.put(KEY, b'{"status_id": NaN}')
        sink = live_sink(server)
        try:
            assert (await sink.deliver(status(status_id=1), None)).note is None
            assert (await stored(admin, DIRECT_BUCKET, KEY))[0]["status_id"] == 1
        finally:
            await sink.aclose()

    async def test_a_deleted_key_is_recreated(self, server, admin):
        kv = await admin.key_value(DIRECT_BUCKET)
        await kv.put(KEY, b'{"status_id": 99}')
        await kv.delete(KEY)
        sink = live_sink(server)
        try:
            assert (await sink.deliver(status(status_id=1), None)).note is None
            assert (await stored(admin, DIRECT_BUCKET, KEY))[0]["status_id"] == 1
        finally:
            await sink.aclose()


class _Interjecting:
    """Wrap a bucket handle so another writer gets in between this sink's read and its write."""

    def __init__(self, kv, interject, times: int) -> None:
        self._kv = kv
        self._interject = interject
        self._times = times

    async def get(self, key):
        entry = await self._kv.get(key)
        if self._times:
            self._times -= 1
            await self._interject()
        return entry

    def __getattr__(self, name):
        return getattr(self._kv, name)


class TestRevisionConflict:
    async def _sink_with_interjection(self, server, admin, value: bytes, times: int):
        kv = await admin.key_value(DIRECT_BUCKET)
        await kv.put(KEY, b'{"status_id": 5}')
        sink = live_sink(server)
        real = await sink._bucket()

        async def interject():
            await kv.put(KEY, value)

        sink._kv = _Interjecting(real, interject, times)
        return sink

    async def test_one_conflict_rereads_and_respects_the_newer_value(self, server, admin):
        sink = await self._sink_with_interjection(server, admin, b'{"status_id": 50}', times=1)
        try:
            outcome = await sink.deliver(status(status_id=20), None)
            assert outcome.note is not None and outcome.note.startswith("stale")
            assert (await stored(admin, DIRECT_BUCKET, KEY))[0]["status_id"] == 50
        finally:
            await sink.aclose()

    async def test_one_conflict_with_an_older_value_still_writes(self, server, admin):
        sink = await self._sink_with_interjection(server, admin, b'{"status_id": 6}', times=1)
        try:
            assert (await sink.deliver(status(status_id=20), None)).note is None
            assert (await stored(admin, DIRECT_BUCKET, KEY))[0]["status_id"] == 20
        finally:
            await sink.aclose()

    async def test_two_conflicts_are_retryable(self, server, admin):
        sink = await self._sink_with_interjection(server, admin, b'{"status_id": 6}', times=2)
        try:
            with pytest.raises(SinkError, match="compare-and-set") as info:
                await sink.deliver(status(status_id=20), None)
            assert not isinstance(info.value, PermanentSinkError)
        finally:
            await sink.aclose()

    async def test_a_create_race_rereads(self, server, admin):
        kv = await admin.key_value(DIRECT_BUCKET)
        sink = live_sink(server)
        real = await sink._bucket()
        calls = {"n": 0}

        class CreateRace:
            async def get(self, key):
                calls["n"] += 1
                if calls["n"] == 1:
                    await kv.put(key, b'{"status_id": 1}')  # lands after our read missed
                    raise nats.js.errors.KeyNotFoundError
                return await real.get(key)

            def __getattr__(self, name):
                return getattr(real, name)

        sink._kv = CreateRace()
        try:
            assert (await sink.deliver(status(status_id=2), None)).note is None
            assert (await stored(admin, DIRECT_BUCKET, KEY))[0]["status_id"] == 2
        finally:
            await sink.aclose()


class TestFailures:
    async def test_a_missing_bucket_retries_and_is_never_created(self, server, admin):
        # As `admin`, who could create it: the sink must not, whatever its user may do.
        sink = live_sink(server, bucket="ci-missing", user="admin")
        try:
            with pytest.raises(SinkError, match="'ci-missing' does not exist") as info:
                await sink.deliver(status(), None)
            assert not isinstance(info.value, PermanentSinkError)
        finally:
            await sink.aclose()
        with pytest.raises(nats.js.errors.BucketNotFoundError):
            await admin.key_value("ci-missing")

    async def test_bad_credentials_are_permanent(self, server, admin):
        sink = live_sink(server, user="nobody")
        with pytest.raises(PermanentSinkError, match="refused the credentials") as info:
            await sink.deliver(status(), None)
        assert "wrong" not in str(info.value)

    async def test_a_permissions_violation_is_permanent_not_a_slow_server(self, server, admin):
        sink = live_sink(server, user="lookup-only")
        try:
            with pytest.raises(PermanentSinkError, match="permissions violation"):
                await sink.deliver(status(), None)
        finally:
            await sink.aclose()

    @pytest.mark.parametrize("guard", ["status_id", None], ids=["guarded-get", "put"])
    async def test_a_denied_key_does_not_make_a_permitted_key_permanent(self, server, admin, guard):
        """Two deliveries on one connection, one key denied: only that one is permanent.

        The permitted key's own timeout is simulated, since a server can't be made to stall one
        subject, but against the violation text the real server and client just produced.
        """
        sink = live_sink(
            server, user="deny-one", key_template="t.{{ state }}", monotonic_field=guard
        )
        try:
            started = time.monotonic()
            denied, permitted = await asyncio.gather(
                sink.deliver(status(state="denied", status_id=1), None),
                sink.deliver(status(state="ok", status_id=1), None),
                return_exceptions=True,
            )
            assert isinstance(denied, PermanentSinkError), denied
            assert "permissions violation" in str(denied)
            assert not isinstance(permitted, BaseException), permitted
            assert sink._violation is not None
            text = sink._violation[1]
            form = VIOLATION_PUT if guard is None else VIOLATION_DIRECT_GET
            assert text == form.format(key=DENIED_KEY).replace("ci-status", DIRECT_BUCKET)
            slow = sink._translate(nats.errors.TimeoutError(), started, "t.ok")
            assert not isinstance(slow, PermanentSinkError)
        finally:
            await sink.aclose()

    async def test_no_server_is_retryable_and_fast(self):
        spec = NatsKvSink.model_validate(sink_spec(servers=f"nats://127.0.0.1:{_free_port()}"))
        sink = NatsKvSink_(spec, dict(SECRETS), timeout_seconds=1.0)
        started = time.monotonic()
        with pytest.raises(SinkError, match="connection failed") as info:
            await sink.deliver(status(), None)
        assert not isinstance(info.value, PermanentSinkError)
        # nats-py retries a refused connect until `max_reconnect_attempts`, and 0 means for ever.
        assert time.monotonic() - started < 5
        assert info.value.latency_ms >= 0


class TestConnectionLifecycle:
    async def test_one_connection_is_reused(self, server, admin):
        sink = live_sink(server)
        try:
            await sink.deliver(status(status_id=1), None)
            first = sink._nc
            await sink.deliver(status(status_id=2), None)
            assert sink._nc is first
        finally:
            await sink.aclose()
        assert first.is_closed

    async def test_a_closed_connection_is_replaced_on_the_next_delivery(self, server, admin):
        sink = live_sink(server)
        try:
            await sink.deliver(status(status_id=1), None)
            first = sink._nc
            await first.close()
            await sink.deliver(status(status_id=2), None)
            assert sink._nc is not first
            assert (await stored(admin, DIRECT_BUCKET, KEY))[0]["status_id"] == 2
        finally:
            await sink.aclose()

    async def test_concurrent_first_deliveries_open_one_connection(self, server, admin):
        sink = live_sink(server, monotonic_field=None, value_fields=["state"])
        real_connect = sink._connect
        opened = []

        async def counting_connect():
            opened.append(1)
            return await real_connect()

        sink._connect = counting_connect
        try:
            # The engine delivers a claimed batch with `asyncio.gather`, so this is the shape of
            # the first batch after startup.
            await asyncio.gather(*(sink.deliver(status(), None) for _ in range(8)))
        finally:
            await sink.aclose()
        assert opened == [1]


class TestEndToEnd:
    async def test_a_gitea_status_reaches_the_bucket_through_the_engine(
        self, server, admin, tmp_path
    ):
        spec = sink_spec(servers=server.url, bucket=DIRECT_BUCKET)
        raw = config_with(spec)
        # The engine's own loop must not claim the delivery before `run_once()` does (the same
        # reason test_engine.py sets 3600 s).
        raw["delivery"] = {"poll_interval_seconds": 3600}
        config = Config.model_validate(raw)
        env = {
            "GITEA_WEBHOOK_SECRET": "s" * 32,
            "NATS_DOORMAN_USER": "doorman-direct",
            "NATS_DOORMAN_PASSWORD": USERS["doorman-direct"],
        }
        engine = Engine(resolve(config, env), store=SqliteStore(tmp_path / "e2e.db"))
        await engine.start()
        try:
            parsed = parse("gitea", json.dumps(GITEA_STATUS).encode(), {"x-gitea-event": "status"})
            await engine.ingest(
                InboundEvent(
                    source="gitea",
                    delivery_id="11111111-2222-3333-4444-555555555555",
                    event_type=parsed.event_type,
                    summary=parsed.summary,
                    headers={},
                    body=json.dumps(GITEA_STATUS).encode(),
                    payload=GITEA_STATUS,
                    context=parsed.context,
                    untrusted_fields=parsed.untrusted_fields,
                    sinks=["kv"],
                )
            )
            assert await engine.run_once() == 1
            value, _ = await stored(admin, DIRECT_BUCKET, KEY)
            assert value == {"state": "success", "status_id": 4211}
            sink = engine._sinks["kv"]
        finally:
            await engine.stop()
        assert sink._nc is None


class TestPermissionsTrace:
    async def test_trace_uses_every_granted_subject(self, server, admin):
        """Every subject the README grants was published to, so the list holds nothing spare.

        Sufficiency is proved by every test above passing as these users. This is the other
        half: run a guarded create, update and stale read on each bucket kind, then read the
        server's protocol trace for this sink's connections.
        """
        for bucket, user in ((DIRECT_BUCKET, "doorman-direct"), (PLAIN_BUCKET, "doorman-plain")):
            sink = live_sink(server, bucket=bucket, user=user)
            try:
                for mark in (1, 2, 1):
                    await sink.deliver(status(status_id=mark), None)
            finally:
                await sink.aclose()
        await asyncio.sleep(0.2)  # the trace is written asynchronously

        published = set()
        for line in server.log.read_text().splitlines():
            # The server tags each traced line with the account and user it came from.
            if '"$G/user:doorman-' in line and "<<- [" in line and "PUB " in line:
                command = line.split("<<- [", 1)[1]
                published.add(command.split()[1])

        for bucket, direct in ((DIRECT_BUCKET, True), (PLAIN_BUCKET, False)):
            for pattern in doorman_permissions(bucket, direct=direct)["publish"]["allow"]:
                prefix = pattern.removesuffix(">")
                assert any(
                    subject == pattern or (pattern.endswith(">") and subject.startswith(prefix))
                    for subject in published
                ), f"{pattern} was granted but never used"


def test_readme_lists_the_permissions_this_suite_grants():
    readme = (Path(__file__).parent.parent / "README.md").read_text(encoding="utf-8")
    for direct in (True, False):
        perms = doorman_permissions("<bucket>", direct=direct)
        for subject in (*perms["publish"]["allow"], *perms["subscribe"]["allow"]):
            assert subject in readme, f"README.md does not list {subject}"
