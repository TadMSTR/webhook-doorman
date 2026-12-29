"""The `nats_kv` sink: one key per event in a NATS JetStream key-value bucket.

The only sink that is not HTTP, and the only one that holds a connection of its own. It ignores
the shared `httpx.AsyncClient` the engine hands every sink, opens one NATS connection lazily on
its first delivery, reuses it, and closes it from `Engine.stop` through `aclose()`.

Three decisions carry the weight here.

* **The rendered key is validated, never repaired.** `key_template` interpolates fields a
  producer chose: a repository name, a status context, a branch. A key that is not a plain,
  well-formed KV key (a wildcard, an empty token, a character outside the set) is a permanent
  failure, so it lands in the DLQ with the reason. Mapping bad characters to `_` would write the
  event under a different key than the one its fields name, silently, and possibly onto a key
  that already belongs to something else. **Validation does not make keys unique.** `.` is both
  the token separator and legal inside a field, so two different sets of fields can render one
  key (`acme/my` + `lib.main` and `acme/my.lib` + `main`). A key is only as trustworthy as every
  producer that can write the fields it is made of.
* **The value is built, not templated.** `json.dumps` of the named fields. A quote or a newline
  in a status description cannot corrupt the record.
* **The bucket is never created**, and nothing here holds the rights to create one.

Connection behaviour, measured against nats-py 2.17 rather than assumed: its initial connect
retries each server until it has failed more than `max_reconnect_attempts` times, *whatever
`allow_reconnect` says*, and treats `0` or `-1` as "for ever". So the connect is bounded with
`max_reconnect_attempts=1` and an outer timeout, and reconnecting is off. A dropped connection
closes the client, the next delivery opens a new one, and any delivery caught in between fails
retryably. The engine's backoff then does the job a reconnect loop would.

A **permissions violation** is not an exception in nats-py. The server answers the publish with
`-ERR`, the client hands that to the error callback, and the request itself just times out. The
callback records it, so a timeout that followed one is reported as the permanent failure it is,
not retried five times as a slow server. The engine delivers concurrently over the one
connection, so a violation that names another key's subject is not this delivery's: only one
whose subject ends in this key's `$KV.<bucket>.<key>` (a put, or a direct get, which carries
the same subject as its suffix), or one that names no `$KV.` subject at all (a connection-wide
denial, or a plain `STREAM.MSG.GET` read), makes a timeout permanent. nats-py lowercases every
`-ERR` text before the callback sees it, so the match ignores case. Two keys that differ only in
case therefore share a violation, which fails towards the DLQ, where an event can be replayed.
"""

from __future__ import annotations

import asyncio
import json
import math
import re
import time
from typing import Any

import httpx
import structlog

from ..config import NatsKvSink, nats_server_urls
from ..errors import PermanentSinkError, SinkError
from ..metrics import METRICS
from ..templating import render, validate
from .base import DeliveryOutcome

log = structlog.get_logger(__name__)

#: A KV key, as NATS defines it. Matched with `fullmatch`: nats-py's own check uses `re.match`
#: with `$`, which accepts a trailing newline.
NATS_KEY_RE = re.compile(r"[-/_=.a-zA-Z0-9]+")
MAX_KEY_BYTES = 1024

#: How much of a refused key is quoted back in the error. Producer-supplied, so kept short.
_KEY_ECHO_CHARS = 80

#: How much of the server's own error text reaches a stored reason or a log line. It quotes the
#: subject, so it carries a producer-chosen key; bounded like an HTTP sink's response excerpt.
_SERVER_TEXT_CHARS = 200

#: How much of a violation's text is kept to match against a delivery's subject, beyond the
#: longest key (`MAX_KEY_BYTES`) and the bucket name, which a direct get's subject carries twice
#: (`$JS.API.DIRECT.GET.KV_<bucket>.$KV.<bucket>.<key>`): the client's message prefix, the fixed
#: subject parts and the quotes. A text cut short loses its closing quote and matches no key.
#: Never logged or stored whole.
_VIOLATION_MATCH_SLACK = 256


def check_key(rendered: str) -> str | None:
    """Why `rendered` is not a usable KV key, or None if it is.

    The rules are the server's (a NATS subject token cannot be empty, and `*` and `>` are
    wildcards) plus `_kv`, the prefix nats-py and the Go client reserve for their own keys.
    """
    if not rendered:
        return "rendered key is empty"
    if len(rendered.encode("utf-8")) > MAX_KEY_BYTES:
        return f"rendered key is longer than {MAX_KEY_BYTES} bytes"
    if not NATS_KEY_RE.fullmatch(rendered):
        return "rendered key has characters outside [-/_=.a-zA-Z0-9]"
    if rendered.startswith(".") or rendered.endswith(".") or ".." in rendered:
        return "rendered key has an empty token (a leading, trailing or doubled '.')"
    if rendered.startswith("_kv"):
        return "rendered key starts with '_kv', which is reserved"
    return None


def _number(value: Any) -> float | int | None:
    """`value` if it is a finite JSON number, else None. A bool is not a number here."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    if isinstance(value, float) and not math.isfinite(value):
        return None
    return value


class NatsKvSink_:
    """Put one JSON value per event under a templated key."""

    def __init__(
        self, spec: NatsKvSink, secrets: dict[str, str], *, timeout_seconds: float = 10.0
    ) -> None:
        self.name = spec.name
        self.spec = spec
        self.secrets = secrets
        self.timeout = timeout_seconds
        validate(spec.key_template)
        self._lock = asyncio.Lock()
        self._nc: Any = None
        self._kv: Any = None
        # The last permissions violation the server reported on this sink's connection, and
        # when. Read by `_translate` to tell a refused publish from a slow one.
        self._violation: tuple[float, str] | None = None
        self._violation_chars = _VIOLATION_MATCH_SLACK + MAX_KEY_BYTES + 2 * len(spec.bucket)

    # -- delivery ----------------------------------------------------------------------

    async def deliver(self, context: dict[str, Any], client: httpx.AsyncClient) -> DeliveryOutcome:
        started = time.monotonic()
        key = render(self.spec.key_template, context)
        reason = check_key(key)
        if reason is not None:
            raise PermanentSinkError(f"{self.name}: {reason}: {key[:_KEY_ECHO_CHARS]!r}")

        fields = {name: context.get(name) for name in self.spec.value_fields}
        try:
            value = json.dumps(fields, ensure_ascii=False, allow_nan=False).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise PermanentSinkError(f"{self.name}: value is not JSON-serialisable: {exc}") from exc

        guard = self.spec.monotonic_field
        new_mark = None
        if guard is not None:
            new_mark = _number(fields.get(guard))
            if new_mark is None:
                # Writing it anyway would turn off the guard for this key; skipping it would drop
                # an event quietly. Neither is the operator's choice to have made by omission.
                raise PermanentSinkError(
                    f"{self.name}: monotonic_field {guard!r} is not a number in this event"
                )

        try:
            kv = await self._bucket()
            if guard is None:
                await kv.put(key, value)
                note = None
            else:
                note = await self._guarded_put(kv, key, value, guard, new_mark, started)
        except SinkError as exc:
            exc.latency_ms = _elapsed(started)
            raise
        except Exception as exc:
            raise self._translate(exc, started, key) from exc
        return DeliveryOutcome(response_code=None, latency_ms=_elapsed(started), note=note)

    async def _guarded_put(
        self, kv: Any, key: str, value: bytes, guard: str, new_mark: float, started: float
    ) -> str | None:
        """Write unless the stored value's `guard` is at least `new_mark`. One CAS retry."""
        from nats.js.errors import KeyNotFoundError, KeyWrongLastSequenceError

        for _ in range(2):
            try:
                entry = await kv.get(key)
            except KeyNotFoundError:
                entry = None

            if entry is None:
                try:
                    await kv.create(key, value)
                    return None
                except KeyWrongLastSequenceError:
                    continue  # created by a concurrent delivery since the read

            stored = _stored_mark(entry.value, guard)
            if stored is not None and new_mark <= stored:
                METRICS.increment("webhook_doorman_sink_stale_total", sink=self.name)
                log.info("nats_kv_stale", sink=self.name, kept_revision=entry.revision)
                return f"stale: kept rev {entry.revision}"
            try:
                await kv.update(key, value, last=entry.revision)
                return None
            except KeyWrongLastSequenceError:
                continue  # written by a concurrent delivery since the read
        raise SinkError(
            f"{self.name}: key changed under two consecutive compare-and-set attempts",
            latency_ms=_elapsed(started),
        )

    # -- connection --------------------------------------------------------------------

    async def _bucket(self) -> Any:
        """The bucket handle, connecting first if there is no open connection."""
        async with self._lock:
            if self._nc is not None and not self._nc.is_closed and self._kv is not None:
                return self._kv
            await self._close_quietly()
            self._nc = await self._connect()
            js = self._nc.jetstream(timeout=self.timeout)
            # `key_value` only looks the bucket up (one STREAM.INFO request). It never creates.
            self._kv = await js.key_value(self.spec.bucket)
            return self._kv

    async def _connect(self) -> Any:
        import nats

        raw = self.spec.servers or self.secrets.get(self.spec.servers_env or "", "")
        try:
            servers = nats_server_urls(raw)
        except ValueError as exc:
            where = "servers" if self.spec.servers else self.spec.servers_env
            raise PermanentSinkError(f"{self.name}: {where}: {exc}") from None
        user = self.secrets.get(self.spec.user_env, "")
        password = self.secrets.get(self.spec.password_env, "")
        if not user or not password:
            # Unreachable through `resolve`, which disables the sink first. A direct caller is
            # refused rather than connected anonymously.
            raise PermanentSinkError(f"{self.name}: NATS credentials are unset")

        self._violation = None
        nc = nats.NATS()
        connect = nc.connect(
            servers=servers,
            user=user,
            password=password,
            name="webhook-doorman",
            connect_timeout=self.timeout,
            allow_reconnect=False,
            max_reconnect_attempts=1,
            reconnect_time_wait=0.1,
            error_cb=self._on_error,
            disconnected_cb=self._on_quiet,
            closed_cb=self._on_quiet,
        )
        # Two tries per server, each bounded by `connect_timeout`, plus slack. A belt over nats-py's
        # own bound, which the module docstring explains is easy to lose.
        try:
            await asyncio.wait_for(connect, timeout=self.timeout * 2 * len(servers) + 1)
        except Exception:
            # With reconnect off, nats-py re-raises a failed connect without closing its socket,
            # and the outer timeout's cancel leaves it the same way.
            await self._close_client(nc)
            raise
        return nc

    async def _on_error(self, exc: Exception) -> None:
        full = str(exc)
        text = full[:_SERVER_TEXT_CHARS]
        if "permissions violation" in text.lower():
            self._violation = (time.monotonic(), full[: self._violation_chars])
        # The class name and the server's text. Neither carries a credential: nats-py's errors
        # never include the password, and a server URL with userinfo is refused before connecting.
        log.warning("nats_kv_error", sink=self.name, error_type=type(exc).__name__, detail=text)

    async def _on_quiet(self) -> None:
        """Replace nats-py's default callbacks, which log through the stdlib at ERROR."""

    def _violation_is_ours(self, text: str, key: str | None) -> bool:
        """Whether a recorded violation belongs to the delivery writing `key`.

        nats-py hands the callback the server's text lowercased (`nats: permissions violation for
        publish to "$kv.<bucket>.<key>"`), so both sides are compared lowercased. A direct get's
        subject is `$JS.API.DIRECT.GET.KV_<bucket>.$KV.<bucket>.<key>`: the key's subject is its
        suffix, not its start, so the match is on `$kv.<bucket>.<key>` and the closing quote.
        """
        text = text.lower()
        if "$kv." not in text:
            return True  # no key subject: a connection-wide denial (an inbox, the JetStream API)
        return key is not None and f'$kv.{self.spec.bucket}.{key}"'.lower() in text

    def _translate(self, exc: Exception, started: float, key: str | None = None) -> SinkError:
        """Map a nats-py failure onto the retry vocabulary."""
        import nats.errors as nerr
        import nats.js.errors as jerr

        latency = _elapsed(started)
        name = type(exc).__name__
        if isinstance(exc, nerr.TimeoutError | asyncio.TimeoutError):
            violation = self._violation
            if (
                violation is not None
                and violation[0] >= started
                and self._violation_is_ours(violation[1], key)
            ):
                return PermanentSinkError(
                    f"{self.name}: refused by the server: {violation[1][:_SERVER_TEXT_CHARS]}",
                    latency_ms=latency,
                )
            return SinkError(f"{self.name}: timeout after {latency}ms", latency_ms=latency)
        if isinstance(exc, jerr.BucketNotFoundError):
            return SinkError(
                f"{self.name}: bucket {self.spec.bucket!r} does not exist (it is never created "
                f"by this sink)",
                latency_ms=latency,
            )
        if isinstance(
            exc, jerr.InvalidKeyError | jerr.InvalidBucketNameError | jerr.BadBucketError
        ):
            return PermanentSinkError(f"{self.name}: {name}", latency_ms=latency)
        if isinstance(
            exc, jerr.ServiceUnavailableError | jerr.ServerError | jerr.NoStreamResponseError
        ):
            # 503, and 500 (the stream is offline or has no leader): the server may recover.
            return SinkError(f"{self.name}: JetStream unavailable ({name})", latency_ms=latency)
        if isinstance(exc, jerr.APIError):
            # The server refused the request itself (a sealed stream, a value over max_msg_size).
            return PermanentSinkError(
                f"{self.name}: JetStream refused the write: "
                f"{(exc.description or name)[:_SERVER_TEXT_CHARS]}",
                latency_ms=latency,
            )
        if isinstance(exc, nerr.MaxPayloadError):
            return PermanentSinkError(f"{self.name}: value exceeds max_payload", latency_ms=latency)
        if isinstance(exc, nerr.Error) and "authorization violation" in str(exc).lower():
            return PermanentSinkError(
                f"{self.name}: the server refused the credentials", latency_ms=latency
            )
        if isinstance(exc, nerr.Error | OSError):
            # No servers, connection closed or draining, no responders: all transient.
            return SinkError(f"{self.name}: connection failed ({name})", latency_ms=latency)
        return SinkError(f"{self.name}: unexpected {name}", latency_ms=latency)

    # -- lifecycle ---------------------------------------------------------------------

    async def aclose(self) -> None:
        """Close the connection. Called by `Engine.stop`; safe to call more than once."""
        async with self._lock:
            await self._close_quietly()

    async def _close_quietly(self) -> None:
        nc, self._nc, self._kv = self._nc, None, None
        if nc is not None:
            await self._close_client(nc)

    async def _close_client(self, nc: Any) -> None:
        """Close `nc`, bounded by the delivery timeout. A failure is logged, never raised.

        nats-py's close drains pending data and waits for the socket with no deadline of its own,
        so a stalled server would otherwise hold up the rest of `Engine.stop`.
        """
        if nc.is_closed:
            return
        try:
            await asyncio.wait_for(nc.close(), timeout=self.timeout)
        except Exception as exc:
            log.warning("nats_kv_close_failed", sink=self.name, error_type=type(exc).__name__)


def _stored_mark(raw: bytes | None, guard: str) -> float | int | None:
    """The guard field of a stored value, or None if the value is not one this sink wrote.

    None means "no ordering to respect", so the new value replaces it. A value someone else
    wrote under this key, or a stored value from before `monotonic_field` was configured, is
    overwritten once, and every put after that is guarded.
    """
    try:
        stored = json.loads(raw or b"")
    except (ValueError, RecursionError):
        return None
    return _number(stored.get(guard)) if isinstance(stored, dict) else None


def _elapsed(started: float) -> int:
    return int((time.monotonic() - started) * 1000)
