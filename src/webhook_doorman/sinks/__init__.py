"""Sink registry.

Adding a sink type: a model in `config.py` added to the `SinkSpec` union, a class here, and an
entry in `_BUILDERS`. The union and this table are the two places that must agree — a config
model with no builder fails at startup, which is the right time to find out.
"""

from __future__ import annotations

from ..config import (
    AppriseSink,
    DiscordSink,
    HttpSink,
    MatrixSink,
    NatsKvSink,
    NtfySink,
    SinkSpec,
    SlackSink,
    VikunjaTaskSink,
)
from ..errors import ConfigError
from .base import DeliveryOutcome, Sink
from .implementations import (
    AppriseNotifySink,
    DiscordWebhookSink,
    GenericHttpSink,
    MatrixMessageSink,
    NtfySink_,
    SlackWebhookSink,
    VikunjaTaskSink_,
)
from .nats_kv import NatsKvSink_

_BUILDERS = {
    MatrixSink: MatrixMessageSink,
    NtfySink: NtfySink_,
    VikunjaTaskSink: VikunjaTaskSink_,
    HttpSink: GenericHttpSink,
    DiscordSink: DiscordWebhookSink,
    SlackSink: SlackWebhookSink,
    AppriseSink: AppriseNotifySink,
}

#: Sinks that hold a connection of their own rather than using the engine's HTTP client, and so
#: need the delivery timeout handed to them. An HTTP sink gets it from the shared client.
_CONNECTED_BUILDERS = {
    NatsKvSink: NatsKvSink_,
}


def build_sink(spec: SinkSpec, secrets: dict[str, str], *, timeout_seconds: float = 10.0) -> Sink:
    """Instantiate the sink a config entry describes.

    `timeout_seconds` is `delivery.timeout_seconds`, used only by a sink that opens its own
    connection.

    Raises:
        ConfigError: no implementation is registered for this spec type. Startup-time only.
    """
    connected = _CONNECTED_BUILDERS.get(type(spec))
    if connected is not None:
        return connected(spec, secrets, timeout_seconds=timeout_seconds)
    builder = _BUILDERS.get(type(spec))
    if builder is None:
        raise ConfigError(f"sink {spec.name!r}: no implementation for type {spec.type!r}")
    return builder(spec, secrets)


__all__ = ["DeliveryOutcome", "Sink", "build_sink"]
