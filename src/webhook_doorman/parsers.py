"""Parsers turn a vendor payload into the variables a sink template renders.

A parser is deliberately small and deliberately dumb: it names the event, writes a one-line
summary, and exposes whatever extra fields are worth templating against. It does not decide
where anything goes — routing is config, and no sink knows its source.

`generic` is the default and works for any producer: it hands the whole decoded payload to the
template and lets the operator write the message. A named parser only earns its place when it
saves every adopter from re-deriving the same field paths, as GitHub's nested issue/PR shapes do.

Every field access is defensive. Webhook payloads are documented optimistically and delivered
otherwise — a parser that raises on a missing key turns a cosmetic upstream change into a
rejected delivery.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

import structlog

from .errors import ConfigError

log = structlog.get_logger(__name__)


@dataclass
class ParsedEvent:
    """The template context for one event.

    Attributes:
        event_type: a stable name for what happened, e.g. `issues.opened`. Used in logs and
            available to templates.
        summary: a single line suitable as a chat message or task title.
        actionable: False means "understood, but nothing to deliver" — the router acknowledges
            with 200 and dispatches to no sink. An unhandled event is not an error; answering it
            with a 4xx makes well-behaved producers retry harder.
        context: extra variables merged into the template namespace.
        untrusted_fields: which of the names this parser fills - including `summary` - carry
            content authored by whoever sent the payload rather than by the producer's own
            structure. A parser is the only place that knows the difference: `repo` and `number`
            are derived from the request's shape, while `title` and `body` are free text a
            stranger typed. Named here, applied by `fencing`, and persisted with the event so a
            replay fences what the original delivery fenced.
    """

    event_type: str
    summary: str
    actionable: bool = True
    context: dict[str, Any] = field(default_factory=dict)
    untrusted_fields: list[str] = field(default_factory=list)


Parser = Callable[[Any, Mapping[str, str]], ParsedEvent]


def _decode(body: bytes) -> Any:
    """Decode a JSON body, or return None. Never raises — a non-JSON body is still an event."""
    try:
        return json.loads(body)
    except (ValueError, RecursionError):
        # ValueError includes JSONDecodeError, UnicodeDecodeError and the int-conversion limit.
        return None


def parse_generic(payload: Any, headers: Mapping[str, str]) -> ParsedEvent:
    """Default parser: expose the payload as-is and let the template do the work."""
    event_type = headers.get("x-event-type") or headers.get("x-github-event") or "webhook"
    if isinstance(payload, dict):
        for key in ("event", "event_name", "event_type", "type", "action"):
            value = payload.get(key)
            if isinstance(value, str) and value:
                event_type = value
                break
    # The whole payload, because a generic parser has no idea which parts of it are structural.
    # `summary` is ours, but it is named anyway: it is built from `event_type`, which the payload
    # supplied.
    return ParsedEvent(
        event_type=event_type,
        summary=f"{event_type} event received",
        untrusted_fields=["summary", "payload"],
    )


def parse_github(payload: Any, headers: Mapping[str, str]) -> ParsedEvent:
    """Parse a GitHub webhook.

    Only a newly *opened* issue or pull request is actionable — everything else is acknowledged
    and dropped. Ported from `vikunja-webhook-listener`, including its escaping rule below.
    """
    gh_event = headers.get("x-github-event", "")
    if not isinstance(payload, dict):
        return ParsedEvent(gh_event or "github", "unparseable GitHub payload", actionable=False)

    action = payload.get("action", "")
    event_type = f"{gh_event}.{action}" if action else (gh_event or "github")

    if gh_event == "ping":
        return ParsedEvent("ping", "GitHub webhook ping", actionable=False)

    resource = payload.get("issue") if gh_event == "issues" else payload.get("pull_request")
    if (
        gh_event not in {"issues", "pull_request"}
        or action != "opened"
        or not isinstance(resource, dict)
    ):
        return ParsedEvent(event_type, f"GitHub {event_type}", actionable=False)

    repo = _dig(payload, "repository", "full_name") or "unknown/unknown"
    number = resource.get("number", "?")
    title = resource.get("title") or "(untitled)"
    url = resource.get("html_url") or ""
    author = _dig(resource, "user", "login") or "unknown"
    body = (resource.get("body") or "").strip()
    kind = "PR" if gh_event == "pull_request" else "issue"

    return ParsedEvent(
        event_type=event_type,
        summary=f"[{repo}#{number}] {title}",
        context={
            "repo": repo,
            "number": number,
            "title": title,
            "url": url,
            "author": author,
            "body": body,
            "kind": kind,
        },
        # `repo`, `number`, `url` and `kind` are structurally derived and stay outside the
        # fence. `author` is a login a stranger chose, `title` and `body` are what they wrote,
        # and `summary` is built from `repo`, `number` and `title` - so it inherits `title`.
        untrusted_fields=["summary", "title", "body", "author"],
    )


def parse_vikunja(payload: Any, headers: Mapping[str, str]) -> ParsedEvent:
    """Parse a Vikunja webhook.

    Two event names are easy to get wrong, and both were verified against Vikunja's docs rather
    than assumed: there is **no** `task.done` event — completion arrives as `task.updated` with
    the task's `done` field true — and reminders fire as `task.reminder.fired`, a *user* webhook
    event, not `task.reminder`.
    """
    if not isinstance(payload, dict):
        return ParsedEvent("vikunja", "unparseable Vikunja payload", actionable=False)

    event_name = payload.get("event_name") or "vikunja"
    data = payload.get("data")
    data = data if isinstance(data, dict) else {}
    task = data.get("task")
    task = task if isinstance(task, dict) else {}

    title = task.get("title") or "(untitled)"
    task_id = task.get("id")

    if event_name == "task.updated" and task.get("done") is True:
        summary = f"Task completed: {title}"
        event_name = "task.done"
    elif event_name == "task.comment.created":
        author = _dig(data, "comment", "author", "username") or "someone"
        summary = f"Comment by {author} on: {title}"
    else:
        summary = f"{event_name}: {title}"

    return ParsedEvent(
        event_type=event_name,
        summary=summary,
        context={"title": title, "task_id": task_id, "done": bool(task.get("done"))},
        untrusted_fields=["summary", "title"],
    )


def parse_grafana(payload: Any, headers: Mapping[str, str]) -> ParsedEvent:
    """Parse a Grafana alerting webhook (Alertmanager-shaped).

    Every field here is optional in practice, whatever the docs imply — the payload varies with
    the alert rule, the notification template and the Grafana version. Hence the defensive
    chains: a missing `alerts` array produces a thin summary, not a rejected delivery.

    Note Grafana does not sign its payloads at all. Absorbing that with a `bearer` or `basic`
    verify block, rather than a fourth bespoke endpoint, is the case this project's source
    abstraction exists to handle.
    """
    if not isinstance(payload, dict):
        return ParsedEvent("grafana", "unparseable Grafana payload", actionable=False)

    status = payload.get("status") or "unknown"
    alerts = payload.get("alerts")
    alerts = alerts if isinstance(alerts, list) else []
    firing = sum(1 for a in alerts if isinstance(a, dict) and a.get("status") == "firing")

    title = (
        payload.get("title")
        or _dig(payload, "commonLabels", "alertname")
        or (_dig(alerts[0], "labels", "alertname") if alerts else None)
        or "Grafana alert"
    )
    message = payload.get("message") or _dig(payload, "commonAnnotations", "summary") or ""

    marker = {"firing": "[FIRING]", "resolved": "[RESOLVED]"}.get(status, f"[{status.upper()}]")
    summary = f"{marker} {title}"
    if message:
        summary = f"{summary} — {message}"

    return ParsedEvent(
        event_type=f"grafana.{status}",
        summary=summary,
        context={
            "status": status,
            "title": title,
            "message": message,
            "alert_count": len(alerts),
            "firing_count": firing,
            "external_url": payload.get("externalURL") or "",
        },
        # An alert title and message come from a rule an operator wrote, but the labels those
        # rules interpolate routinely carry data from outside - a hostname, a user agent, a
        # request path. `status` and the counts are ours.
        untrusted_fields=["summary", "title", "message"],
    )


def parse_gitea(payload: Any, headers: Mapping[str, str]) -> ParsedEvent:
    """Parse a Gitea webhook: commit `status` and `push` in detail, anything else in outline.

    The event name comes from the delivery headers, never the payload. `X-Gitea-Event-Type` is
    preferred because it is the specific one: Gitea sends `X-Gitea-Event: pull_request` for a
    PR's label change and `X-Gitea-Event-Type: pull_request_label` alongside it.

    **A `status` event names no branch.** It carries a sha, a context and a state, and nothing
    else ties it to a ref, so a branch's CI state needs `push` (which sha a branch points at) and
    `status` (what state that sha is in), joined by whoever reads them. This parser exposes both
    halves; it does not try to join them.

    Every value here is producer-supplied, structure included: a repository is named by whoever
    created it, a status context by whatever CI posted it. They are all named untrusted. Fields
    keep the type they arrive with, and one of the wrong type is dropped rather than coerced: a
    sink that compares `status_id` numerically must not be handed the string `"9"`.
    """
    event = headers.get("x-gitea-event-type") or headers.get("x-gitea-event") or "webhook"
    if not isinstance(payload, dict):
        return ParsedEvent(event, "unparseable Gitea payload", actionable=False)

    repo = _text(_dig(payload, "repository", "full_name"))

    if event == "status":
        sha = _text(payload.get("sha"))
        state = _text(payload.get("state"))
        context = _text(payload.get("context"))
        return ParsedEvent(
            event_type=event,
            summary=f"[{repo or 'unknown'}] {context or 'status'} {state or '?'} on {sha[:12]}",
            context={
                "repo": repo,
                "sha": sha,
                "state": state,
                "context": context,
                "target_url": _text(payload.get("target_url")),
                "description": _text(payload.get("description")),
                "status_id": _integer(payload.get("id")),
                "updated_at": _text(payload.get("updated_at")) or _text(payload.get("created_at")),
                "sender": _text(_dig(payload, "sender", "login")),
            },
            # `status_id` is left out only because it is a number or None by construction, and
            # fencing applies to text.
            untrusted_fields=[
                "summary",
                "repo",
                "sha",
                "state",
                "context",
                "target_url",
                "description",
                "updated_at",
                "sender",
            ],
        )

    if event == "push":
        ref = _text(payload.get("ref"))
        # Empty for a tag push, so a `head.<repo>.<branch>` key template renders a key with an
        # empty token and is refused, rather than writing a tag under a branch's key.
        branch = ref.removeprefix("refs/heads/") if ref.startswith("refs/heads/") else ""
        after = _text(payload.get("after"))
        pusher = _text(_dig(payload, "pusher", "login")) or _text(
            _dig(payload, "pusher", "username")
        )
        return ParsedEvent(
            event_type=event,
            summary=f"[{repo or 'unknown'}] push to {ref or '?'} at {after[:12]}",
            context={
                "repo": repo,
                "ref": ref,
                "branch": branch,
                "after": after,
                "before": _text(payload.get("before")),
                "pusher": pusher,
            },
            untrusted_fields=["summary", "repo", "ref", "branch", "after", "before", "pusher"],
        )

    return ParsedEvent(
        event_type=event,
        summary=f"Gitea {event} on {repo or 'unknown'}",
        context={"repo": repo},
        untrusted_fields=["summary", "repo"],
    )


def _text(value: Any) -> str:
    """`value` if it is a string, else empty. Never `str()` of a dict or a number."""
    return value if isinstance(value, str) else ""


def _integer(value: Any) -> int | None:
    """`value` if it is a JSON integer, else None. `True` is an int in Python and is refused."""
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _dig(mapping: Any, *keys: str) -> Any:
    """Walk nested dicts, returning None the moment the path stops being a dict."""
    current = mapping
    for key in keys:
        if not isinstance(current, dict):
            return None
        current = current.get(key)
    return current


_PARSERS: dict[str, Parser] = {
    "generic": parse_generic,
    "github": parse_github,
    "vikunja": parse_vikunja,
    "grafana": parse_grafana,
    "gitea": parse_gitea,
}


def get_parser(name: str) -> Parser:
    """Look up a parser by the name a source's `parser:` field carries.

    Raises:
        ConfigError: no such parser. Raised at startup during registry construction, never at
            request time.
    """
    try:
        return _PARSERS[name]
    except KeyError:
        known = ", ".join(sorted(_PARSERS))
        raise ConfigError(f"unknown parser {name!r} (available: {known})") from None


def register_parser(name: str, parser: Parser) -> None:
    """Add a parser. Exists for tests and for downstream code embedding this package."""
    _PARSERS[name] = parser


def parse(name: str, body: bytes, headers: Mapping[str, str]) -> ParsedEvent:
    """Decode `body` and run the named parser over it. Never raises for a bad payload.

    The parsers are written defensively, but a field of an unexpected type (a Grafana `status`
    of `5`, a GitHub `issue.body` that is a number) could still raise from inside one. That
    reached the client as a 500, which a producer retries for ever, and the event was never
    stored. A parser failure is now an unparseable, non-actionable event, stored like any other
    and logged with the exception's class name (never its message, which can quote the payload).
    """
    parser = get_parser(name)
    payload = _decode(body)
    try:
        return parser(payload, headers)
    except Exception as exc:
        log.warning("parser_failed", parser=name, error_type=type(exc).__name__)
        return ParsedEvent(name, f"unparseable {name} payload", actionable=False)
