"""Minimal logging handler: counters + templates only (SPEC 3.7).

``emit`` never formats the record, never touches ``args``/``exc_text`` and does no I/O.
Counters are drained every 60 s into sliding 1 h / 24 h windows on the event loop.
"""

from __future__ import annotations

import logging
import threading
from collections import Counter, OrderedDict, defaultdict, deque
from dataclasses import dataclass, field

from .const import LOG_MAX_DOMAINS, LOG_TEMPLATES_PER_DOMAIN
from .redact import redact

_SKIP_PREFIXES = (
    "custom_components.smarthome_serwis",
    "homeassistant.components.system_log",
    "aiohttp",
)
# Top-level library package -> integration domain.
_LIBRARY_DOMAINS = {
    "zigpy": "zha",
    "bellows": "zha",
    "zigpy_znp": "zha",
    "zigpy_deconz": "zha",
    "zigpy_xbee": "zha",
    "zigpy_zigate": "zha",
    "zha": "zha",
    "zwave_js_server": "zwave_js",
    "aioshelly": "shelly",
    "paho": "mqtt",
    "aiomqtt": "mqtt",
}
MAX_EXC_PER_DOMAIN = 5
TPL_BUFFER = 20
_SKIP = object()


def map_logger(name: str) -> str | None:
    """Logger name -> integration domain; None means 'skip this record'."""
    if name.startswith(_SKIP_PREFIXES):
        return None
    parts = name.split(".")
    if len(parts) >= 3 and parts[0] == "homeassistant" and parts[1] == "components":
        return parts[2]
    if len(parts) >= 2 and parts[0] == "custom_components":
        return parts[1]
    return _LIBRARY_DOMAINS.get(parts[0], "other")


class SmartHomeLogHandler(logging.Handler):
    """Attach to the root logger in async_setup_entry, detach on unload."""

    def __init__(self) -> None:
        super().__init__(level=logging.WARNING)
        self._data_lock = threading.Lock()
        self._map_cache: dict[str, object] = {}
        self._counts: Counter[tuple[str, int]] = Counter()
        self._exc: defaultdict[str, OrderedDict[str, None]] = defaultdict(OrderedDict)
        self._tpl: defaultdict[str, deque[str]] = defaultdict(lambda: deque(maxlen=TPL_BUFFER))

    # logging.Handler.handle() takes self.lock around emit; we only need our own lock
    # for the drain swap, so avoid the extra RLock round trip.
    def handle(self, record: logging.LogRecord) -> bool:  # type: ignore[override]
        self.emit(record)
        return True

    def emit(self, record: logging.LogRecord) -> None:
        if record.levelno < logging.WARNING:
            return
        if getattr(record, "_shs_self", False):
            return
        name = record.name
        domain = self._map_cache.get(name)
        if domain is None:
            mapped = map_logger(name)
            domain = _SKIP if mapped is None else mapped
            if len(self._map_cache) < 5000:
                self._map_cache[name] = domain
        if domain is _SKIP:
            return
        level = logging.ERROR if record.levelno >= logging.ERROR else logging.WARNING
        with self._data_lock:
            self._counts[(domain, level)] += 1  # type: ignore[index]
            if level == logging.ERROR:
                exc = record.exc_info
                if exc and exc[0] is not None:
                    names = self._exc[domain]  # type: ignore[index]
                    if len(names) < MAX_EXC_PER_DOMAIN or exc[0].__name__ in names:
                        names[exc[0].__name__] = None
                msg = record.msg
                self._tpl[domain].append(msg if isinstance(msg, str) else type(msg).__name__)  # type: ignore[index]

    def drain(self) -> tuple[Counter[tuple[str, int]], dict[str, list[str]], dict[str, list[str]]]:
        with self._data_lock:
            counts, exc, tpl = self._counts, self._exc, self._tpl
            self._counts = Counter()
            self._exc = defaultdict(OrderedDict)
            self._tpl = defaultdict(lambda: deque(maxlen=TPL_BUFFER))
        return counts, {d: list(v) for d, v in exc.items()}, {d: list(v) for d, v in tpl.items()}


@dataclass
class _DomainWindow:
    minutes: deque[tuple[int, int, int]] = field(default_factory=deque)  # (minute, errors, warnings)
    exc: dict[str, int] = field(default_factory=dict)  # name -> last seen minute
    tpl: OrderedDict[str, int] = field(default_factory=OrderedDict)  # raw template -> last seen minute


class LogStats:
    """Sliding windows fed from the handler (runs on the event loop)."""

    def __init__(self) -> None:
        self._domains: dict[str, _DomainWindow] = {}

    def ingest(
        self,
        now_minute: int,
        counts: Counter[tuple[str, int]],
        exc: dict[str, list[str]],
        tpl: dict[str, list[str]],
    ) -> None:
        per: dict[str, list[int]] = {}
        for (domain, level), n in counts.items():
            slot = per.setdefault(domain, [0, 0])
            slot[0 if level >= logging.ERROR else 1] += n
        for domain, (errors, warnings) in per.items():
            w = self._domains.setdefault(domain, _DomainWindow())
            if w.minutes and w.minutes[-1][0] == now_minute:
                m, e0, w0 = w.minutes.pop()
                w.minutes.append((m, e0 + errors, w0 + warnings))
            else:
                w.minutes.append((now_minute, errors, warnings))
        for domain, names in exc.items():
            w = self._domains.setdefault(domain, _DomainWindow())
            for name in names:
                w.exc[name] = now_minute
        for domain, templates in tpl.items():
            w = self._domains.setdefault(domain, _DomainWindow())
            for t in templates:
                w.tpl[t] = now_minute
                w.tpl.move_to_end(t)
            while len(w.tpl) > TPL_BUFFER:
                w.tpl.popitem(last=False)
        self.prune(now_minute)

    def prune(self, now_minute: int) -> None:
        horizon = now_minute - 24 * 60
        for domain in list(self._domains):
            w = self._domains[domain]
            while w.minutes and w.minutes[0][0] <= horizon:
                w.minutes.popleft()
            w.exc = {k: v for k, v in w.exc.items() if v > horizon}
            for k in [k for k, v in w.tpl.items() if v <= horizon]:
                del w.tpl[k]
            if not w.minutes and not w.exc and not w.tpl:
                del self._domains[domain]

    def summary(self, now_minute: int, *, include_templates: bool) -> dict[str, dict]:
        """``{domain: {e1, e24, w24, exc[], tpl[]?}}`` for domains with > 0 in 24 h."""
        self.prune(now_minute)
        out: list[tuple[str, dict]] = []
        for domain, w in self._domains.items():
            e1 = sum(e for m, e, _ in w.minutes if m > now_minute - 60)
            e24 = sum(e for _, e, _ in w.minutes)
            w24 = sum(x for _, _, x in w.minutes)
            if e24 == 0 and w24 == 0:
                continue
            item: dict = {"e1": e1, "e24": e24, "w24": w24, "exc": sorted(w.exc)[:MAX_EXC_PER_DOMAIN]}
            if include_templates:
                seen: list[str] = []
                for raw in reversed(w.tpl):
                    red = redact(raw)
                    if red not in seen:
                        seen.append(red)
                    if len(seen) >= LOG_TEMPLATES_PER_DOMAIN:
                        break
                item["tpl"] = seen
            out.append((domain, item))
        out.sort(key=lambda kv: (-kv[1]["e24"], -kv[1]["w24"], kv[0]))
        return dict(out[:LOG_MAX_DOMAINS])
