"""Log handler (SPEC 3.7): no args / exc_text, own loggers skipped, library mapping, speed."""

from __future__ import annotations

import logging
import sys
import time

import pytest

from custom_components.smarthome_serwis.loghandler import LogStats, SmartHomeLogHandler, map_logger


def _rec(name, level, msg, args=(), exc=None):
    rec = logging.LogRecord(name, level, __file__, 1, msg, args, exc)
    return rec


@pytest.mark.parametrize(
    ("name", "domain"),
    [
        ("homeassistant.components.zha.core.gateway", "zha"),
        ("homeassistant.components.tuya", "tuya"),
        ("custom_components.hacs.base", "hacs"),
        ("zigpy.application", "zha"),
        ("bellows.ezsp", "zha"),
        ("zigpy_znp.api", "zha"),
        ("zigpy_deconz.zigbee", "zha"),
        ("zwave_js_server.client", "zwave_js"),
        ("aioshelly.rpc_device", "shelly"),
        ("paho.mqtt.client", "mqtt"),
        ("aiomqtt.client", "mqtt"),
        ("urllib3.connectionpool", "other"),
        ("custom_components.smarthome_serwis.runtime", None),
        ("homeassistant.components.system_log", None),
        ("aiohttp.server", None),
    ],
)
def test_mapping(name, domain):
    assert map_logger(name) == domain


def test_counts_templates_and_never_args():
    h = SmartHomeLogHandler()
    try:
        raise TimeoutError("password=hunter2")
    except TimeoutError:
        exc = sys.exc_info()
    h.handle(_rec("homeassistant.components.tuya", logging.ERROR, "Login failed for %s with %s", ("jan@x.pl", "hunter2"), exc))
    h.handle(_rec("homeassistant.components.tuya", logging.WARNING, "slow %s", ("secret",)))
    h.handle(_rec("homeassistant.components.tuya", logging.INFO, "info %s", ("x",)))
    h.handle(_rec("custom_components.smarthome_serwis.x", logging.ERROR, "own"))
    selfrec = _rec("homeassistant.components.zha", logging.ERROR, "flagged")
    selfrec._shs_self = True
    h.handle(selfrec)
    counts, exc_names, tpl = h.drain()
    assert counts[("tuya", logging.ERROR)] == 1 and counts[("tuya", logging.WARNING)] == 1
    assert ("zha", logging.ERROR) not in counts and len(counts) == 2
    assert exc_names == {"tuya": ["TimeoutError"]}
    assert tpl == {"tuya": ["Login failed for %s with %s"]}
    dumped = repr((counts, exc_names, tpl))
    assert "hunter2" not in dumped and "jan@x.pl" not in dumped and "secret" not in dumped
    assert h.drain()[0] == {}  # drained


def test_non_string_msg_becomes_type_name():
    h = SmartHomeLogHandler()
    h.handle(_rec("homeassistant.components.x", logging.ERROR, ValueError("hunter2")))
    assert h.drain()[2] == {"x": ["ValueError"]}


def test_exception_names_capped():
    h = SmartHomeLogHandler()
    for i in range(10):
        exc_type = type(f"Err{i}", (Exception,), {})
        h.handle(_rec("homeassistant.components.x", logging.ERROR, "m", (), (exc_type, exc_type(), None)))
    assert len(h.drain()[1]["x"]) == 5


def test_windows_and_summary():
    stats = LogStats()
    h = SmartHomeLogHandler()
    for minute in range(0, 24 * 60, 60):
        for _ in range(2):
            h.handle(_rec("homeassistant.components.tuya", logging.ERROR, "Timeout for %s", ("10.0.0.1",)))
        stats.ingest(minute, *h.drain())
    for _ in range(70):
        h.handle(_rec("homeassistant.components.tuya", logging.ERROR, "Connection to 10.0.0.5 lost"))
    stats.ingest(24 * 60, *h.drain())
    s = stats.summary(24 * 60, include_templates=True)["tuya"]
    assert s["e1"] == 70
    assert s["e24"] == 70 + 2 * 23  # the minute-0 bucket fell out of the 24 h window
    assert s["tpl"][0] == "Connection to <ip> lost" and "Timeout for %s" in s["tpl"]
    assert "tpl" not in stats.summary(24 * 60, include_templates=False)["tuya"]
    assert stats.summary(3 * 24 * 60, include_templates=False) == {}


def test_summary_limits_to_30_domains_sorted():
    stats = LogStats()
    h = SmartHomeLogHandler()
    for i in range(40):
        for _ in range(i + 1):
            h.handle(_rec(f"homeassistant.components.d{i}", logging.ERROR, "x"))
    stats.ingest(1, *h.drain())
    s = stats.summary(1, include_templates=False)
    assert len(s) == 30 and next(iter(s)) == "d39"


def test_performance_100k_records_under_1s():
    h = SmartHomeLogHandler()
    recs = [_rec(f"homeassistant.components.d{i % 50}", logging.ERROR if i % 3 else logging.WARNING, "msg %s", (i,))
            for i in range(100_000)]
    start = time.perf_counter()
    for r in recs:
        h.handle(r)
    assert time.perf_counter() - start < 1.0
    assert sum(h.drain()[0].values()) == 100_000


def test_attached_to_root_logger_end_to_end():
    h = SmartHomeLogHandler()
    root = logging.getLogger()
    root.addHandler(h)
    try:
        logging.getLogger("homeassistant.components.demo").error("Demo failure %s", "token=abc")
    finally:
        root.removeHandler(h)
    counts, _, tpl = h.drain()
    assert counts[("demo", logging.ERROR)] == 1 and tpl["demo"] == ["Demo failure %s"]
