"""Redaction (SPEC 3.7): corpus of >= 100 HA-like messages with planted secrets, 0 leaks."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from custom_components.smarthome_serwis.redact import redact, trim_name

CORPUS = [json.loads(line) for line in (Path(__file__).parent / "fixtures" / "log_corpus.jsonl").read_text().splitlines()]


def test_corpus_size():
    assert len(CORPUS) >= 100
    assert sum(1 for c in CORPUS if c["secrets"]) >= 100


@pytest.mark.parametrize("case", CORPUS, ids=lambda c: c["msg"][:40])
def test_no_secret_survives(case):
    out = redact(case["msg"])
    for secret in case["secrets"]:
        assert secret not in out, out
        assert secret.lower() not in out.lower(), out
    assert len(out) <= 160


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("rtsp://admin:hunter2@192.168.1.20:554/stream1 timed out", "<url> timed out"),
        ("https://example.com/api?token=abc", "<url>"),
        ("connect admin:hunter2@cam.local failed", "connect <cred>@cam.local failed"),
        ("mail jan.kowalski@example.pl", "mail <email>"),
        ("host 10.0.0.12:8123 down", "host <ip> down"),
        ("peer [fe80::1ff:fe23:4567:890a]:5683 down", "peer <ip> down"),
        ("mac AA:BB:CC:DD:EE:FF gone", "mac <mac> gone"),
        ("node 00-1a-2b-3c-4d-5e", "node <mac>"),
        ("id 0123456789abcdef0123", "id <secret>"),
        ("password=hunter2 rejected", "password=<secret> rejected"),
        ('"api_key": "A1b2C3"', '"api_key": <secret>'),
        ("Bearer abcdef123456 used", "Bearer <secret> used"),
        ("call +48 600 100 200 now", "call <num> now"),
        ("order 1234567", "order <num>"),
        ("at 52.229676,21.012229", "at <geo>,<geo>"),
        ("open /home/kasia/config", "open <path>/config"),
        ("track person.kasia now", "track <private> now"),
        ("zone.home entered", "<private> entered"),
    ],
)
def test_rules(text, expected):
    assert redact(text) == expected


@pytest.mark.parametrize(
    "text",
    [
        "Error fetching %s data: %s",
        "Setup of %s is taking over %s seconds.",
        "Timeout fetching zha data",
        "Platform tuya not ready yet: %s; Retrying in background in %d seconds",
        "Error doing job: Task exception was never retrieved",
        "Update for sensor.temperature fails",
        "12:30:45 scheduled",
    ],
)
def test_harmless_templates_kept(text):
    assert redact(text) == text


def test_truncation_and_whitespace():
    out = redact("x" * 10 + "\n\t" + "word " * 100)
    assert len(out) == 160 and out.endswith("…") and "\n" not in out


def test_non_string_template():
    assert redact(ValueError("boom")) == "ValueError"  # type: ignore[arg-type]


def test_trim_name():
    assert trim_name("  Lampa   w salonie ", 40) == "Lampa w salonie"
    assert trim_name("x" * 50, 40) == "x" * 39 + "…"
    assert trim_name(None, 40) is None and trim_name("", 40) is None
