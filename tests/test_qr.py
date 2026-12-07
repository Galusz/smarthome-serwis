"""Built-in QR encoder == qrcodegen reference matrices; SVG view with one-time token."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from custom_components.smarthome_serwis.qr import QrMatrix, qr_svg, register_qr, revoke_qr

REF = json.loads((Path(__file__).parent / "fixtures" / "qr_reference.json").read_text())


@pytest.mark.parametrize("case", REF, ids=lambda c: c["text"][:24])
def test_matches_reference(case):
    q = QrMatrix(case["text"].encode())
    assert q.version == case["version"]
    assert q.mask == case["mask"]
    assert ["".join("1" if v else "0" for v in row) for row in q.modules] == case["rows"]


def test_too_long():
    with pytest.raises(ValueError):
        QrMatrix(b"x" * 400)


def test_svg():
    svg = qr_svg("https://relay.test/p#v1.123456")
    assert svg.startswith("<svg") and svg.count("h6v6") > 100


async def test_view_serves_once_registered_then_404(hass, hass_client_no_auth):
    from homeassistant.setup import async_setup_component

    assert await async_setup_component(hass, "http", {})
    path = register_qr(hass, "https://relay.test/p#v1.123456", 600)
    client = await hass_client_no_auth()
    resp = await client.get(path)
    assert resp.status == 200 and resp.headers["Content-Type"] == "image/svg+xml"
    assert (await resp.text()).startswith("<svg")
    assert (await client.get(path.replace(path.rsplit("/", 1)[1], "0" * 32 + ".svg"))).status == 404
    revoke_qr(hass, path)
    assert (await client.get(path)).status == 404
    expired = register_qr(hass, "x", -1)
    assert (await client.get(expired)).status == 404
