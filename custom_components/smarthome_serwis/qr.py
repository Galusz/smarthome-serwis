"""QR code for the pairing step (SPEC 3.12).

A small self-contained QR encoder (byte mode, error correction M, versions 1-10) replaces
``segno`` so that the integration has no requirements outside HA core. Its output was checked
module-for-module against Nayuki's ``qrcodegen`` (all 8 masks + automatic mask choice) and
``python-qrcode``; ``tests/test_qr.py`` compares with reference matrices from qrcodegen.

The SVG is served by an unauthenticated view under a single-use 128-bit token that is valid
only during the ``pair`` step (<= 10 min); unknown or expired tokens return 404.
"""

from __future__ import annotations

import secrets
import time
from typing import Any

from aiohttp import web

# --- encoder ---------------------------------------------------------------------------------

_ECC_M_PER_BLOCK = (0, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26)
_ECC_M_BLOCKS = (0, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5)
_ECL_M_FORMAT = 0
MAX_VERSION = 10


def _num_raw_modules(ver: int) -> int:
    result = (16 * ver + 128) * ver + 64
    if ver >= 2:
        numalign = ver // 7 + 2
        result -= (25 * numalign - 10) * numalign - 55
        if ver >= 7:
            result -= 36
    return result


def _data_capacity_bits(ver: int) -> int:
    return (_num_raw_modules(ver) // 8 - _ECC_M_PER_BLOCK[ver] * _ECC_M_BLOCKS[ver]) * 8


def _gf_mul(x: int, y: int) -> int:
    z = 0
    for i in range(7, -1, -1):
        z = (z << 1) ^ ((z >> 7) * 0x11D)
        z ^= ((y >> i) & 1) * x
    return z & 0xFF


def _rs_divisor(degree: int) -> list[int]:
    result = [0] * (degree - 1) + [1]
    root = 1
    for _ in range(degree):
        for j in range(degree):
            result[j] = _gf_mul(result[j], root)
            if j + 1 < degree:
                result[j] ^= result[j + 1]
        root = _gf_mul(root, 0x02)
    return result


def _rs_remainder(data: list[int], divisor: list[int]) -> list[int]:
    result = [0] * len(divisor)
    for b in data:
        factor = b ^ result.pop(0)
        result.append(0)
        for i, coef in enumerate(divisor):
            result[i] ^= _gf_mul(coef, factor)
    return result


def _alignment_positions(ver: int) -> list[int]:
    if ver == 1:
        return []
    numalign = ver // 7 + 2
    step = (ver * 4 + numalign * 2 + 1) // (numalign * 2 - 2) * 2
    size = ver * 4 + 17
    result = [6]
    pos = size - 7
    for _ in range(numalign - 1):
        result.insert(1, pos)
        pos -= step
    return result


class QrMatrix:
    def __init__(self, data: bytes, mask: int | None = None) -> None:
        ver = next((v for v in range(1, MAX_VERSION + 1)
                    if 4 + (8 if v < 10 else 16) + len(data) * 8 <= _data_capacity_bits(v)), None)
        if ver is None:
            raise ValueError("data too long for QR versions 1-10 (M)")
        self.version = ver
        self.size = ver * 4 + 17
        self.modules = [[False] * self.size for _ in range(self.size)]
        self._func = [[False] * self.size for _ in range(self.size)]
        self._draw_function_patterns()
        self._draw_codewords(self._add_ecc(self._encode(data)))
        if mask is None:
            best = None
            for m in range(8):
                self._apply_mask(m)
                self._draw_format(m)
                penalty = self._penalty()
                if best is None or penalty < best[0]:
                    best = (penalty, m)
                self._apply_mask(m)  # XOR again to undo
            mask = best[1]
        self.mask = mask
        self._apply_mask(mask)
        self._draw_format(mask)

    # function patterns
    def _set(self, x: int, y: int, dark: bool) -> None:
        self.modules[y][x] = dark
        self._func[y][x] = True

    def _draw_function_patterns(self) -> None:
        n = self.size
        for i in range(n):
            self._set(6, i, i % 2 == 0)
            self._set(i, 6, i % 2 == 0)
        for cx, cy in ((3, 3), (n - 4, 3), (3, n - 4)):
            for dy in range(-4, 5):
                for dx in range(-4, 5):
                    x, y = cx + dx, cy + dy
                    if 0 <= x < n and 0 <= y < n:
                        self._set(x, y, max(abs(dx), abs(dy)) not in (2, 4))
        pos = _alignment_positions(self.version)
        last = len(pos) - 1
        for i, a in enumerate(pos):
            for j, b in enumerate(pos):
                if (i, j) in ((0, 0), (0, last), (last, 0)):
                    continue
                for dy in range(-2, 3):
                    for dx in range(-2, 3):
                        self._set(a + dx, b + dy, max(abs(dx), abs(dy)) != 1)
        self._draw_format(0)
        if self.version >= 7:
            rem = self.version
            for _ in range(12):
                rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
            bits = self.version << 12 | rem
            for i in range(18):
                bit = (bits >> i) & 1 == 1
                a, b = n - 11 + i % 3, i // 3
                self._set(a, b, bit)
                self._set(b, a, bit)

    def _draw_format(self, mask: int) -> None:
        data = _ECL_M_FORMAT << 3 | mask
        rem = data
        for _ in range(10):
            rem = (rem << 1) ^ ((rem >> 9) * 0x537)
        bits = (data << 10 | rem) ^ 0x5412
        n = self.size

        def bit(i: int) -> bool:
            return (bits >> i) & 1 == 1

        for i in range(6):
            self._set(8, i, bit(i))
        self._set(8, 7, bit(6))
        self._set(8, 8, bit(7))
        self._set(7, 8, bit(8))
        for i in range(9, 15):
            self._set(14 - i, 8, bit(i))
        for i in range(8):
            self._set(n - 1 - i, 8, bit(i))
        for i in range(8, 15):
            self._set(8, n - 15 + i, bit(i))
        self._set(8, n - 8, True)

    # data
    def _encode(self, data: bytes) -> list[int]:
        bits: list[int] = []

        def put(value: int, length: int) -> None:
            bits.extend((value >> i) & 1 for i in range(length - 1, -1, -1))

        put(0b0100, 4)
        put(len(data), 8 if self.version < 10 else 16)
        for b in data:
            put(b, 8)
        cap = _data_capacity_bits(self.version)
        put(0, min(4, cap - len(bits)))
        put(0, -len(bits) % 8)
        pad = 0xEC
        while len(bits) < cap:
            put(pad, 8)
            pad ^= 0xEC ^ 0x11
        return [int("".join(map(str, bits[i : i + 8])), 2) for i in range(0, len(bits), 8)]

    def _add_ecc(self, data: list[int]) -> list[int]:
        ver = self.version
        numblocks, ecclen = _ECC_M_BLOCKS[ver], _ECC_M_PER_BLOCK[ver]
        rawcodewords = _num_raw_modules(ver) // 8
        numshort = numblocks - rawcodewords % numblocks
        shortlen = rawcodewords // numblocks
        divisor = _rs_divisor(ecclen)
        blocks, k = [], 0
        for i in range(numblocks):
            dat = data[k : k + shortlen - ecclen + (0 if i < numshort else 1)]
            k += len(dat)
            ecc = _rs_remainder(dat, divisor)
            if i < numshort:
                dat = dat + [0]
            blocks.append(dat + ecc)
        result = []
        for i in range(len(blocks[0])):
            for j, blk in enumerate(blocks):
                if i != shortlen - ecclen or j >= numshort:
                    result.append(blk[i])
        return result

    def _draw_codewords(self, data: list[int]) -> None:
        n, i, total = self.size, 0, len(data) * 8
        right = n - 1
        while right >= 1:
            if right == 6:
                right = 5
            for vert in range(n):
                for j in range(2):
                    x = right - j
                    upward = ((right + 1) & 2) == 0
                    y = n - 1 - vert if upward else vert
                    if not self._func[y][x] and i < total:
                        self.modules[y][x] = (data[i >> 3] >> (7 - (i & 7))) & 1 == 1
                        i += 1
            right -= 2

    def _apply_mask(self, mask: int) -> None:
        fns = (
            lambda x, y: (x + y) % 2 == 0,
            lambda x, y: y % 2 == 0,
            lambda x, y: x % 3 == 0,
            lambda x, y: (x + y) % 3 == 0,
            lambda x, y: (x // 3 + y // 2) % 2 == 0,
            lambda x, y: x * y % 2 + x * y % 3 == 0,
            lambda x, y: (x * y % 2 + x * y % 3) % 2 == 0,
            lambda x, y: ((x + y) % 2 + x * y % 3) % 2 == 0,
        )
        fn = fns[mask]
        for y in range(self.size):
            row, frow = self.modules[y], self._func[y]
            for x in range(self.size):
                if not frow[x] and fn(x, y):
                    row[x] = not row[x]

    def _penalty(self) -> int:
        n, m = self.size, self.modules
        score = 0
        lines = [m[y] for y in range(n)] + [[m[y][x] for y in range(n)] for x in range(n)]
        pat1 = [True, False, True, True, True, False, True, False, False, False, False]
        pat2 = pat1[::-1]
        for line in lines:
            run, prev = 0, None
            for v in line:
                if v == prev:
                    run += 1
                else:
                    if run >= 5:
                        score += 3 + run - 5
                    run, prev = 1, v
            if run >= 5:
                score += 3 + run - 5
            for i in range(n - 10):
                seg = line[i : i + 11]
                if seg == pat1 or seg == pat2:
                    score += 40
        for y in range(n - 1):
            for x in range(n - 1):
                c = m[y][x]
                if c == m[y][x + 1] == m[y + 1][x] == m[y + 1][x + 1]:
                    score += 3
        dark = sum(sum(row) for row in m)
        total = n * n
        k = (abs(dark * 20 - total * 10) + total - 1) // total - 1
        return score + max(0, k) * 10


def qr_svg(text: str, *, scale: int = 6, border: int = 4) -> str:
    q = QrMatrix(text.encode("utf-8"))
    dim = (q.size + 2 * border) * scale
    parts = []
    for y, row in enumerate(q.modules):
        for x, dark in enumerate(row):
            if dark:
                parts.append(f"M{(x + border) * scale},{(y + border) * scale}h{scale}v{scale}h-{scale}z")
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{dim}" height="{dim}" viewBox="0 0 {dim} {dim}" '
        f'shape-rendering="crispEdges"><rect width="100%" height="100%" fill="#fff"/>'
        f'<path fill="#000" d="{"".join(parts)}"/></svg>'
    )


# --- HTTP view -----------------------------------------------------------------------------------

QR_URL = "/api/smarthome_serwis/qr/{token}.svg"
_DATA_KEY = "smarthome_serwis_qr"


def _registry(hass: Any) -> dict[str, tuple[str, float]]:
    return hass.data.setdefault(_DATA_KEY, {"tokens": {}, "view": False})["tokens"]


async def async_register_qr(hass: Any, text: str, ttl_s: float) -> str:
    """Render the QR in the executor (pure-Python encoder, tens of ms on a Pi), then register it."""
    svg = await hass.async_add_executor_job(qr_svg, text)
    return register_qr(hass, text, ttl_s, svg=svg)


def register_qr(hass: Any, text: str, ttl_s: float, *, svg: str | None = None) -> str:
    """Store an SVG under a new random token; returns the URL path for the flow description."""
    from homeassistant.components.http import HomeAssistantView  # noqa: PLC0415
    from homeassistant.helpers.http import KEY_HASS  # noqa: PLC0415

    holder = hass.data.setdefault(_DATA_KEY, {"tokens": {}, "view": False})
    if not holder["view"]:

        class QrView(HomeAssistantView):
            url = QR_URL
            name = "api:smarthome_serwis:qr"
            requires_auth = False

            async def get(self, request: web.Request, token: str) -> web.Response:
                entry = _registry(request.app[KEY_HASS]).get(token)
                if entry is None or entry[1] < time.monotonic():
                    raise web.HTTPNotFound
                return web.Response(body=entry[0], content_type="image/svg+xml",
                                    headers={"Cache-Control": "no-store"})

        hass.http.register_view(QrView())
        holder["view"] = True
    token = secrets.token_hex(16)
    tokens = holder["tokens"]
    now = time.monotonic()
    for key in [k for k, v in tokens.items() if v[1] < now]:
        del tokens[key]
    tokens[token] = (svg if svg is not None else qr_svg(text), now + ttl_s)
    return QR_URL.replace("{token}", token)


def revoke_qr(hass: Any, path: str | None) -> None:
    if not path:
        return
    token = path.rsplit("/", 1)[-1].removesuffix(".svg")
    _registry(hass).pop(token, None)
