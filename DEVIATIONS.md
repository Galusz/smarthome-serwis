# Deviations from `docs/smarthome/SPEC.md` (agent)

Built and tested against **Home Assistant 2026.2.3** with `pytest-homeassistant-custom-component` 0.13.316. Every item says
what differs and why.

## Dependencies and packaging

| # | Spec | Implemented | Why |
|---|---|---|---|
| 1 | `requirements: ["segno==1.6.x"]` for the QR code | **No requirements.** `qr.py` contains a small QR encoder (byte mode, ECC M, versions 1–10). It was checked module-for-module against Nayuki's `qrcodegen` (all 8 masks and the automatic mask choice) and `python-qrcode`; `tests/test_qr.py` compares with reference matrices | Owner's constraint for this phase: only libraries from HA core (`cryptography`, `aiohttp`) |
| 2 | Vectors in `protocol/vectors/*.json` inside the agent repo | One file `smarthome/protocol/test-vectors.json` (monorepo for now); tests read `../protocol` | Shared by Python and the future Dart package; move into the public repo when it is split out |
| 3 | `brand/icon.png`, `brand/logo.png` | `custom_components/smarthome_serwis/brand/icon.png` (+ `icon@2x.png`), no logo yet | Simple placeholder icon; HACS requires brand assets |
| 4 | README.md (EN) + README.pl.md | One README.md with PL and EN sections | Owner's request for this phase |

## Protocol details the spec left open (now fixed and documented in `smarthome/protocol/README.md`)

| # | Topic | Decision |
|---|---|---|
| 5 | Header JSON serialization | compact, key order as listed, UTF-8 unescaped; receivers never re-serialize |
| 6 | `device_list` signer id | `sid = team_id` (the owner key is not a device) |
| 7 | Card version | `v` is inside the signed card body; the agent accepts only increasing versions |
| 8 | Recovery challenge | `"shs/v1/recover" ‖ lp(team_id) ‖ lp(uid) ‖ lp(nonce)` (length-prefixed, unambiguous) |
| 9 | Padding of `kv` / `grant` | multiples of 256 B; `grant` header has no `dlv` |
| 10 | Largest snapshot bucket | **252 KiB** instead of 256 KiB, so the whole envelope with 10 recipients stays ≤ 256 KiB (the relay limit) |
| 11 | Alert larger than 512 B compressed | the packer first moves items to `more`; a single oversized item (e.g. a 200-character emoji report) is padded to the next 512-byte step instead of truncating the client's words. The relay then delivers it as tickle + fetch if it exceeds 2048 B |
| 12 | Replay window | a pair `(epoch, counter)` is remembered across epoch switches (last 64), so replaying a previous epoch within 5 minutes is rejected too |

## Home Assistant APIs and behaviour

| # | Spec | Implemented | Why |
|---|---|---|---|
| 13 | Grace = 10 min after `EVENT_HOMEASSISTANT_STARTED` | `async_at_started`; if HA is already running when the entry is set up (pairing, reload) the grace starts at setup | HA has no public "process start time"; this is the conservative choice (also covers reloads) |
| 14 | `uptime_s` | counted from the moment above | same reason |
| 15 | During grace "rules do not open alerts" | they also **do not resolve** open alerts | right after a restart integrations are still loading; resolving and reopening would spam |
| 16 | Unavailable devices via `state_changed` filtered in `@callback` | the `@callback` filter (transitions to/from `unavailable`, `update.*`) only schedules a debounced (30 s) evaluation; the evaluation reads `hass.states` and uses `max(last_changed)` of the device's enabled entities as `since` | simpler, no per-entity bookkeeping, survives restarts; the filter stays cheap (tested: 10k events < 50 ms) |
| 17 | Z2M bridge entity `unique_id` with `_connection_state` [do sprawdzenia] | registry entries of platform `mqtt` whose `unique_id` contains both `bridge` and `connection_state` | not verified against a live Zigbee2MQTT yet |
| 18 | Coordinator auxiliary signal (> 80 % devices unavailable) | treated as `lost` when the integration has ≥ 5 devices | avoids false "lost" on tiny networks |
| 19 | Backup `n30` | successful automatic backups seen by the agent in 30 days (kept in state) or the Supervisor list, whichever is larger | the backup entities expose only the latest timestamps |
| 20 | Log spike "> 10× hourly average over 24 h" | the 24 h average includes the current hour | simplest well-defined reading |
| 21 | Device and area names on the Full level "after redaction" | names are only whitespace-normalised and trimmed to 40 chars, not regex-redacted | regexes would mangle normal names; names are user-chosen labels and only sent on the Full level |
| 22 | Redaction rule order 1→12 | the keyword rule (11) runs first, MAC before IPv6, coordinates (8) before plain numbers (7); extra rule for `Bearer`/`Basic` credentials | otherwise later rules split `password=…` or turn `52.229676` into `52.<num>`; all are still redacted, the labels are just more useful |
| 23 | `repairs.py` with a repair flow | issues are created with `ir.async_create_issue` (non-fixable): `relay_unreachable` (24 h), plus **`care_ended`** (relay answered 410) and **`auth_failed`** (401) | there is nothing the user can fix in a dialog |
| 24 | Options "disconnect" | removes the config entry; `async_remove_entry` sends the signed `unpair` (5 s) and deletes both Stores | one code path for "disconnect" and "delete integration" |
| 25 | Pause = switch | the switch writes `options.paused`; option changes are applied in place (no reload, no new grace) and trigger a snapshot | a reload would restart the grace window |
| 26 | Paused client report | the button/service raise a translated error while paused | "pause suppresses everything except heartbeat" |
| 27 | `relay_url` | default constant `DEFAULT_RELAY_URL` (placeholder until `$SHARED_DOMAIN` is known); in advanced mode the user step shows a "Server URL (developers only)" field. `https://` always; plain `http://` only for `localhost` and loopback/private/link-local IPs (no credentials in the URL) | needed for development and e2e tests; the agent token must never travel in clear over the internet |
| 28 | Abort reasons | added `cancelled` (Manager cancelled) | relay may report `cancel` |
| 29 | Entity ids `switch.smarthome_serwis_*` | set explicitly (`entity.entity_id`) so they do not depend on the UI language; names are translated (`translation_key`) | the dashboard card YAML refers to these ids |
| 30 | `ha_restarted` "reported with the first snapshot" | sent as a one-shot info item (push `none`) after the first evaluation when uptime < 10 min | uses the normal alert path; never kept "open" |
| 31 | Supervisor RAM | `homeassistant.stats().memory_percent` (Core container) | that is what the spec's `homeassistant.stats()` returns |
| 32 | (not in spec) loop robustness | the heartbeat and work loops catch any unexpected exception, log the traceback at most once per 6 h, count it (`loop_errors`, `last_error = internal_*`) and continue (work loop pauses 30 s, next evaluation at the normal 5 min cadence) | a single bug or an odd relay answer (e.g. an HTML error page with status 200) used to end the background task until HA restarted, silently stopping monitoring |
| 33 | (not in spec) two pairing flows at once | the flow that finishes second aborts with `already_configured` before writing keys and sends a signed `unpair` for its extra agent | both flows share one keys Store; the late one would overwrite the running entry's keys |

## Verified live (phase 1 review)

`smarthome/e2e/smoke_ha.py` starts a real Home Assistant 2026.2.3 (`hass -c`, minimal configuration.yaml, stub
`frontend` because `hass_frontend` is not installed in the test venv) and the real relay, onboards an owner user, drives
the config flow over the REST API and pairs with the fake Manager. 35 checks: QR view (served without auth, 404 for
unknown tokens and after the pair step), equal SAS on both sides, entry + 7 entities with the fixed ids, keys file mode
0600, heartbeat/snapshot/alerts (button and service) decrypted by the phone, phone replay guard, diagnostics redaction,
pause switch, reload, removal with signed unpair and wiped `.storage`, no integration errors in the HA log.

Docker with `home-assistant:stable` (SPEC 9.2, phase 5) is still not available here. Relay deviations are listed in
`smarthome/relay/README.md`.


* whether the frontend renders the markdown QR image inside a *progress* step description (the view itself works live;
  fallback: the 6-digit code and the link are shown in the same text);
* behaviour on HA 2025.6 (CI matrix entry prepared, marked experimental until the matching test-harness version is pinned);
* resource budget (RAM/CPU) on a Raspberry Pi / HA Green.
