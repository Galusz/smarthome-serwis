"""Constants: thresholds, intervals, protocol version (SPEC 3.8, 3.9)."""

from __future__ import annotations

from typing import Final

DOMAIN: Final = "smarthome_serwis"
AGENT_VERSION: Final = "0.1.0"
PROTOCOL: Final = 1
SCHEMA_VERSION: Final = 1

# Default relay. Replace with the real ``relay.$SHARED_DOMAIN`` before release; it can be
# overridden per entry in the config flow (advanced mode) for development and e2e tests.
DEFAULT_RELAY_URL: Final = "https://sensmos.com/shs"
PRIVACY_URL: Final = "https://github.com/Galusz/smarthome-serwis-opieka/blob/main/PRIVACY.md"

CONF_AGENT_ID: Final = "agent_id"
CONF_RELAY_URL: Final = "relay_url"
CONF_PROTOCOL: Final = "protocol"
CONF_LEVEL: Final = "level"
CONF_SHARE_URL: Final = "share_access_url"
CONF_PAUSED: Final = "paused"
CONF_CONSENT: Final = "consent"

LEVEL_BASIC: Final = "basic"
LEVEL_FULL: Final = "full"
LEVELS: Final = (LEVEL_BASIC, LEVEL_FULL)

# Storage (SPEC 3.11): keys are in a separate Store and never in diagnostics.
STORE_KEYS: Final = f"{DOMAIN}.keys"
STORE_STATE: Final = f"{DOMAIN}.state"
STORE_VERSION: Final = 1
STATE_SAVE_DELAY_S: Final = 300  # write state at most every 5 minutes

# Timing (seconds).
GRACE_PERIOD_S: Final = 600
HEARTBEAT_INTERVAL_S: Final = 60
HEARTBEAT_JITTER_S: Final = 5
HEARTBEAT_START_DELAY_MAX_S: Final = 30
EVALUATE_INTERVAL_S: Final = 300
SNAPSHOT_MIN_INTERVAL_S: Final = 900
# Even an unchanged snapshot is re-sent this often, so Manager can tell
# "healthy and quiet" from "stale" (Manager flags > 45 min).
SNAPSHOT_KEEPALIVE_S: Final = 1200
SNAPSHOT_FULL_INTERVAL_S: Final = 6 * 3600
SNAPSHOT_AFTER_ALERT_S: Final = 30
ALERT_GROUP_WINDOW_S: Final = 120
ALERT_DEDUP_S: Final = 6 * 3600
ALERT_REOPEN_AFTER_RESOLVE_S: Final = 3600
LOG_FLUSH_INTERVAL_S: Final = 60
EVENT_DEBOUNCE_S: Final = 30
DEVICE_REGISTRY_DEBOUNCE_S: Final = 600
CONNECTED_MAX_AGE_S: Final = 180
RELAY_UNREACHABLE_ISSUE_S: Final = 24 * 3600
TRANSPORT_WARNING_EVERY_S: Final = 6 * 3600
LOOP_ERROR_PAUSE_S: Final = 30  # after an unexpected error in the work loop (no busy loop)
BACKOFF_MIN_S: Final = 1.0
BACKOFF_MAX_S: Final = 300.0
BACKOFF_JITTER: Final = 0.2
GOING_DOWN_TIMEOUT_S: Final = 3
GOING_DOWN_EXPECT_S: Final = 600
GOING_DOWN_EXPECT_UPDATE_S: Final = 1800
UNPAIR_TIMEOUT_S: Final = 5
HTTP_TOTAL_TIMEOUT_S: Final = 20
HTTP_CONNECT_TIMEOUT_S: Final = 10

PAIR_POLL_S: Final = 2.0
PAIR_CODE_TTL_S: Final = 600
PAIR_FINISH_TIMEOUT_S: Final = 300

# Alert thresholds (SPEC 3.8, fixed in MVP).
COORDINATOR_LOST_S: Final = 600
DISK_CRIT_PCT: Final = 97.0
DISK_CRIT_FREE_GB: Final = 1.0
DISK_WARN_PCT: Final = 90.0
ENTRY_ERROR_S: Final = 1800
ENTRY_RETRY_S: Final = 3600
BACKUP_STALE_DAYS: Final = 7
BACKUP_FAIL_STREAK: Final = 2
DEV_UNAVAILABLE_S: Final = 2 * 3600
DEV_UNAVAILABLE_CRIT_S: Final = 1800
DEVICE_UNAVAILABLE_MIN_S: Final = 1800  # reported in snapshot after 30 min
BATTERY_REPORT_PCT: Final = 30
BATTERY_LOW_PCT: Final = 10
LOG_SPIKE_MIN: Final = 50
LOG_SPIKE_FACTOR: Final = 10
CERT_EXPIRY_DAYS: Final = 14
RAM_HIGH_PCT: Final = 90.0
RAM_HIGH_S: Final = 1800
DB_LARGE_MB: Final = 3 * 1024
HA_RESTARTED_UPTIME_S: Final = 600
COORDINATOR_UNAVAILABLE_SHARE: Final = 0.8
COORDINATOR_UNAVAILABLE_MIN_DEVICES: Final = 5

ALERT_MAX_ITEMS: Final = 5
ALERT_PAYLOAD_TARGET: Final = 512
CLIENT_REPORT_MAX: Final = 200
LOG_TEMPLATE_MAX: Final = 160
LOG_TEMPLATES_PER_DOMAIN: Final = 5
LOG_MAX_DOMAINS: Final = 30
NAME_MAX: Final = 40

SEV_CRIT: Final = "crit"
SEV_WARN: Final = "warn"
SEV_INFO: Final = "info"
PUSH_HIGH: Final = "high"
PUSH_NORMAL: Final = "normal"
PUSH_NONE: Final = "none"
PUSH_RANK: Final = {PUSH_NONE: 0, PUSH_NORMAL: 1, PUSH_HIGH: 2}

SRC_OK: Final = "ok"
SRC_UNAVAILABLE: Final = "unavailable"
SRC_DISABLED: Final = "disabled"
SRC_ERROR: Final = "error"

DEFAULT_MANUFACTURER: Final = "SmartHome Serwis"
SERVICE_REPORT: Final = "zglos_problem"
ATTR_MESSAGE: Final = "message"

ISSUE_RELAY_UNREACHABLE: Final = "relay_unreachable"
ISSUE_CARE_ENDED: Final = "care_ended"
ISSUE_AUTH_FAILED: Final = "auth_failed"

SIGNAL_UPDATED: Final = f"{DOMAIN}_updated"
# hass.data key: async_remove_entry leaves whether the relay confirmed the unpair (options flow reads it).
UNPAIR_RESULT_KEY: Final = f"{DOMAIN}_unpair_delivered"

# Title of the persistent notifications (brand name, same in every language).
NOTIFY_TITLE: Final = "SmartHome Serwis Opieka"
