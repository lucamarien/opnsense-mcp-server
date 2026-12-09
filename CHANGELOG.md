# Changelog

All notable changes to this project will be documented in this file.

This project follows [Semantic Versioning](https://semver.org/).

## [0.5.0] - 2026-06-10

Framework-compliance release: consolidated tool surface (81 → 68 tools, under a
<69 budget), MCP protocol features (annotations, prompts, resources), a
corrected NAT safety story, and hardened defaults. Breaking — see the migration
table below.

### Breaking — tool surface consolidation

Write tools now follow one pattern: `opn_list_*` reads + `opn_manage_*(action=...)`
writes (HAProxy keeps its resource_type CRUD). Migration:

| Removed (v0.4) | Replacement (v0.5) |
| --- | --- |
| `opn_add/update/delete/toggle_firewall_rule` | `opn_manage_firewall_rule(action=add\|update\|delete\|toggle)` |
| `opn_set_rule_categories` | `opn_manage_firewall_rule(action=update, categories=...)` |
| `opn_add/update/delete/toggle_alias` | `opn_manage_alias(action=...)` |
| `opn_add/update/delete_nat_rule` | `opn_manage_nat_rule(action=...)` |
| `opn_add/delete_firewall_category` | `opn_manage_firewall_category(action=...)` |
| `opn_add/update/delete_dns_override` | `opn_manage_dns_override(action=...)` |
| `opn_add_dnsbl_allowlist` + `opn_remove_dnsbl_allowlist` | `opn_edit_dnsbl_allowlist(add_domains, remove_domains)` |
| `opn_update_dnsbl` | renamed `opn_apply_dnsbl` (it reloads; it never updated config) |
| `opn_list_kea_leases`, `opn_list_dnsmasq_leases` | `opn_list_dhcp_leases(backend=auto\|dnsmasq\|kea\|isc)` |
| `opn_add/update/delete_dnsmasq_range` | `opn_manage_dnsmasq_range(action=...)` |
| `opn_add/update/delete_ddns_account` | `opn_manage_ddns_account(action=...)` |
| `opn_crowdsec_alerts` | merged into `opn_crowdsec_status(search, limit)` |

Note: the rule verdict parameter on `opn_manage_firewall_rule` is `rule_action`
(pass/block/reject) — `action` selects the operation.

### Security & correctness

- **NAT rollback claim corrected** (verified in opnsense/core source): the filter
  savepoint never covered the d_nat model, and d_nat's own revert is broken
  upstream. NAT writes are now apply-only via `firewall/d_nat/apply` and the
  docstrings say so honestly. The previous "60s auto-revert" for NAT was false.
- `opn_reconfigure_haproxy` now runs configtest first and refuses to apply a
  failing configuration.
- `include_sensitive=true` additionally requires `OPNSENSE_ALLOW_SENSITIVE=true`
  server-side — the model can no longer self-elevate to read secrets.
- `http://` URLs are refused unless `OPNSENSE_ALLOW_INSECURE_HTTP=true`
  (credentials travel as Basic Auth).
- Pattern-based secret redaction (substrings + `*key` suffix) replaces the
  9-name exact list; non-secret flags (passwordauth) allowlisted.
- Redaction extended for tags the patterns still missed (merged from main):
  cert/CA `prv`, user `authorizedkeys`/`otp_seed`, `ldap_bindpw`, WPA `passphrase`,
  WEP `keys`, legacy OpenVPN `tls`/`auth_pass`, WireGuard/Zabbix PSKs, SNMP
  `community`, RFC 2136 `keydata`, PPP `simpin`, ACME/Caddy credentials (`*_pass`,
  `*pw`). Non-secret side effects: BGP `community` values and the
  `system/ssh/keys` algorithm list are blanked too.
- `opn_download_config` refuses (`unparseable_config`) instead of returning the
  raw, unredacted XML when it cannot parse the config, and blanks a sensitive
  element whole (children and attributes), as `opn_get_config_section` already
  did (merged from main).
- SavepointManager refuses overlapping savepoints inside the 60s confirmation
  window (undefined upstream semantics).
- CrowdSec counts use the API `total` field (previously capped at page size).
- `opn_configure_mdns_repeater` preserves existing blocklist/CARP settings.
- New `OPNSENSE_API_STYLE=camel|snake` override lets API keys without the
  firmware/status privilege use the server (version detection is skipped).
- **Path traversal past the endpoint blocklist** (merged from main): caller-supplied
  UUIDs were appended to the request path unchecked, so a UUID such as
  `../../../core/system/halt` passed the blocklist and reached `/api/core/system/halt`.
  A path suffix must now be a single plain segment (`[A-Za-z0-9_.,-]`, not `.`/`..`),
  and the blocklist collapses dot segments before matching. Reported by @PaulWaldo in #6.
- `core/firmware/reboot` is blocklisted alongside `core/system/reboot`, and hostname
  validation for the diagnostics tools rejects tab characters (merged from main, #6).

### Fixed

- **Firewall on OPNsense 26.7+:** the savepoint handling from 0.4.1 (below) is merged
  into the consolidated tools. `opn_manage_firewall_rule`, the delete of
  `opn_manage_firewall_category`, `opn_add_icmpv6_rules` and `opn_confirm_changes`
  probe the savepoint API once per session and apply directly when OPNsense reports it
  gone; `opn_mcp_info` reports `savepoint_support`. The overlapping-savepoint guard
  only applies where savepoints exist.
- **Aliases on OPNsense 26.7+ never reached pf:** `opn_manage_alias` only saved to
  config.xml and relied on a later filter apply to load the tables. 26.7's
  `applyAction()` reloads with `skip_alias`, so rules referencing a new or changed
  alias kept matching an empty or stale table. Every alias write now calls
  `firewall/alias/reconfigure` and reports `applied` (plus `apply_error`).
- **Bare-array responses** (merged from main): the API client normalizes every JSON
  response to a dict, wrapping bare arrays (`getArp`, `getNdp`) in the
  `rows`/`rowCount` envelope, because MCP structured content must be a dict.
  Contributed by @RyanMelena in #7.
- `opn_mcp_info` detects the OPNsense version itself instead of reporting `null` when
  it is the first call after a server start, and reports `version_detection_error`
  when the firewall is unreachable (merged from main). Contributed by
  @ShockinglyMoist in #3.

### Added

- **MCP protocol features:** ToolAnnotations (readOnly/destructive/idempotent/
  openWorld) on all 68 tools; prompts `ipv6_migration`, `expose_service`,
  `remediate_audit`; resources `opnsense://inventory` and
  `opnsense://config/{section}`.
- **New tools:** `opn_find_host` (one lookup across ARP/NDP/DHCP leases/DNS
  overrides), `opn_system_health` (memory/disk/load/uptime/temperature),
  `opn_traffic_top` (per-host bandwidth snapshot), `opn_list_dnsmasq_hosts` +
  `opn_manage_dnsmasq_host` (dnsmasq static host reservations, from #8 by
  @naeem-ahmed; the budget was raised from <65 to <67 for them),
  `opn_list_kea_reservations` + `opn_manage_kea_reservation` (the same pair
  for Kea DHCPv4 reservations; budget <67 to <69).
- `opn_arp_table`/`opn_ndp_table` gained `search`/`limit` (previously unbounded).
- Closed-set parameters are now `Literal` enums (validated client-side).
- Uniform error envelope `{"error", "error_type", "status_code", "hint"}` on all
  tools; plugin-missing errors carry an actionable hint.
- Untrusted-data notes on tools surfacing device-supplied strings (lease
  hostnames, ARP/NDP, CrowdSec alerts, firewall log, DNS lookups).
- Convention meta-tests (annotations/docstrings/revert-story) and a 90% coverage
  gate in CI; tool budget (<69) enforced by test.
- Docker image runs as non-root; OCI labels; fastmcp bounded `>=2.0,<4`
  (suite verified against fastmcp 3.4.2).

### Future ideas (verified feasible, not implemented to respect the tool budget)

- Wake-on-LAN (`wol/wol/set`, os-wol plugin)
- IDS status/alerts (`ids/service/status`, `ids/service/queryAlerts`)
- System certificate inventory (`trust/cert/search`)

## [0.4.1] - 2026-08-19

### Added

- `opn_mcp_info` reports `savepoint_support` (`true`/`false`/`null` when unprobed), so
  rollback availability can be checked before the first write instead of being discovered
  from the result of one.

### Fixed

- **Firewall:** all savepoint-protected write tools failed with `Endpoint not found` on
  OPNsense 26.7+. Upstream removed the filter savepoint/rollback actions in core commit
  `17b8461` and the re-added `applyAction()` no longer accepts a revision parameter, so
  `firewall/filter/savepoint` and `firewall/filter/cancelRollback` are gone. This broke
  `opn_add_firewall_rule`, `opn_update_firewall_rule`, `opn_delete_firewall_rule`,
  `opn_toggle_firewall_rule`, `opn_add_nat_rule`, `opn_update_nat_rule`,
  `opn_delete_nat_rule`, `opn_delete_firewall_category`, `opn_set_rule_categories`,
  `opn_add_icmpv6_rules` and `opn_confirm_changes` — the savepoint call aborted every
  write before it reached the actual endpoint.

### Changed

- `SavepointManager` probes the savepoint API once per session and degrades to
  direct-apply mode when it is absent: `create()` returns an empty revision, `apply()`
  is sent without the revision suffix, and `opn_confirm_changes` returns
  `not_applicable`. Detection is a runtime endpoint probe rather than a version gate;
  the detected version only corroborates a 404 whose error body is localised.
- Tool docstrings and result messages no longer promise a 60-second auto-revert
  unconditionally. **On OPNsense 26.7+ firewall changes apply immediately and are not
  rolled back automatically** — take a config backup before write operations.
- Degrade detection requires OPNsense's own "endpoint does not exist" answer: a bare HTTP
  404 from a reverse proxy or WAF no longer strips the rollback net, and once savepoints
  are proven to work in a session a later failure raises instead of silently downgrading.
  `opn_confirm_changes` therefore never reports `not_applicable` while a rollback timer
  from this session may still be armed.
- `opn_add_icmpv6_rules` no longer claims changes were applied when every rule creation
  failed and `apply()` was skipped.

## [0.4.0] - 2026-03-27

### Added

- **Firewall:** 6 new CRUD tools for full alias and rule lifecycle management:
  - `opn_update_alias` — update alias name, content, type, or description (read-modify-write)
  - `opn_delete_alias` — delete an alias by UUID
  - `opn_toggle_alias` — toggle alias enabled/disabled state
  - `opn_update_firewall_rule` — update any field on a filter rule (savepoint-protected)
  - `opn_update_nat_rule` — update a NAT port forwarding rule (savepoint-protected)
  - `opn_delete_nat_rule` — delete a NAT port forwarding rule (savepoint-protected)
- **DNS:** 2 new tools completing DNS override lifecycle:
  - `opn_update_dns_override` — update hostname, domain, server, or description
  - `opn_delete_dns_override` — delete a DNS host override
- **DHCP:** 2 new tools completing dnsmasq range lifecycle:
  - `opn_update_dnsmasq_range` — update range addresses, lease time, or RA config
  - `opn_delete_dnsmasq_range` — delete a DHCP range
- **Services:** 2 new tools completing DDNS account lifecycle:
  - `opn_update_ddns_account` — update DDNS account settings (password write-only)
  - `opn_delete_ddns_account` — delete a DDNS account
- 10 new API endpoint registrations with dual camelCase/snake_case support

## [0.3.5] - 2026-03-25

### Added

- **System:** `opn_mcp_info` — query MCP server version, write mode, detected OPNsense version, and API style
- **System:** MCP server version now included in protocol-level `initialize` handshake via FastMCP
- **DNS:** `opn_update_dnsbl` — reload DNSBL blocklist files and restart Unbound without config changes (manual recovery tool)

### Fixed

- **DNS:** DNSBL tools (`opn_set_dnsbl`, `opn_add_dnsbl_allowlist`, `opn_remove_dnsbl_allowlist`) now restart Unbound after regenerating blocklist files, flushing DNS cache so changes take effect immediately. Previously, old cached `0.0.0.0` entries (TTL 72000s) persisted and toggling DNSBL off→on left lists unloaded.

### Changed

- **DNS:** DNSBL tool response format changed from `{"applied": "OK"}` to `{"dnsbl_status": "OK", "service_status": "ok"}` for clearer status reporting

## [0.3.4] - 2026-03-24

### Added

- **DNS:** 5 new DNSBL (DNS Blocklist) management tools:
  - `opn_list_dnsbl` — list blocklist configurations with providers and status
  - `opn_get_dnsbl` — get full blocklist config by UUID (providers, allowlists, settings)
  - `opn_set_dnsbl` — update blocklist settings (read-modify-write, preserves unmodified fields)
  - `opn_add_dnsbl_allowlist` — add domains to allowlist without overwriting existing entries
  - `opn_remove_dnsbl_allowlist` — remove domains from allowlist
- **DNS:** 8 new API endpoints registered for Unbound DNSBL operations
- **Integration tests:** DNSBL read-only tests in live test suite, plus dedicated write round-trip test

### Changed

- **CI:** Updated GitHub Actions to Node.js 24-compatible versions (checkout v5, setup-python v6, docker/login-action v4, docker/build-push-action v7)
- **Docs:** Replaced arbitrary tool count cap with quality guidelines (no overlapping tools, clear naming)

## [0.3.3] - 2026-03-23

### Added

- **Firewall:** `opn_add_firewall_rule` now supports 8 additional parameters:
  - `destination_not` — invert destination match (e.g. `!Private_Networks` for internet-only rules)
  - `sequence` — control rule ordering within priority groups
  - `source_not` — invert source match
  - `categories` — assign category UUIDs at creation time (saves extra API roundtrip)
  - `source_port` — source port filtering
  - `log` — per-rule logging toggle
  - `gateway` — policy-based routing via specific gateway
  - `quick` — now configurable (was hardcoded to True); set False for last-match-wins logic

## [0.3.2] - 2026-03-17

### Fixed

- **Diagnostics:** `opn_dns_lookup` now sends correct API payload (`dns.settings.hostname` instead of `dns.hostname`) — lookups were silently failing with validation error
- **VPN:** `opn_ipsec_status` now uses POST for `searchPhase1`/`searchPhase2` endpoints — GET was returning empty or failed responses
- **VPN:** `opn_openvpn_status` now uses POST with pagination for all three search endpoints (instances, sessions, routes)
- **Services:** `opn_crowdsec_status` now uses POST for decisions/alerts search — consistent with `opn_crowdsec_alerts`

### Security

- **Diagnostics:** Expanded hostname validation to reject additional shell metacharacters (`(`, `)`, `{`, `}`, `<`, `>`, `'`, `"`, `\`, space)
- **Diagnostics:** `opn_dns_lookup` now validates the `server` parameter against the same injection rules as `hostname`

### Changed

- **Firewall:** `opn_firewall_log` now supports client-side filtering via `source_ip`, `destination_ip`, `action`, `interface`, and `limit` parameters — reduces context window size when investigating specific devices

## [0.3.1] - 2026-02-25

Packaging readiness and documentation sync.

### Fixed

- Version numbers synced across pyproject.toml, \_\_init\_\_.py, and CHANGELOG (was stuck at 0.1.0)
- README updated to document all 60 tools (was 57 — missing firewall categories, ICMPv6 rules, NDP table, IPv6 status)
- Narrowed broad `except Exception` to specific exceptions in `opn_ipv6_status`

### Added

- CLI entry point: `opnsense-mcp` command available after `pip install`
- `__main__.py` for `python -m opnsense_mcp` support
- PEP 561 `py.typed` marker for downstream type checking
- Test registration updated to cover all 60 tools

## [0.3.0] - 2026-02-22

Comprehensive security audit overhaul — from 4 surface-level checks to 11 in-depth security areas with compliance framework tagging.

### Changed

- **Security:** `opn_security_audit` completely rewritten with 11 audit sections (was 4):
  - **Firewall rules:** Paginated analysis (no more 500-row cap), MVC + legacy config.xml rules, broad source/destination detection, port grouping best practices (SSH isolation, mixed service detection), management port exposure on WAN, insecure protocol detection (FTP, Telnet, plaintext SMTP/POP3/IMAP/LDAP, rsh/rlogin)
  - **NAT port forwarding:** Dangerous port exposure, unrestricted sources, UDP amplification risk, insecure protocol forwarding
  - **DNS security:** DNSSEC validation, DNS-over-TLS forwarding, resolver identity/version hiding
  - **System hardening:** Web GUI HTTPS enforcement, SSH root login/password auth/default port, remote syslog configuration
  - **Services:** Expanded critical service list (7 services, was 4), CrowdSec plugin detection
  - **Certificates:** ACME + system certificate store + CA certificates (not just ACME)
  - **VPN security:** WireGuard config audit with stale peer detection, IPsec status, OpenVPN instances
  - **HAProxy security:** HTTP frontend detection, HTTPS redirect checks, backend health checks, security header audit (HSTS, X-Frame-Options, X-Content-Type-Options)
  - **Gateway health:** Down/offline detection, packet loss >5%, latency >100ms
  - **Compliance tagging:** Every finding tagged with applicable PCI DSS v4.0, BSI IT-Grundschutz, NIST SP 800-41, and CIS Benchmark controls. Manual review items listed separately.

### Added

- 6 new read-only API endpoint registrations: WireGuard server/client search, HAProxy frontend/backend/server/action search
- `_fetch_all_pages` pagination helper for unbounded rule analysis
- Port parsing, classification, and insecure protocol detection helpers
- 97 security tests (was 18)

## [0.2.0] - 2026-02-22

Expands from 35 to 41 tools with NAT port forwarding, full VPN coverage, DNS write operations, and static route visibility.

### Added

- **Firewall:** `opn_list_nat_rules` — list NAT port forwarding (DNAT) rules with search/pagination
- **Firewall:** `opn_add_nat_rule` — create NAT port forwarding rules with savepoint protection
- **VPN:** `opn_ipsec_status` — IPsec tunnel status (IKE Phase 1 + ESP/AH Phase 2)
- **VPN:** `opn_openvpn_status` — OpenVPN instances, sessions, and routes
- **DNS:** `opn_add_dns_override` — add Unbound host overrides (A/AAAA) with auto-reconfigure and input validation
- **Network:** `opn_list_static_routes` — list configured static routes with search/pagination
- 11 new API endpoint registrations with dual camelCase/snake_case support
- DNS input validation (hostname, domain, IP address regex)
- NAT protocol validation (TCP, UDP, TCP/UDP)

## [0.1.0] - 2026-02-21

Initial release with 35 tools across 9 domains.

### Added

#### Phase 1: Foundation

- Core infrastructure: config loading, API client with HTTP Basic Auth, SSL verification, 30s timeout
- OPNsense version auto-detection (camelCase for pre-25.7, snake_case for 25.7+)
- Dual endpoint registry supporting both API naming conventions
- Endpoint blocklist: `halt`, `reboot`, `poweroff`, `firmware update/upgrade` are permanently blocked
- FastMCP server with STDIO transport
- 16 read-only tools:
  - **System:** `opn_system_status`, `opn_list_services`, `opn_gateway_status`
  - **Network:** `opn_interface_stats`, `opn_arp_table`
  - **Firewall:** `opn_list_firewall_rules`, `opn_list_firewall_aliases`, `opn_firewall_log`
  - **DNS:** `opn_list_dns_overrides`, `opn_list_dns_forwards`, `opn_dns_stats`
  - **DHCP:** `opn_list_dhcp_leases`
  - **VPN:** `opn_wireguard_status`
  - **Services:** `opn_haproxy_status`, `opn_list_acme_certs`, `opn_list_cron_jobs`

#### Phase 2: Write Operations

- SavepointManager for safe firewall modifications with 60-second auto-rollback
- Write guard requiring `OPNSENSE_ALLOW_WRITES=true` environment variable
- 8 write tools:
  - **Firewall:** `opn_confirm_changes`, `opn_toggle_firewall_rule`, `opn_add_firewall_rule`, `opn_delete_firewall_rule`, `opn_add_alias`
  - **DNS:** `opn_reconfigure_unbound`
  - **Services:** `opn_reconfigure_haproxy`

#### Phase 3: Advanced Features

- **Security:** `opn_security_audit` — comprehensive firewall audit (firmware, permissive rules, disabled rules, critical services, ACME certificates)
- **Config:** `opn_download_config` — download `config.xml` with XML-aware sensitive data stripping (passwords, keys, secrets redacted by default)
- **Config:** `opn_scan_config` — session-cached full configuration scan with runtime inventory
- **Config:** `opn_get_config_section` — retrieve individual config sections as structured JSON
- **Diagnostics:** `opn_ping` (async job-based with guaranteed cleanup), `opn_traceroute`, `opn_dns_lookup`, `opn_pf_states`
- **DHCP:** `opn_list_kea_leases` — Kea DHCP server leases
- **DHCP:** `opn_list_dnsmasq_leases` — dnsmasq DNS/DHCP server leases
- **Services:** `opn_crowdsec_status`, `opn_crowdsec_alerts` — CrowdSec security engine status and alerts
- ConfigCache system for session-scoped config caching with automatic invalidation on writes
- Hostname input validation against shell metacharacter injection
- `get_text()` API client method for non-JSON responses (XML config backup)

### Security

- Bandit security scanning via Ruff (S105/S106/S107 for hardcoded credentials, S501 for SSL verification)
- Strict mypy type checking
- All tests use mocked API — no real OPNsense credentials in test suite
- 242 tests with full coverage of security-critical paths
