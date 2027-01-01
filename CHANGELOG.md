# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed
- **Startup no longer fails on an IPv6 address that is not ready yet.** At boot the daemon
  could start while an address was still undergoing duplicate address detection. Binding it
  failed with "cannot assign requested address", and the whole resolver stayed down until
  systemd restarted it two seconds later. In `private-auto` mode IPv6 addresses are now
  bound right away and answer as soon as the kernel accepts them, for `:53`, DoT and DoH.
  An `explicit` address this host does not have is still an error.
- **`private-auto` follows address changes.** The daemon now starts answering on a
  local-scope address assigned after startup within a few seconds, and stops listening on
  one that was removed, for `:53`, DoT and DoH. This used to need a restart. The DDR address
  hints follow along unless `ipv4_hint`/`ipv6_hint` set them. If a new address cannot be
  bound, that is logged and retried, and everything else keeps serving. This also means the
  daemon claims `:53` on interfaces created later; use `explicit` where that is unwanted.
- **DDR hints no longer include link-local addresses.** The automatic hints, and so the
  ADN's AAAA records, listed the host's `fe80::` addresses. A client cannot connect to those
  without knowing the interface, so it could waste time on them before trying a usable one.

## [0.5.3] — 2027-01-01

### Fixed
- **Certificate deploy hooks keep working across upgrades.** The package reset
  `/etc/splitdns` to `0750` on every upgrade, so an unprivileged ACME deploy user could no
  longer reach `/etc/splitdns/tls`, and the next renewal failed. The directory is now
  `0751`: others can pass through it but not list it; `secrets/` stays `0750`. On the
  first upgrade, world-readable files and directories directly in `/etc/splitdns` are
  given to group `splitdns` and closed to others, so that nothing the old mode hid
  becomes readable.

## [0.5.2] — 2026-12-04

### Fixed
- **The vhost set survives restarts.** A resolver that started before the reverse proxy
  was reachable had an empty vhost set until the next poll, five minutes later, and
  answered the proxy's names with their public records in the meantime. The last fetched
  set is now kept in `vhosts.json` under `[cache] dir` and restored at startup, and until
  the first fetch succeeds it is retried after 2s, doubling up to the poll interval.

## [0.5.1] — 2026-11-22

### Security
- **Scoped TSIG hosts are claimed.** A host listed in any key's `hosts` may now be
  announced as trusted only by the keys that list it; unscoped keys keep every other
  name. Before, an unscoped key (e.g. one that signs DHCP client names) could also speak
  for a name another key was scoped to. Configs without any `hosts` are unaffected.
  Entries restored from the trusted store are checked the same way.

### splitdns-notify
- **`[notify] multicast`** (default `true`): set `false` in `notify.toml` to skip the
  link-local multicast announcement, so a notifier that reaches the resolver by unicast no
  longer needs `-no-multicast` on every call. The flag still overrides the config either
  way (`-no-multicast=false` forces multicast on).

### Packaging / docs
- `splitdnsd` now ships `splitdnsd.minimal.toml` next to the full example in
  `/usr/share/doc/splitdnsd/`.
- The deployment guide and README start from the release `.debs` (checksum-verified),
  with building from source as the alternative, and cover all three packages.

## [0.5.0] — 2026-11-22

### mDNS
- **Trusted allocations survive restarts.** New `[mdns] persist_trusted` (default `true`)
  keeps the trusted store in `<[cache] dir>/mdns-trusted.json` (mode 0600, written on change
  and on shutdown). Previously a restart forgot it, so restricted names answered with their
  public addresses until the notifiers re-announced (up to their cron interval). On load,
  entries whose TSIG key was removed or no longer covers the host, socket entries while the
  notify socket is disabled, and entries past `trusted_grace` are dropped; restored entries
  keep their last-seen time and never trigger DDNS write-back.

### Packaging
- **Self-build:** autobuild fails (and emails) when the installed packages are newer than its
  shipped source, instead of reporting "up to date" forever; the version stamp also reads
  `golang-1.NN-go` when the `golang-1.NN` metapackage is not installed.

### CI
- vet/vuln, race tests and fuzz run on Go 1.26.x with govulncheck v1.10.0; lint stays on the
  go.mod minimum (1.24).

## [0.4.0] — 2026-11-21

### DDNS
- **Host-scoped TSIG keys.** `[[ddns.tsig_keys]]` entries take an optional `hosts` list of
  bare host labels. A signature made with a scoped key authenticates only those hosts; any
  other host in the same packet is graded as if the packet were unsigned (it still updates the
  volatile `*.local` view, but cannot trigger write-back or mint a trusted entry). Unscoped
  keys behave as before. This lets each off-box notifier carry its own key without being able
  to move anyone else's records.
- **Periodic reconcile.** New `[ddns] reconcile` (default `30m`, `0` disables): the writer
  re-checks every host whose announcement it accepted and repairs drift. Previously a write
  that failed (API outage), was rate-limited, or was undone by hand stayed wrong until the
  host's address changed again. The pass replays only already-authorized state under the
  existing guards (`eligible`, per-host `rate`, global bucket) and never deletes records
  without a fresh announcement. A failed record lookup at announcement time is remembered
  too, so an outage at that moment is repaired once the API answers.

## [0.3.0] — 2026-07-08

### Local plane: trust tiers + search-collision recovery
- **Trusted vs self-announced mDNS.** The per-packet trust already computed at ingest (a
  valid TSIG signature or a unix-socket peer-cred = *strong*; a `trusted_sources` source IP =
  *weak*, spoofable) is now carried into the local view. A **strong** announcement (the notify
  channel pushing static allocations) creates a persistent, shadow-immune *trusted* entry that
  **survives host-down** — it is configuration, not a liveness signal — and is removed only by
  an explicit trusted withdrawal or the new `[mdns] trusted_grace` cap (default 7d; `0` = hold
  forever). A weak source-IP announcement keeps only its historical DDNS-trigger role; it can
  no longer mint a persistent view entry. New `[mdns] max_trusted` (default 1024) bounds the
  store independently of the volatile-cache LRU. An untrusted announcement (or spoofed goodbye)
  can neither evict nor downgrade a trusted address.
- **Search-list collision recovery.** A query that carries the local domain or `.local` as a
  label together with a managed zone — `host.lan.example.com`, `host.example.com.lan` (any
  order) — is a client search-list artifact (the stub re-appended its search domain after
  `host.lan` NXDOMAINed). It is now resolved from the **local plane** under the queried name,
  never the zone's public wildcard: the reported "`ping host.lan` → public IP" leak is closed.
  A **restricted** name (a vhost or a DDNS-eligible name) is served from the **trusted tier
  only**, so a self-announced mDNS spoof can never place an address for it under the public
  namespace; an unrestricted name resolves to its self-announced address on every spelling
  (the accepted mDNS collision risk). Under a managed apex only site-local addresses are
  served (no public address leaks into the zone's namespace). Answers are existence-consistent
  (RFC 2308/8020) and carry the zone SOA only when the queried name is actually under the apex.

## [0.2.2] — 2026-07-04

### Fixed
- `splitdns-notify-relay.socket`: the run-dir was `DirectoryMode=0750`, so a writer (a
  DHCP hook's user, in group `splitdns-notify`) could not traverse it to reach the socket
  and every write got EACCES. Now `0755` (the socket's own `0660`+group is the gate).
- Relay service is `Type=exec` (was `notify`) so it can't hang on a readiness handshake;
  the socket is systemd-owned and already bound.

## [0.2.1] — 2026-07-04

### splitdns-notify relay
- `splitdns-notify --listen` runs as a small socket-activated relay: it reads
  `<host> <addr>...` datagrams from a unix socket and performs the signed announce for each,
  so the TSIG key lives in one service and an unprivileged caller needs none. `--relay
  <socket>` is the matching built-in client (no `socat`/`nc` dependency).
- The `splitdns-notify` package ships and enables `splitdns-notify-relay.socket`
  (`/run/splitdns-notify/lease-relay.sock`, group `splitdns-notify`) + its hardened service,
  and installs a ready-to-edit Kea DHCP lease hook (`kea-notify-hook.sh`) so a dynamic host
  resolves promptly. Add the DHCP hook's user to the `splitdns-notify` group to authorize it.

## [0.2.0] — 2026-07-03

### Encrypted client front-end (DoT/DoH) + DDR — opt-in, off by default
- Optional DNS-over-TLS (RFC 7858) and DNS-over-HTTPS (RFC 8484) listeners for LAN clients,
  reusing the `:53` query pipeline (so `[access]`, the answer cache, and the rebind filter
  apply unchanged) with no new dependencies. Configured under `[encrypted]`.
- Discovery of Designated Resolvers (RFC 9462): synthesizes the SVCB designation at
  `_dns.resolver.arpa` (and answers the ADN's A/AAAA via split-horizon) so ChromeOS/Chrome
  auto-upgrade and Android uses opportunistic DoT — instead of defecting to a public
  resolver that bypasses split-horizon. Advertised only while a valid certificate is loaded.
- Operator-provided certificate for the Authentication Domain Name, hot-reloaded on SIGHUP
  or file change (validate-before-swap; never serves an expired cert). Fail-closed: a bad
  cert degrades to Do53-only without taking DNS down; `-check-config` hard-fails on it.
- DNR (RFC 9463) documented as an operator DHCP/RA recipe (no daemon code). See
  `guide/encrypted-dns.md`.
- Diagnostics console gains an **Encrypted & DDR** panel (certificate ADN/expiry/SANs/
  validity, DoT/DoH listeners, the SVCB actually served, and an upgrade-readiness
  checklist that pinpoints *why* clients don't upgrade), a **transport query tool**
  (issue a Do53/DoT/DoH query at the resolver and see the answer plus the TLS handshake),
  and **per-query transport** — a `proto` column on recent queries, a transport rollup,
  and per-client lifetime protocol counts (did this client ever upgrade?).

### Local plane (mDNS / DNS-SD)
- Configurable unicast local domain (`[mdns] local_domain`, default `lan`) served from the
  passive mDNS view alongside `*.local`, with serve-stale (`stale_grace`) and a
  goodbye cushion (`goodbye_grace`) so hosts don't blink out behind a reflector/avahi bounce.
- On-demand resolution (`[mdns] resolve_on_demand`, default on): an unknown local host
  triggers a bounded, rate-limited targeted mDNS query and a short wait
  (`resolve_on_demand_wait`), so a quiet device is found on first ask. Never queries a
  managed name; a solicited reply can never move a Cloudflare record.
- Unicast DNS-SD serving (`[mdns] serve_dnssd`, default on): local names answer SRV/TXT/PTR
  synthesized from captured mDNS services, so clients resolve/browse services across VLANs.
- Active DNS-SD discovery (`[mdns] service_discovery`, default on) runs only while the
  diagnostics console is open — zero active multicast when idle.
- Diagnostics console mDNS forward/reverse panels show per-host hardware vendor (MAC OUI via
  the optional `ieee-data` package), captured Bonjour services with SRV ports, and a
  model/friendly name from TXT — on a whole-row hover — plus a redacted config panel.

### Resolver
- `resolver.arpa` (RFC 9462 special-use domain) is answered locally: authoritative NODATA
  when DDR is off, the synthesized SVCB designation when on — never forwarded upstream.

### Security
- Diagnostics control actions require a same-origin custom request header in addition to the
  Fetch-Metadata check, so a cross-site page cannot trigger a control action even on a
  no-password loopback bind.
- TSIG-authenticated dynamic-DNS triggers are single-use within the signature validity
  window, so a captured signed announcement cannot be replayed.

## [0.1.0] — 2026-06-25

First public release: a split-horizon DNS resolver that mirrors Cloudflare-hosted
zones read-only, flattens tunnel/proxy indirection to direct LAN addresses, serves
`*.local` (mDNS) and reverse zones, redirects vhost names at an internal reverse
proxy, and forwards everything else over DoT — all from a zero-I/O hot path. It ships
as three Debian packages: the `splitdnsd` server, the standalone `splitdns-notify`
mDNS helper, and the optional `splitdnsd-selfbuild` unattended security-rebuild package.

### Resolver
- Authoritative Cloudflare mirror with SOA-serial polling and a persistent warm cache
  (fail-static cold start).
- Tunnel/proxy flattening, vhost redirect with per-zone exclusions, wildcard/ENT
  synthesis, reverse (PTR) zones with optional prefix auto-detection.
- DoT forwarding with audited cleartext fallback and a per-upstream circuit breaker.
- DNS-rebinding protection, EDNS0/TC truncation, RFC 8482 minimal-ANY, RFC 2308 negative
  caching, and an answer cache with serve-stale.
- Worker supervisor with panic recovery, stall detection, and an sd_notify watchdog
  gated on an in-process liveness probe.
- Tiered diagnostics console (read-only views always on; dangerous controls password/
  socket-gated and off by default). Hardened systemd unit and man pages.

### Dynamic-DNS write-back
- Opt-in, double-guarded (disabled + dry-run by default), update-only on existing A/AAAA
  records, with an eligibility allowlist, per-host rate limits, and a hash-chained audit
  log.
- Authenticated triggers: a peer-credential-checked local socket; **group-authorized**
  socket access (`[ddns].notify_groups` — POSIX-ACL, multiple groups, no shared key, no
  `CAP_CHOWN`); **TSIG-signed announcements** (RFC 8945, honored regardless of source IP,
  defeating UDP spoofing while staying fire-and-forget — `splitdns-notify --genkey` mints
  a key); and/or trusted source networks. `require_signature` rejects unsigned triggers.

### Packaging
- Split into `splitdnsd` (server) and a standalone `splitdns-notify` (mDNS-announce
  helper — one static binary, no service/user/config), so hosts that only announce
  themselves never pull in the server; `splitdnsd` Recommends it. The helper reads a
  `[notify]` config file (servers, signing key, resolver socket path).
- **`splitdnsd-selfbuild`** (optional): rebuilds the static binaries against the current
  apt Go toolchain when it changes (apt-hook-triggered + weekly backstop), installing only
  after `-check-config` + a DNS health check with automatic rollback and email-on-failure
  (`default-mta | mail-transport-agent`; no MTA hard-coded). This is how a static binary
  picks up Go-stdlib/dependency CVE fixes on `apt dist-upgrade`. Version-forwarding
  (`scripts/pkg-version.sh`) keys the package version on the apt `golang-1.NN` package
  version, so an Ubuntu stdlib backport is a strictly-greater version apt offers as an
  upgrade. It does not hard-depend on the other two packages (it Recommends them), so any
  combination of the three is a valid install, and it rebuilds + reinstalls either one if
  it is removed. Produced by both the canonical `debian/` (dpkg-buildpackage) path and the
  `build-deb.sh` fallback.

### Testing & CI
- Race-enabled unit/integration tests, parser fuzzing, a network-namespace e2e harness,
  an adversarial chaos suite, and a golden-parity harness. CI gates on vet, govulncheck,
  golangci-lint, race tests, short fuzz, and a pristine/no-attribution scan.

[Unreleased]: https://github.com/gutschke/splitdns/compare/v0.5.3...HEAD
[0.5.3]: https://github.com/gutschke/splitdns/releases/tag/v0.5.3
[0.5.2]: https://github.com/gutschke/splitdns/releases/tag/v0.5.2
[0.5.1]: https://github.com/gutschke/splitdns/releases/tag/v0.5.1
[0.5.0]: https://github.com/gutschke/splitdns/releases/tag/v0.5.0
[0.4.0]: https://github.com/gutschke/splitdns/releases/tag/v0.4.0
[0.3.0]: https://github.com/gutschke/splitdns/releases/tag/v0.3.0
[0.1.0]: https://github.com/gutschke/splitdns/releases/tag/v0.1.0
