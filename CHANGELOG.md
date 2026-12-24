# Magic V2Ray v1.30.6 Release Notes

Fixes the passive network trigger stopping permanently after `service.sh`
auto-starts on demand:

- **Persistent RDWR FIFO in `service.sh` control loop:** previously the
  control loop closed and re-opened `control.pipe` on every `read`, which
  caused the kernel to discard buffered lines whenever two writers raced
  (such as `proxy_control.sh trigger_apply` racing with the boot
  sequencer's `start_monitor`), leaving `monitor_net_interfaces` never
  started so network changes were never observed. Holding `control.pipe`
  open `O_RDWR` on fd 7 prevents dropped commands, paired with a per-call
  `ack:<pid>` reply FIFO in `proxy_control.sh` for synchronous barriers.
- **Self-healing interface monitor (`ensure_iface_monitor`):** `trigger_apply`
  and `trigger_info` also verify `monitor_net_interfaces` is alive and
  restart it if it ever exited.

# Magic V2Ray v1.30.5 Release Notes

Fixes trigger and manual Start becoming unavailable (`service is not
running; reboot to recover`) after flashing without a reboot or when a
stale daemon holds the service lock:

- **Automatic service recovery in `proxy_control.sh`:** when
  `control.pipe` is missing, `proxy_control.sh` now starts `service.sh` on
  demand and waits up to 5 s for its control loop instead of failing with
  `service is not running`.
- **Health-checked service lock in `service.sh`:** `acquire_service_lock`
  now verifies that `control.pipe` and `control_loop.pid` are actually
  alive before refusing to start, and cleans up orphaned `service.sh`
  subshells or competing `xhuskydg_helper service` processes.
- **Fixed slow / failing image & parallel asset loads (TUN MTU 1350):**
  `xraytun0` and `tun-in` were hardcoded to `mtu: 8500` instead of
  honoring `settings.mtu` (default `1350`), which caused gVisor TUN
  `connection reset` failures under concurrent app/browser connections
  (8/8 parallel image loads timing out → 8/8 succeeding after switching
  to `1350`). `prepare_runtime_config` also rewrites legacy `"mtu": 8500`
  in existing saved configs at launch.

# Magic V2Ray v1.30.4 Release Notes

Fixes domain-based Spoof SNI / `decoy222` nodes (such as Viettel 0-balance
SIM configs using `www.speedtest.net`) failing DNS resolution with
`lookup ...: no such host`:

- **Use live carrier/Wi-Fi DNS for `outbound-dns-1`:** `helper.js` now
  places `localdns` first in `purpose: ["outbound"]` DNS servers, and
  `service.sh` (`prepare_runtime_config`) resolves `localdns` (as well as
  previously saved `outbound-dns-1` `1.1.1.1` entries) to the active
  interface's live IPv4 DNS from `dumpsys connectivity` at Xray launch.
  On 0-balance cellular SIMs where `1.1.1.1` / `8.8.8.8` are blocked,
  carrier DNS resolves zero-rated proxy domains immediately while `1.1.1.1`
  and DoH remain as fallbacks.
- **Node HTTP/IP probe fixes:** throwaway probe instances in `main.js`
  also substitute the live carrier DNS and run under `gid=9999` so
  Check HTTP / Check IP works on 0-balance SIMs and `decoy222` nodes even
  while Xray is running.

# Magic V2Ray v1.30.3 Release Notes

Fixes slow (15–20 s) auto-start when switching to SIM 1 / 0-balance mobile
SIMs with domain-based proxy targets:

- **Remove blocking ICMP/DNS ping gate before starting Xray:** on
  0-balance cellular SIMs with domain targets (such as `www.speedtest.net`),
  the pre-start `ping` check stalled for 7–15 seconds on carrier DNS before
  Xray could launch. Since `interface_has_usable_route` and the handover
  settle timer already verify route readiness, Xray now starts immediately
  using its own direct outbound DNS (`purpose: ["outbound"]`) and Spoof SNI.
- **Faster handover response:** lowered `TRIGGER_SETTLE_SECONDS` to 1 s
  (on top of the 1 s interface monitor burst debounce), and prevented
  background 2 s re-check timers while disconnected in Airplane Mode.

# Magic V2Ray v1.30.2 Release Notes

Fixes passive network trigger auto-start when switching to 4G SIM 1 / SIM 2
on Android 16:

- **Fixed Android `mksh` pipe-expansion bug in `resolve_engine_target` and
  `network_mode_allows_interface`:** Android's `/system/bin/sh` (`mksh`)
  treats unquoted `|` inside `${match%%|*}` / `${match#*|}` as an
  extended-glob alternation operator instead of a literal delimiter, which
  caused every matched trigger rule to resolve to an empty rule/action and
  refuse to start. Replaced with `IFS='|' read -r`.
- **Android 14–16 SIM `subId` & 464XLAT support:** `mobile_iface_sub_id`
  now parses multi-line `NetworkAgentInfo` blocks (`mSubId = N`,
  `SubscriptionIds: {N}` / `[N]`), falls back to `multi_sim_data_call` and
  `dumpsys isub`, recognizes `v4-rmnet*`/`v4-ccmni*` 464XLAT interfaces,
  and accepts IPv6-only default routes in `interface_has_usable_route`.
- **Dual-SIM & post-Stop handover reliability:** `network_signature` now
  includes the active SIM `subId`, switching to a different network clears
  any prior Stop suppression from the previous network, `probe_proxy_target`
  fails open after 2 attempts / 4 s on ICMP/DNS-blocked 4G SIMs, and
  port-53 DNS capture respects mobile-only / Wi-Fi-only routing modes.

# Magic V2Ray v1.30.1 Release Notes

Fixes stability, startup speed, latency, DNS and Spoof SNI issues verified
directly on Android 16:

- **Dedicated outbound DNS (`purpose: ["outbound"]`):** Xray's own proxy
  server lookups now use dedicated direct resolvers (`1.1.1.1`, Cloudflare
  DoH, Google DoH) routed straight to `direct` ahead of all rules, instead
  of competing with FakeDNS / proxy DoH and stalling for seconds.
- **Isolate all Xray sockets via GID `9999`:** Xray runs with `uid=0`
  (keeping `CAP_NET_RAW`/`CAP_NET_ADMIN` for Spoof SNI, `decoy222` and
  `openxtun`) and `gid=9999` (`busybox setuidgid 0:9999`). `XRAY_MARK`
  stamps every non-loopback socket owned by gid `9999` with `fwmark 255`
  and returns immediately — so `+local` DNS (`https+local://`,
  `quic+local://`), `decoy222` TTL probes and raw spoof packets never loop
  back into `xraytun0`.
- **Faster start/stop:** `apply_routing_rules` and `clear_routing_rules`
  now commit iptables via `iptables-restore --noflush -w` and ip rules via
  `ip -batch -`, with shell-builtin sysctl reads and 0.1s TUN polling.
- **Dashboard Start (`force_start`) always starts:** pressing Start on the
  Dashboard overrides non-matching passive trigger rules on the active
  interface and skips the ICMP reachability probe; changing networks,
  pressing Stop, or re-saving trigger rules hands control back to the
  trigger.
- **Real keep-alive ping & atomic latency monitor:** both the Latency tab
  monitor and per-node HTTP check send a warm-up request followed by a
  timed keep-alive request (matching real RTT, ~75–120 ms on Wi-Fi instead
  of counting cold TLS/decoy handshakes). Heartbeat and `time_res` writes
  are atomic so concurrent reads can never kill the monitor.
- **Avoid FD 9 collision:** `MV_FAKEDNS_MAPS_FD` uses fd 8 (fd 9 is held
  open by `service.sh` for the log pipe).

# Magic V2Ray v1.30.0 Release Notes

Syncs upstream v7.1–v8.0 features into the Magisk/KSU shell module,
including the new SNI spoofing modes, updated Xray-core v26.12.22,
TCP finalmask fragmentation, and DNS/routing presets.

## Xray-core & anti-DPI

- Updated Xray-core to v26.12.22 built from upstream's fork (with SNI
  spoofing, FakeDNS persistence and DoT support).
- Added **Spoof SNI** in the node editor with all spoof methods:
  `wrong-sequence`, `wrong-checksum`, `wrong-ack`, `wrong-md5`,
  `wrong-timestamp`, `low-ttl` and `decoy222`, automatic TTL measurement
  when TTL is left empty, and server-domain suggestion on toggle.
- Added global **Auto Spoof SNI** (Traffic settings) for TLS nodes whose
  connect address differs from their SNI (`decoy222`).
- Moved global Fragment from deprecated `sockopt.fragment` to TCP
  `finalmask.tcp`, added `1-3` packet target and configurable Max split.
- Added **TCP Fast Open** (`sockopt.tcpFastOpen`) toggle in Traffic settings.
- Updated VMess, VLESS and Trojan outbounds to Xray-core 26.x flat settings,
  replaced `blackhole` with `freedom` firewall block, aligned outbound
  dialing with `direct` sockopt, and defaulted WireGuard to `noKernelTun`.

## DNS, routing & policy groups

- Added built-in **DNS presets** (`Auto (by country)`, Global, Chinese,
  Russian, Custom) and **country-aware routing presets** (Auto, Global,
  China, Russia, Iran) in the routing reset dialog.
- Turning DNS Configuration off now cleanly applies defaults without wiping
  saved values; FakeDNS sniffing stays active even when general Sniffing is off.
- Added **Failover (node order)** strategy to policy groups.

## Service & routing fixes

- Persist FakeDNS domain-to-IP mappings across Xray restarts via
  `MV_FAKEDNS_MAPS_FD` in tmpfs.
- Bypass upstream interface on-link subnets (`XRAY_UPSTREAM` + prefs
  5026/5031) so carrier/Wi-Fi intranet addresses are not captured.
- Exclude UID 1001 (radio/IMS) in IPv6 block mode so VoLTE/SMS stays up.
- Warn in Network settings when Android tethering hardware offload is on.

## WebUI

- Long-press drag reorder for nodes within a category (preserved on
  subscription refresh).
- Subscriptions sharing a hostname now stay separate instead of overwriting
  each other; re-importing the same link prompts to reload.
- Poll service status after start/stop/reload until the target state settles.
- App-like text selection behavior (inputs, logs and code remain selectable).

# Magic V2Ray v1.29.0 Release Notes

Trigger rules can now run a specific configuration on a specific network,
and the trigger no longer floods the device with processes while networks
change. The WebUI is redrawn as a server list.

## Trigger rules per configuration

- The passive trigger is an ordered list of rules. Each rule matches Wi-Fi
  (optionally by SSID), a mobile SIM, or any network, and either runs a
  chosen configuration (a node, Direct Routing or the Dashboard selection)
  or keeps the engine stopped. The first matching rule wins; with no match
  the engine stays stopped.
- Each rule's Xray config is generated ahead of time, so switching networks
  swaps configurations without waiting for the WebUI.
- Every node row has a trigger button that opens or creates the rule for
  that node. The status chip names the rule and configuration that run.
- Network settings show the active network, the matching rule and the
  running rule.
- Settings from v1.28.x are migrated to a single rule.

## Trigger stability

- The proxy server check no longer blocks the control loop for up to 60 s,
  which made Stop and Save time out. ICMP-filtered servers start anyway.
- One `dumpsys connectivity` snapshot per network event instead of four to
  six, and reconciles only when the default network actually changes.
- Wi-Fi/mobile handovers settle for 3 s behind a single timer instead of
  starting and stopping the engine on every route event.
- The latency monitor is reused instead of respawned, and skips its HTTP
  probe while the engine is stopped.
- Stop pauses the trigger until Start or Save. Turning the trigger off no
  longer kills a running manual session.
- Start always starts the engine (`proxy_control.sh force_start`).
- The trigger waits for the boot sequence before its first start.

## WebUI

- Server-list rows: selection bar, name over protocol and address, latency
  column, trigger and edit buttons, menu for the rest.
- Graphite palette with one accent, line icons instead of emoji,
  sentence-case labels, no looping animation.
- Refreshing a subscription keeps node ids, so the selection and trigger
  rules survive it. Moving or renaming keeps rule targets.

## From upstream

- FakeDNS disabled for direct-only nodes; FakeDNS pool moved to
  198.19.0.0/16.
- Happy Eyeballs on freedom outbounds, 30 s WebSocket heartbeat.
- Multi-hop proxy chains (2 to 16 hops; old two-hop links still load).
- Source IP and port routing rules.
- Hysteria2 obfuscation, bandwidth and port hopping through finalmask;
  XDRIVE transport for VLESS; MASQUE and `fm` share-link handling synced
  with v2rayNG; more ALPN and fingerprint presets.
- Mux is written at the outbound level, where Xray reads it, so the mux
  setting now takes effect.
- Subscription quota and expiry from `Subscription-Userinfo`.
- New DoH defaults, parallel DNS queries off and DNS hijack on for new
  installs; legacy gateway resolvers removed. Existing settings are kept.
- Large hosts files are written in chunks; plaintext Trojan nodes warn
  before connecting; the global pinned certificate setting is removed.

## Updates

This fork no longer points at the upstream update channel, so the module
manager will not offer the upstream build. Update from this repository's
releases.

# Magic V2Ray v1.28.3 Release Notes

An urgent core security update alongside targeted routing and control fixes.

Network trigger settings now have their own passive trigger section, with
separate enable state, network type, and SIM selection that survive WebView
reloads. The trigger starts only after the selected network and proxy target
are ready, and stops when the network no longer matches.

The Network settings Save action now survives a cached older WebView bundle,
and reports write failures instead of claiming that settings were saved.

Network-mode lifecycle handling now stops the proxy when the selected network
is inactive, prevents upstream policy rules from being installed before a
usable default route exists, and preserves network settings across upgrades.

Xray-core has been updated to v26.10.31. This release disables MPTCP by default to mitigate a critical Linux kernel vulnerability in IPv4 MPTCP listening, significantly reducing potential attack exposure. Users are strongly urged to update promptly.

Network detection logic in `service.sh` now properly recognizes system default network rules that specify full-range UIDs (0-2147483647), preventing per-app rules from interfering with default interface resolution.

The proxy control flow in `proxy_control.sh` now validates active configuration files (`config.v2.json`) before issuing start commands, ensuring smoother startup behavior and accurate service state tracking.

Continuous integration workflows have been expanded with automated Python unit tests that execute service and proxy control routines against virtual fixtures prior to packaging release zips. Alpha builds now include explicit commit-hash version stamping in module metadata and release names.

# Magic V2Ray v1.28 Release Notes

Introduces a new VpnService bypass setting in the Network tab, which lets third-party VPN tunnels handle packets first while routing only the VPN app's own outgoing traffic through Xray. In addition, service logging has been upgraded to include microsecond-level timestamps and stream directly into the Xray log pipe for easier debugging. This update also includes refreshed GeoIP and GeoSite database files to ensure up-to-date domain and IP routing classification.  

---

[Click here for older release notes](https://github.com/vincentng295/Magic_V2Ray/releases)
