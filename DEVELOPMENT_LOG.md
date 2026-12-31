# IPFire API v2 development log

[Tester guide](README.md) · [Deutsches Entwicklungslog](DEVELOPMENT_LOG_de.md)

Build the IPFire installation archive from the repository root with
`bash deploy/ipfire/build-package.sh ipfire-api-v2-v0.1.0-beta.1.tar.gz`.
Distribute `examples/java/ipfire-events.jar` alongside the archive as a separate download.

A modular, Perl-based API service for IPFire that enables secure remote management and monitoring via WebSocket over TLS.
This version was created using ChatGPT. It is based on my IPFire API.

> **Development status:** Early development. The API is not yet functional.

## Table of Contents

- [Project Goals](#project-goals)
- [Planned Architecture](#planned-architecture)
  - [Module Responsibilities](#module-responsibilities)
- [IPFire Compatibility](#ipfire-compatibility)
  - [Manage client access on IPFire](#manage-client-access-on-ipfire)
  - [Connection and request limits](#connection-and-request-limits)
  - [Configure allowed client networks](#configure-allowed-client-networks)
  - [Use the API management page](#use-the-api-management-page)
  - [Start both services automatically on IPFire](#start-both-services-automatically-on-ipfire)
  - [Test the TLS listener on IPFire](#test-the-tls-listener-on-ipfire)
  - [Send a JSON request](#send-a-json-request)
  - [Subscribe to monitoring events](#subscribe-to-monitoring-events)
  - [Run the Java event client](#run-the-java-event-client)
  - [Test the API on IPFire](#test-the-api-on-ipfire)
- [Development Roadmap](#development-roadmap)
  - [Phase 1 — Project Foundation](#phase-1--project-foundation)
  - [Phase 2 — TLS Server](#phase-2--tls-server)
  - [Phase 3 — WebSocket Protocol](#phase-3--websocket-protocol)
  - [Phase 4 — JSON API Protocol](#phase-4--json-api-protocol)
  - [Phase 5 — Authentication and Security](#phase-5--authentication-and-security)
  - [Phase 6 — Monitoring and Events](#phase-6--monitoring-and-events)
  - [Phase 7 — IPFire Integration](#phase-7--ipfire-integration)
  - [Phase 8 — Client-independent validation and compatibility](#phase-8--client-independent-validation-and-compatibility)
  - [Long-term IPFire Coverage](#long-term-ipfire-coverage)
- [Development Notes](#development-notes)
- [License](#license)

## Project Goals

**API-first scope (2026-12-28):** API v2 is a general-purpose IPFire interface for independent clients, without dependence on any particular integration or application. Monitoring and authorized management of IPFire settings are both first-class goals. The Java test client is a protocol test tool and example, not the definition of the API's capabilities. External integrations are separate projects and must not determine or block the API's scope or releases. Historical data is an optional additional capability for clients with a concrete need; live status and secure management have priority.


API v2 is a general-purpose IPFire interface for external clients. Its long-term goal is to let clients read IPFire's standard settings, system information and logs, and manage standard settings through the API. It supports persistent, bidirectional communication so clients can also receive events.

The implementation should:

- Use Perl and modules already available on IPFire whenever possible.
- Avoid additional runtime dependencies.
- Provide secure WebSocket connections (WSS).
- Support multiple simultaneous clients.
- Use JSON for requests, responses, and events.
- Add monitoring and management capabilities incrementally.
- Remain independent of the existing IPFire API v1.

Development will proceed incrementally, with testing on a real IPFire installation.

## Planned Architecture

The API will run as a standalone Perl daemon.

The initial communication protocol will be WebSocket over TLS (WSS), using TCP port `8444`.

Project structure

```text
IPFire-API-v2/
├── bin/
│   ├── ipfire-api-admin.pl
│   ├── ipfire-api-clients.pl
│   └── ipfire-api-daemon.pl
├── cgi-bin/
│   ├── api-admin.cgi
│   └── api.cgi
├── deploy/
│   └── ipfire/
│       ├── EX-ipfire-api-v2.menu
│       ├── build-package.sh
│       ├── install.sh
│       └── ipfire-api-v2
├── docs/
│   └── images/
│       └── ipfire-api-logo-v2.svg
├── examples/
│   └── java/
│       ├── .gitignore
│       ├── ipfire-events.jar
│       ├── IPFireEvents.java
│       └── IPFireEventsWindow.java
├── lib/
│   └── IPFire/
│       └── API/
│           ├── AdminPage.pm
│           ├── AdminProtocol.pm
│           ├── AdminService.pm
│           ├── Auth.pm
│           ├── Backups.pm
│           ├── Certificates.pm
│           ├── Client.pm
│           ├── Config.pm
│           ├── DHCP.pm
│           ├── Diagnostics.pm
│           ├── NetworkConfig.pm
│           ├── NetworkPolicy.pm
│           ├── NetworkSettings.pm
│           ├── Pakfire.pm
│           ├── Protocol.pm
│           ├── Red.pm
│           ├── RequestLimit.pm
│           ├── Server.pm
│           ├── Services.pm
│           ├── Smart.pm
│           ├── System.pm
│           └── WebSocket.pm
├── t/
│   ├── admin-form.t
│   ├── ipfire-smoke.pl
│   ├── network-policy.t
│   ├── server-concurrency.t
│   └── websocket-frames.t
├── .gitignore
├── LICENSE
├── DEVELOPMENT_LOG.md
├── DEVELOPMENT_LOG_de.md
├── README.md
└── README_de.md
```

### Module Responsibilities

| Module | Responsibility |
|---|---|
| `Auth.pm` | Client tokens, authentication and role lookup |
| `AdminPage.pm` | Authenticated WebGUI forms for client and network settings |
| `AdminProtocol.pm` | Local message framing between the CGI and the administration service |
| `AdminService.pm` | Local administration requests and WebGUI process checks |
| `Config.pm` | Server configuration, listening address, port and TLS certificate paths |
| `NetworkPolicy.pm` | Listener address validation and client network checks |
| `NetworkSettings.pm` | Validation and atomic storage of the management page's network settings |
| `Server.pm` | TCP/TLS listener, connection handling and event loop |
| `Client.pm` | Individual client connections and connection state |
| `WebSocket.pm` | WebSocket handshake, frame processing and protocol control |
| `Protocol.pm` | JSON message handling, request dispatching and responses |
| `System.pm` | Read-only system information |
| `Smart.pm` | Background SMART sampling and in-memory readings |
| `ipfire-api-daemon.pl` | Main entry point for the API service |

## IPFire Compatibility

Initial dependency checks were performed on:

- IPFire 2.29 Core Update 205
- Perl 5.42.2

The following modules were confirmed to be available:

| Perl Module | Status |
|---|---|
| `IO::Socket::INET` | Available |
| `IO::Socket::SSL` | Available |
| `Net::SSLeay` | Available |
| `IO::Select` | Available |
| `Digest::SHA` | Available |
| `MIME::Base64` | Available |
| `Protocol::WebSocket` | Not available |

JSON support is already used in the existing API v1 implementation.

The initial assessment suggests that a WebSocket server can be implemented without additional Perl packages. This still requires practical verification.

### Manage client access on IPFire

From the repository checkout, use the same local account that runs the daemon:

```sh
perl bin/ipfire-api-clients.pl add home-assistant
perl bin/ipfire-api-clients.pl add health-check status
perl bin/ipfire-api-clients.pl list
perl bin/ipfire-api-clients.pl set-permissions health-check status.read monitoring.read
perl bin/ipfire-api-clients.pl rotate health-check
perl bin/ipfire-api-clients.pl revoke home-assistant
```

The IPFire WebGUI offers one checkbox per permission. The local CLI can set the same permissions. New clients default to both read permissions. Existing `monitoring` records carry both permissions, and existing `status` records carry only `status.read`. Their tokens remain valid. The CLI still accepts those names as presets for `add` and `set-role`.

| Permission | Scope |
| --- | --- |
| `status.read` | `system.ping`, `system.info` and the `system.info` event |
| `monitoring.read` | All other currently available read methods and their events |

Each permission can be set independently. A wildcard subscription expands to the events covered by the current permissions. Clearing every checkbox removes all API data access while retaining the token.

Creation and replacement display a token once. The client tool stores a SHA-256 digest in the daemon's private client directory. Clients send `Authorization: Bearer <token>` with their WebSocket upgrade over TLS. Missing, invalid and revoked tokens receive HTTP 401. Changing permissions retains the current token. Replacement and deletion invalidate the old token for new connections and subsequent API requests and events on open connections. The daemon checks the current permissions on each request and before sending events.

### Connection and request limits

The API daemon accepts up to 32 simultaneous connections across all listeners,
including connections still negotiating TLS or upgrading to WebSocket. Each authenticated token has a
shared allowance across its connections. A client can send a burst of up to
10 requests, and the allowance refills by 2 requests per second. When the
allowance is exhausted, the daemon replies with `rate_limited` for requests
with a valid ID. The WebSocket stays open so the client can retry later.
WebSocket control frames do not consume the request allowance.

### Configure allowed client networks

Without saved settings or an explicit override, the daemon listens on `127.0.0.1`.
For a manual configuration, set
`IPFIRE_API_HOST` to a specific local IPFire address and set `IPFIRE_API_ALLOWED_NETWORKS`
to a comma-separated list of IPv4 client networks in CIDR notation.
For example, replace the documentation addresses below with the IPFire address and the
client network you want to allow:

```sh
IPFIRE_API_HOST=192.0.2.1 IPFIRE_API_ALLOWED_NETWORKS=192.0.2.0/24 \
  perl bin/ipfire-api-daemon.pl
```

The daemon checks the source IP address of each TCP connection before starting TLS.
Clients in allowed networks still need a valid token. An explicit network list replaces
the loopback defaults. Include `127.0.0.0/8` if you use a loopback listener with a custom
list and want local IPv4 clients to connect. The listener accepts a specific IP address.
A non-loopback listener requires an explicit network list. Changes to these
environment variables take effect when the daemon starts. Before upgrading,
update any manually configured listener address or CIDR list to use IPv4 entries.

### Use the API management page

`/cgi-bin/api.cgi` continues to return JSON for existing v1 clients. Its response retains the existing monitoring data, and the existing connect, disconnect, upgrade and reboot requests use their
current API headers. Open **Services → IPFire API v2** in the authenticated IPFire WebGUI
to manage API v2 clients and allowed networks. The direct address is
`/cgi-bin/api-admin.cgi`. Copy a new client's token when the page displays it.

The installer below installs the menu entry and the init script.
**Start** and **Stop** change the current runtime state. **Start at system boot**
controls the next boot independently. The administration service stays running
so you can start the API or edit its settings while it is stopped.

The administration service checks the Unix socket peer against the WebGUI user and
uses the same private client directory as the daemon.

Under **Network access**, select the zones under **Allowed networks**. GREEN is
preselected for a fresh setup. ORANGE and BLUE are offered when configured.
Each selected zone enables a listener on that IPFire interface address. The
listener accepts connections from that zone's configured IPv4 subnet. Both the
address and the subnet are shown beside the checkbox.

Saving writes the zone selection to `/var/ipfire/api-v2-network.json`. A running API daemon
automatically reloads its listeners within about one second. Active WebSocket connections
close when the listener configuration changes, so clients can reconnect. If a new
listener cannot be opened, the daemon logs the error, keeps its previous listeners
and retries automatically. IPFire firewall rules still apply and may require access to the API
port on the zone's own IPFire address. The WebGUI handles its own access.
A change through the WebGUI replaces any previously saved manual listener and CIDRs.
Setting `IPFIRE_API_HOST` or `IPFIRE_API_ALLOWED_NETWORKS` selects the manual
single-listener mode for that process and disables automatic reloads.

### Start both services automatically on IPFire

The installer places the service programs and client management tool in
`/usr/local/sbin/`, all Perl modules in `/usr/local/lib/API/`, and the CGI
scripts in `/srv/web/ipfire/cgi-bin/`. The relative symlink
`/usr/local/lib/IPFire/API -> ../API` maps the Perl namespace for both the
WebGUI and the services. The installed programs run independently of the source
checkout. Manage clients from the command line with
`/usr/local/sbin/ipfire-api-clients.pl`.

Copy `bin/`, `cgi-bin/`, `deploy/ipfire/` and `lib/` to a staging directory
on IPFire with the same relative layout. The installer preserves any existing
`/srv/web/ipfire/cgi-bin/api.cgi`. Stop any manually started processes with
Ctrl+C in their original terminals. For an existing init-managed installation,
stop it with the old init script before replacing that script. From the staging
directory, run as root:

```sh
if [ -x /etc/rc.d/init.d/ipfire-api-v2 ]; then
    /etc/rc.d/init.d/ipfire-api-v2 stop || exit 1
fi
bash -o pipefail -c 'bash deploy/ipfire/install.sh 2>&1 | tee /tmp/ipfire-api-install.log' &&
/etc/rc.d/init.d/ipfire-api-v2 start &&
/etc/rc.d/init.d/ipfire-api-v2 status
```

The installer lists newly created directories, the symbolic link when created,
and the source and destination of each copied file. `tee` displays the output
and errors and writes them to `/tmp/ipfire-api-install.log`. `pipefail` keeps an
installation failure visible to the shell so the following start is skipped.

The init script reads the Apache user from `/etc/httpd/conf/uid.conf`. Existing
client records and network settings are used from `/var/ipfire/`. The staging
directory is only needed during installation.

Once both processes are running, enable startup after the network is configured
and stop the services on shutdown or reboot:

```sh
ln -s ../init.d/ipfire-api-v2 /etc/rc.d/rc3.d/S99ipfire-api-v2 &&
ln -s ../init.d/ipfire-api-v2 /etc/rc.d/rc0.d/K20ipfire-api-v2 &&
ln -s ../init.d/ipfire-api-v2 /etc/rc.d/rc6.d/K20ipfire-api-v2
```

The boot links start the administration service and honor the API daemon's
autostart setting. The API autostart is enabled by default. Disabling it creates
`/etc/sysconfig/ipfire-api-v2.no-autostart`.

Use `/etc/rc.d/init.d/ipfire-api-v2 stop`, `restart` or `status` to manage
the processes together. A combined restart honors the autostart setting. Use
`daemon-start` or `daemon-stop` to explicitly control only the API daemon.
Look for `ipfire-api-admin` and `ipfire-api-daemon` in the
IPFire system log. After the next IPFire reboot, check `status`, confirm the
expected listener with `ss -ltnp 'sport = :8444'` and open the management page
to confirm it can reach the administration service.

### Test the TLS listener on IPFire

The API requires TLS 1.2 or newer. It uses the IPFire WebGUI certificate and
private key by default. Clients must verify the certificate against a trusted CA
and check the name they expect to connect to. For a self-signed IPFire certificate,
use a trusted copy of the public certificate as the CA file. Keep the private
key on IPFire and restrict read access to the services that need it. Restart the
daemon after replacing its certificate or key.

For a local test from the repository checkout on IPFire, start the daemon with explicit loopback settings:

```sh
IPFIRE_API_HOST=127.0.0.1 IPFIRE_API_ALLOWED_NETWORKS=127.0.0.0/8 perl bin/ipfire-api-daemon.pl
```

From a second shell on the same IPFire host, connect to the listener:

```sh
openssl s_client -connect 127.0.0.1:8444 \
  -servername ipfire.local -verify_hostname ipfire.local \
  -CAfile /etc/httpd/server.crt -verify_return_error </dev/null
```

Use your IPFire certificate name in place of `ipfire.local`.
The daemon allows up to five seconds for the TLS handshake and another five seconds for the WebSocket upgrade.
Stop it with `Ctrl+C` or send `SIGTERM` to the daemon process. The daemon closes its listener and
client connections, prints `IPFire API v2 stopped`, and exits successfully.
If the server certificate was issued by a CA, use that CA's certificate for `-CAfile`.

API v2 service logs record lifecycle events, timeouts and general failure
messages. They omit bearer tokens, token digests and raw client requests.

To check the handshake timeout, open a TCP connection without starting TLS from the second shell on IPFire:

```sh
time timeout 8 bash -c 'exec 3<>/dev/tcp/127.0.0.1/8444; cat <&3'
```

Expect the connection to close after about five seconds and the daemon to log `TLS handshake failed: timed out`.
Run the [API smoke test](#test-the-api-on-ipfire) immediately afterward to confirm that the daemon serves another client.

To test the WebSocket upgrade from the second shell, run:

```sh
key=$(openssl rand -base64 16)
read -rs -p 'Client token: ' token
printf '\n'
printf 'GET / HTTP/1.1\r\nHost: 127.0.0.1:8444\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: %s\r\nAuthorization: Bearer %s\r\n\r\n' "$key" "$token" |
  openssl s_client -quiet -connect 127.0.0.1:8444 \
    -CAfile /etc/httpd/server.crt -verify_return_error
unset token
```

Expect `HTTP/1.1 101 Switching Protocols` and a `Sec-WebSocket-Accept` header.
The daemon keeps the connection open after the upgrade and waits up to 30 seconds for each frame.
It allows up to five seconds to send each reply frame and closes connections that time out.
See [Connection and request limits](#connection-and-request-limits) for the limits that apply to this connection.
The message limit is 64 KiB, including fragmented messages.
Ping receives Pong, and Close ends the connection.

### Send a JSON request

Send one JSON object per WebSocket text message. Each request has an `id` string of 1 to 128 characters
and a `method` string. The first method, `system.ping`, accepts no parameters. The `params` field can
be omitted or set to an empty object.

```json
{"id":"ping-1","method":"system.ping"}
```

The reply carries the same ID and a `result` or `error` object. For example:

```json
{"id":"ping-1","result":{"pong":true}}
```

Errors contain `code` and `message`. The reply ID is `null` when the request has no valid ID.
The current error codes are `invalid_json`, `invalid_request`, `method_not_found`, `invalid_params`,
`access_denied`, `rate_limited` and `internal_error`. If a method fails internally,
the response carries the request ID and the client can continue using the same connection.

Use `{"id":"info-1","method":"system.info"}` for system information. This method requires the
`monitoring` role and accepts no parameters.

| Fields | Values |
| --- | --- |
| `hostname`, `ipfire_release`, `uptime_seconds`, `kernel_version` | Host name, IPFire release, whole seconds since boot and running kernel |
| `architecture`, `cpu_model`, `cpu_count`, `model`, `vendor`, `virtual` | Hardware information from Fireinfo, with the kernel architecture as a fallback |
| `cpu.total`, `cpu.idle` | Cumulative CPU ticks from `/proc/stat`. Idle includes I/O wait; both aggregate definitions are unchanged. |
| `cpu.user`, `cpu.nice`, `cpu.system`, `cpu.idle_raw`, `cpu.iowait`, `cpu.irq`, `cpu.softirq`, `cpu.steal`, `cpu.guest`, `cpu.guest_nice` | Individual cumulative CPU ticks from `/proc/stat`. Guest time is already included in user/nice; do not sum it again. `idle_raw` excludes I/O wait. Calculate percentages from differences between samples. |
| `cpu_frequency_mhz` | Current frequency in MHz by logical CPU ID. Prefer hardware-reported `cpuinfo_cur_freq`, otherwise `scaling_cur_freq` (the current cpufreq policy value), with `/proc/cpuinfo` as a fallback. Unavailable or offline CPU readings are `null`; the object is `null` if no CPU can be identified. |
| `load_average.1m`, `load_average.5m`, `load_average.15m` | Numeric Linux load averages from `/proc/loadavg`, not percentages or cumulative CPU counters |
| `memory.total`, `memory.available`, `memory.free`, `memory.buffers`, `memory.cached`, `memory.shared` | Bytes from `/proc/meminfo`; `shared` is `Shmem` |
| `memory.used`, `memory.use_percent` | `MemTotal - MemAvailable` in bytes and percent of total, rounded to two decimals. Missing or inconsistent input yields `null`. |
| `memory.swap_total`, `memory.swap_free`, `memory.swap_used` | Swap bytes from `/proc/meminfo`; used is total minus free (zero if swap is disabled; `null` if inputs are unavailable or inconsistent) |
| `disk.root` | `total`, `used` and `available` in bytes, plus `use_percent` |
| `disk.sda` | Completed reads and writes, sectors read and written, I/O in progress and I/O time in milliseconds, from `/proc/diskstats` |
| `disk.filesystems` | Local filesystem usage keyed by mount point: `source`, `filesystem_type`, `total`, `used`, `available` (bytes), `use_percent` and an `inodes` object with the corresponding entry counts and percentage. |
| `disk.devices` | Per-device and per-partition counters from `/proc/diskstats`, keyed by the actual kernel name. Same fields as `disk.sda`; sector size is 512 bytes, I/O time is milliseconds. |
| `smart` | Cached SMART health and supported readings for `/dev/sda`, with `sampled_at` in Unix seconds |
| `smart_devices` | Whole-device inventory keyed by kernel name, last valid SMART metrics, `power_state` (active/standby/unknown) and `power_state_sampled_at` (Unix seconds). |
| `disk.raid` | Linux MD array inventory: name, level, state, configured disk count, degraded disk count, sync action and progress where available. |
| `sensors` | Optional hardware readings with the original `sensors -j` structure |

Unavailable readings are `null`. For example, `disk.sda` is `null` when the system has no `sda` device.
Root filesystem readings may be shared for up to five seconds across connections.
Filesystem data is sampled in the background every 30 seconds; the normal local GNU `df` inventory omits duplicates and dummy filesystems, and excludes remote mounts. Unavailable data is `null`; unsupported inode counts are `null`. The legacy `disk.root` and `disk.sda` are unchanged. Device and partition counters overlap and must not be summed indiscriminately.

SMART is sampled in the background at startup and then at most once per hour
per device. The device inventory comes from `/sys/block`; partitions, optical
drives, RAM/loop devices and MD arrays are not SMART targets. Direct ATA/SATA
devices are probed sequentially with explicit device types and
`smartctl -n standby,3,5`, avoiding device-type autodetection and exiting
before SMART reads if the power mode is unsupported or the device sleeps.
Other transports (including NVMe and USB bridges) are reported as `unknown`
without probing, because a non-waking power-state check is not established.
The previous valid SMART sample and its `sampled_at` timestamp are retained
on standby or probe failure. The separate `power_state_sampled_at` timestamp
identifies the most recent state observation. `active` includes ATA idle
(spinning) and denotes a successful SMART sample; `standby` includes sleep.
The legacy `smart` remains the last successful sample of `/dev/sda` (or
`null`). The metrics include temperature, power-on hours, power cycles and
SMART error log count where available.

The MD inventory is read only from the kernel's `/sys/block/*/md` attributes,
without opening disks or invoking mdadm. An empty array indicates no MD
arrays; `null` indicates an unavailable inventory. Degraded disk count is
`degraded`, not a boolean. Rebuild/resync progress reports completed and
total sectors and `sync_percent` only when available; idle arrays have no
current progress.

Use `{"id":"traffic-1","method":"red.traffic"}` to read the cumulative RED receive and transmit byte counters. The method requires the `monitoring` role and accepts no parameters. It uses the interface named in `/var/ipfire/red/iface` and reads the same Linux counters as `api.cgi`.

```json
{"id":"traffic-1","result":{"rx_bytes":1048576,"tx_bytes":262144}}
```

Both values are `null` when the interface or either counter is unavailable. Clients can calculate rates from successive samples and should discard a rate interval if a counter decreases.

Use `{"id":"net-1","method":"network.interfaces"}` to read the RED, GREEN, ORANGE and
BLUE zone flags and their assigned interfaces. The flags describe configured zones
based on Fireinfo, with the Ethernet device assignments as a fallback.
The `interfaces` object is keyed by zone. Each present device provides `device`,
`rx_bytes`, `tx_bytes` and hardware and link details when available:

| Fields | Values |
| --- | --- |
| `ipv4_addresses` | Current IPv4 addresses with `address` and `prefix_length` for the configured interface; `[]` if it has no IPv4 addresses, `null` if unavailable. Sampled in the background every 30 seconds. |
| `mac_address`, `mtu`, `operstate` | Interface address, MTU in bytes and Linux operational state |
| `speed_mbps`, `duplex`, `link_detected` | Current link speed, duplex and carrier from sysfs |
| `vendor_id`, `device_id`, `bus_info` | Hardware identifiers and bus address |
| `driver`, `driver_version`, `firmware_version` | Driver and firmware information |
| `supported_link_modes`, `advertised_link_modes`, `link_partner_advertised_link_modes`, `max_supported_speed_mbps` | Supported and advertised link modes, and maximum supported speed |
| `supports_auto_negotiation`, `auto_negotiation` | Auto-negotiation capability and setting |

An absent device or unavailable value is `null`. Optional physical NIC
details from `ethtool` may be shared for up to one minute across connections.
The method requires `monitoring` and accepts no parameters.

`{"id":"leases-1","method":"dhcp.leases"}` reads the latest complete IPv4 lease
record per IP from `/var/state/dhcp/dhcpd.leases`. The result's `leases` array
includes expired, active and indefinite leases. Each entry includes the IP, MAC,
hostname, available timestamps, binding states and the original record in
`lease_lines`, an array of lines without line endings.
`uid_hex` contains the DHCP client identifier as colon-separated lowercase hex
bytes, or `null` if it is unavailable. `hostname` uses `client-hostname` first,
then `ClientHostName` when present.
`status` and `expired` describe expiry. `binding_state` is the server's
recorded state. Clients choose what to display. An unreadable file yields
`"leases":null`, and a readable file without records yields `"leases":[]`.
The method requires `monitoring` and accepts no parameters.

`{"id":"traffic-all","method":"network.traffic"}` returns the interface name and
cumulative `rx_bytes` and `tx_bytes` for each zone in an `interfaces` object.
RED uses the active WAN interface from `/var/ipfire/red/iface`, as does `red.traffic`.
GREEN, ORANGE and BLUE use their Ethernet device assignments. An unavailable
interface or counter is `null`. The method requires `monitoring` and accepts
no parameters.

The parameterless methods `services.status` and `addons.status` require the
`monitoring` role. Subscribe to events with the same names for an initial
snapshot and updates when the data changes.

`services.status` returns the v1 system service names in `services`, with
boolean values for running and stopped. A separate `rss_bytes` map uses the same service names and reports the sum of `VmRSS` in bytes for matching running processes. Stopped services report zero; unavailable or incomplete measurements are `null`. The sum is RSS, not unique physical memory. `addons.status` returns installed
Pakfire add-ons by package name in `addons`, with `version`, `release`,
an overall `running` flag and a `services` map. Per-service `rss_bytes` and `autostart` maps use the same service names. RSS is calculated from explicit process IDs reported by the read-only `addonctrl status` command, as in the Core 207 WebGUI; no PID means unavailable RSS for a running service. `addonctrl boot-status` reports autostart separately (`true`/`false`/`null`). An add-on is running if
any of its services is running. Packages without services have
`running: null`. Unavailable states are `null`. The daemon samples the
add-ons in the background about once a minute. `addons` is `null` until
the first sample is ready or if the installed package database is unavailable.

The parameterless method `updates.status` requires the `monitoring` role.
The event with the same name sends an initial snapshot and then reports changes.

`pakfire_version` identifies the Pakfire version and architecture. `core`
contains the IPFire version and the installed and available Core Update
releases. `core_update` and `package_updates` report whether a Core Update is
available and how many installed packages have a newer release. `available`
lists the Core Update and package updates with their respective releases and
versions. An empty list means there are no updates. If the catalog cannot be
read or interpreted in full, `available` is `null`. The core and package
summaries remain independently available when their sources can be read.

`operation.status` reports whether Pakfire is idle, running or unknown based
on its native lock marker. A running Pakfire operation has a `started_at`
timestamp from that marker and can include a catalog refresh. `reboot_required`
reflects IPFire's reboot marker. All values come from local Pakfire and IPFire
files. Requests do not refresh the catalog.

The parameterless methods `network.dns` and `network.hosts` require the
`monitoring` role. The subscriptions with the same names send an initial snapshot
and then report changes.

`network.dns` returns `settings` for the DNS transport, ISP DNS and both
Safe Search options. `configured_servers` lists manual and known ISP resolvers,
including disabled entries. `enabled_servers` lists the enabled resolvers.
Manual entries may include a TLS hostname and a remark. The resolver lists
describe the configuration and do not indicate reachability.

`network.hosts` lists the static host entries, including disabled entries, in
`hosts`. Each entry contains its IP address, hostname, fully qualified name,
optional domain and the PTR and enabled flags. An unreadable hosts file yields
`"hosts":null`. A readable file without entries yields `"hosts":[]`.

For the optional IPFire add-on `apcupsd`, `addons.status` includes UPS data
under `addons.apcupsd.ups`. It reports status, charge, estimated runtime,
load, model and name. The Java client displays this data under **Add-ons**.

The methods below require `monitoring`, take no parameters and have
events with the same names. An event sends an initial snapshot and subsequent
changes.

| Method | Result |
| --- | --- |
| `network.vlans` | `vlans` lists the VLANs configured through IPFire's zones, their IDs, parents, zone interfaces and MAC addresses. |
| `network.neighbors` | `neighbors` lists IPv4 addresses, interfaces, MAC addresses and kernel neighbor states. |
| `network.routes` | `routes` and `ipsec_routes` contain the main IPv4 routing table and table 220. A missing IPsec table yields an empty array. Each route includes `flags` from iproute2 JSON (e.g. `linkdown`, `onlink`); `[]` means no flags reported, `null` means unavailable flag list. Multipath next-hop flags remain intact. |
| `certificates.status` | `apache` describes the certificate served by the local web UI on port 444. `openvpn.clients` gives client certificate statuses and expiry dates from the OpenVPN CA index. |
| `backups.list` | `system`, `addons` and `isos` list names, byte sizes and modification times. `addons_available` lists add-ons with backup support. |

The daemon samples the kernel tables and certificate data every 30 seconds
in the background. Until a sample is available, values can be `null` or
`unavailable`. The Java client groups the network methods under **Netzwerk**
and the other two under **Zertifikate, Backups**.

The read-only method `network.conntrack` (permission `monitoring.read`) and its
matching event report `count` and `limit` from the kernel's
`nf_conntrack_count` and `nf_conntrack_max` counters. Both are entry counts,
not byte counts. Missing or invalid values are individually `null`; zero
is valid. The event reports an initial sample and then about every five
seconds, under the Java client's **Netzwerk** filter. In addition, `breakdown` contains an independent background sample every
30 seconds from IPFire's WebUI helper `/usr/local/bin/getconntracktable`:
`sampled_at` (Unix seconds), `total` (entries read), `by_protocol`,
`by_family`, `tcp_states`, and `reply_status` (`reply_seen` or `unreplied`).
Omitted categories in a valid sample have zero entries; unrecognized
protocol numbers use `protocol_N` and unavailable TCP states use `unknown`.
The protocol sum equals `breakdown.total`, not necessarily the separately
sampled live `count`. Missing source, error, timeout (3 s), more than 262144
entries or age >90 s yield `breakdown: null`. A successful empty table has
`total: 0` and empty count maps. No individual connections, addresses or
ports are exposed.

### Subscribe to monitoring events

An authenticated monitoring client can subscribe on its WebSocket connection.

```json
{"id":"watch-1","method":"events.subscribe","params":{"event":"system.info"}}
```

The reply is `{"id":"watch-1","result":{"event":"system.info","subscribed":true}}`.
The daemon sends the first system snapshot immediately after confirming the
subscription, then about once a minute. Call `system.info` directly for a
fresh snapshot on demand. A notification carries an event name and data, with no
request ID. The data has the same fields as the `system.info` method. This example
shows only the original fields.

```json
{"event":"system.info","data":{"hostname":"ipfire","ipfire_release":"IPFire","uptime_seconds":3600}}
```

Subscribe to `red.status` to monitor the RED interface:

```json
{"id":"watch-red","method":"events.subscribe","params":{"event":"red.status"}}
```

The daemon sends the current RED status after confirming the subscription. It
then checks approximately every five seconds and sends an event when the
status, connection timestamp, profile, WAN IPv4 address, hostname, active WAN interface or gateway changes.
Get a fresh snapshot at any time with the parameterless method
`{"id":"red-now","method":"red.status"}` (requires the `monitoring` role).

```json
{"event":"red.status","data":{"status":"connected","connected_since":1795383000,"duration":3661,"duration_text":"1h 1m 1s","profile":"VDSL 100","external_ip":"192.0.2.42","external_hostname":"gateway.example.test","wan_device":"ppp0","gateway_ip":"192.0.2.1","dyndns_names":["host.example.test"]}}
```

`dyndns_names` lists the enabled, normalized and sorted IPFire DynDNS names even when RED is disconnected. `[]` means no enabled names; `null` means the configuration cannot be read. No credentials, DNS queries or synchronization status are exposed. A change triggers a new RED event.


The status is `connected` while IPFire's active marker exists and
`connecting` if only the keepconnected marker and a running `pppd` are
present. The other states are `disconnected` and `unknown`.
`connected_since` is the active marker's modification time in Unix seconds.
`duration` gives the elapsed seconds at the time of the snapshot. The timer
alone does not trigger events. The profile comes from IPFire's PPP settings
and can be `null`. The WAN IPv4 address comes from IPFire's RED connection,
which can be behind NAT. The hostname is resolved in the background and can
be `null` until a name is available. The `wan_device` is the active RED interface from
`red/iface` (which may be PPPoE, distinct from the physical RED interface).
`gateway_ip` is the next hop of its lowest-metric usable IPv4 main-table
default route, read from `/proc/net/route`. When a PPP default route is
on-link, the valid current IPFire `red/remote-ipaddress` supplies the peer.
Both fields are `null` when disconnected; an absent or ambiguous gateway
is also `null`.

Subscribe to `red.traffic` to receive the current byte counters after the subscription is confirmed and then about every five seconds, including when the counters are unchanged.

```json
{"id":"watch-traffic","method":"events.subscribe","params":{"event":"red.traffic"}}
{"event":"red.traffic","data":{"rx_bytes":1048576,"tx_bytes":262144}}
```

Subscribe to `network.interfaces` for an initial snapshot and an update about once
a minute. The event data matches the method response.

Subscribe to `network.traffic` for an initial sample and further updates about
every five seconds. The Java client's **Verkehr** filter shows this event as well
as `red.traffic`.

`network.traffic_volume` reads compact vnStat JSON schema 2 in the 30-second background worker. Interface entries report `day`, `month` and lifetime `total` byte counts (`rx_bytes`, `tx_bytes`, `total_bytes`); period entries carry `period` and `period_start` Unix seconds. Database `updated_at`, API `sampled_at`, `age_seconds`, `stale` (>600 s or unknown) and `calendar_basis` (local/utc) distinguish current data from inactive interfaces. Missing current periods are null, measured zeros are zero. Missing query returns `interfaces: null`. The Traffic checkbox includes the event; monthly rotation is reflected by the original period start. Never sum overlapping physical/VLAN/PPP counters.

The `dhcp.leases` subscription sends an initial snapshot and updates about once
a minute. The Java client has a **DHCP** filter and accepts messages of up to
1,048,576 characters.

Call `events.unsubscribe` with the same `params` to stop notifications.
Each event can be subscribed to and unsubscribed from independently.
Pass `{"event":"*"}` as `params` to subscribe to or unsubscribe from all
monitoring events offered by the server. Notifications keep their individual event names.
Repeated subscribe and unsubscribe requests are safe. Each subscription belongs
to its connection. A client must subscribe again after reconnecting. The daemon
checks the client token before queuing each notification.

### Run the Java event client

A simple graphical Java client is available for testing IPFire API v2. It
connects over WSS and displays subscription replies and JSON notifications.
It uses only the Java standard library.
Download the [example JAR](examples/java/ipfire-events.jar) and run it on Java
11 or later with `java -jar ipfire-events.jar`. To build the client from source,
use a JDK:

```sh
cd examples/java
javac -encoding UTF-8 --release 11 -d build/classes IPFireEvents.java IPFireEventsWindow.java
jar --create --file build/ipfire-events.jar --main-class IPFireEvents -C build/classes .
```

Open the graphical client from a desktop session:

```sh
java -jar build/ipfire-events.jar
```

Enter the WebSocket URL, for example `wss://ipfire.local:8444/`, and paste the
token into the masked token field. If IPFire uses a self-signed certificate,
select a trusted copy of its public certificate in the certificate field.
The certificate dialog shows PEM files by default. Choose **All files** to
select a certificate with a different extension.

The graphical and command-line clients subscribe to all monitoring events,
including new events offered by the server. **Alle verfügbaren** shows every
incoming message. The individual event checkboxes can be combined to filter incoming
events in the graphical display. Selecting **Alle verfügbaren** clears the individual filters.
You can change the filters while connected; the wildcard subscription stays active.
The wildcard subscription requires an updated API v2 daemon.

If the connection drops after a successful connection, the graphical client
retries with an increasing delay of up to 30 seconds and restores the
subscription. **Trennen** cancels retries. A rejected token or a certificate
error stops the retry cycle so the connection settings can be corrected.

Passing the URL when launching the JAR selects the command-line mode:

```sh
java -jar build/ipfire-events.jar wss://ipfire.local:8444/ ipfire-public.pem
```

Use a trusted copy of the public server certificate for a self-signed IPFire
certificate, or pass the issuing CA certificate in PEM format. Omit the second
argument to use Java's default trust store. Java verifies the server name in
either case. Enter the client token when prompted. The client also accepts the
token on standard input for non-interactive use. Press Ctrl+C to close the client.

### Test the API on IPFire

Start the daemon with the loopback test settings above in the first SSH session. In a second Bash session on IPFire, run
this from the repository checkout and enter a valid client token:

```sh
read -rs -p 'Client token: ' token
printf '\n'
printf '%s\n' "$token" | perl -Ilib t/ipfire-smoke.pl ipfire.local
unset token
```

Replace `ipfire.local` with the name on your IPFire certificate.
To test the running service on GREEN, pass its listener IP as the second argument,
for example `perl -Ilib t/ipfire-smoke.pl ipfire.local 192.168.0.254`.
If a CA issued the certificate, pass the CA certificate path as the third argument.
Expect the verified TLS version, `Upgrade OK`, `Pong OK`, `system.ping OK`, the system information in JSON,
`system.info OK` and `Close OK`.

On IPFire, run the concurrency test from the repository with `perl -Ilib t/server-concurrency.t`.
It starts its own daemon on a free loopback port and uses a temporary certificate generated with
OpenSSL. It checks that an unfinished TLS handshake and a partial WebSocket frame leave other
clients able to get a response. It also checks shutdown with `SIGTERM` and reuse of the listening
port, rejects missing and invalid tokens, verifies live revocation, and checks that
two configured zone listeners share the same port with separate source networks.
It also checks TLS versions, certificate trust, hostname verification and the
absence of credentials in the daemon log.

Run the full test suite on development systems with `prove -l t`.

| Environment variable | Default |
|---|---|
| `IPFIRE_API_HOST` | `127.0.0.1` |
| `IPFIRE_API_ALLOWED_NETWORKS` | `127.0.0.0/8` for loopback listeners |
| `IPFIRE_API_PORT` | `8444` |
| `IPFIRE_API_CERT_FILE` | `/etc/httpd/server.crt` |
| `IPFIRE_API_KEY_FILE` | `/etc/httpd/server.key` |
| `IPFIRE_API_CLIENT_DIR` | `/var/ipfire/api-v2-clients` |
| `IPFIRE_API_NETWORK_SETTINGS_FILE` | `/var/ipfire/api-v2-network.json` |
| `IPFIRE_API_ADMIN_SOCKET` | `/run/ipfire-api-v2-admin/control.sock` |

## Development Roadmap

### Phase 1 — Project Foundation

- [x] Create the GitHub repository.
- [x] Create the `develop` branch.
- [x] Define the initial architecture.
- [x] Create the project directory structure.
- [x] Check Perl and TLS dependencies on IPFire Core 205.
- [x] Create the initial `Config.pm` module.
- [x] Create the initial `Server.pm` skeleton.
- [x] Implement `ipfire-api-daemon.pl`.
- [x] Verify Perl syntax and module loading.
- [x] Confirm usable TLS certificate and private key paths.
- [x] Implement configurable listening address and port.

### Phase 2 — TLS Server

- [x] Implement the TLS listener.
- [x] Accept incoming client connections.
- [x] Implement connection timeouts and error handling.
- [x] Verify TLS handshake timeout and successful handling of the next client on IPFire Core Update 205.
- [x] Use non-blocking TLS operations with `IO::Select`.
- [x] Support multiple simultaneous clients and verify them over TLS on Linux loopback.
- [x] Verify multiple simultaneous clients on IPFire Core Update 205.
- [x] Implement clean startup and shutdown.
- [x] Verify startup, SIGTERM shutdown, client disconnect and port reuse on IPFire Core Update 205.
- [x] Verify a TLS 1.3 handshake on IPFire over loopback.

### Phase 3 — WebSocket Protocol

- [x] Implement the HTTP WebSocket upgrade handshake.
- [x] Validate the `Sec-WebSocket-Key` header.
- [x] Generate the `Sec-WebSocket-Accept` response.
- [x] Verify the HTTP upgrade over TLS on IPFire.
- [x] Parse client frames and encode server control frames.
- [x] Support client masking and fragmented messages.
- [x] Implement Ping/Pong frames.
- [x] Implement Close frames and connection cleanup.
- [x] Enforce message size limits and protocol validation.
- [x] Verify Ping/Pong and Close over TLS on IPFire.
- [x] Verify the WebSocket connection and both JSON methods with `wscat` on Debian 13 over local TLS.

### Phase 4 — JSON API Protocol

- [x] Define a consistent JSON message format.
- [x] Implement request and response identifiers.
- [x] Implement structured error responses.
- [x] Add a basic `system.ping` request.
- [x] Verify `system.ping` and its response ID over TLS on IPFire.
- [x] Add an initial read-only `system.info` request.
- [x] Verify `system.info` over TLS on IPFire Core Update 205.
- [x] Dispatch requests by method name.
- [x] Add automated protocol tests.

### Phase 5 — Authentication and Security

- [x] Require an individual bearer token for each client.
- [x] Define a read-only monitoring role and check its permissions for each request.
- [x] Add local commands to create, list and revoke client access.
- [x] Verify client authentication and revocation on IPFire Core Update 205.
- [x] Restrict the listener to a specific address and apply a client network allowlist before TLS.
- [x] Verify on IPFire Core Update 205 that the allowlist admits an approved loopback address and closes an unlisted connection before TLS.
- [x] Limit simultaneous connections and rate-limit API requests per authenticated client across all its connections.
- [x] Verify on IPFire Core Update 205 that connections using the same token share the request limit, other tokens remain unaffected and requests succeed again after refill.
- [x] Review API v2 input validation and error handling. Test malformed upgrades, method failures and network form validation.
- [x] Verify on IPFire Core Update 205 that the management page saves the GREEN selection and the API continues to listen on the GREEN address.
- [x] Review API v2 logging and verify that daemon logs omit tokens and token digests.
- [x] Require TLS 1.2 or newer and test certificate trust and hostname verification.
- [x] Verify on IPFire Core Update 205 that TLS 1.2 and 1.3 work, TLS 1.1 is rejected, the client rejects untrusted or mismatched test certificates, and the daemon log omits test tokens and their digests.

### Phase 6 — Monitoring and Events

- [x] Implement client subscriptions to `system.info`.
- [x] Define event message formats.
- [x] Implement server-initiated notifications.
- [x] Verify on IPFire that a subscriber receives `system.info` and stops receiving events after unsubscribe.
- [x] Verify that the graphical Java client subscribes to `system.info` over WSS and displays periodic events from IPFire Core Update 205.
- [x] Add RED interface status notifications with an initial snapshot and change detection.
- [x] Verify the initial RED status and simulated status changes on IPFire.
- [x] Clear subscriptions when their WebSocket connection closes.
- [x] Verify on IPFire that the Java GUI reconnects and restores the selected subscriptions.
- [x] Verify the PEM file filter in the Java GUI certificate dialog.
- [ ] Evaluate MQTT as a possible future event interface.

### Phase 7 — IPFire Integration

#### 7.1 Define the API v2 feature scope

- [x] Inventory the read-only functions and management operations available through API v1 (`api.cgi`) and identify their verified consumers. See the [API v1 inventory](docs/api-v1-inventory.md).
- [x] Include all v1 read-only data in the v2 migration scope.
- [ ] Determine the migration order and record the v2 method or event, required permission and acceptance test for each feature.
- [ ] Prioritize new v2 capabilities separately, using client needs and community feedback to define the scope of each release.

#### 7.2 Migrate API v1 monitoring to v2

- [x] Identify reusable IPFire system interfaces and functions.
- [x] Implement the required read-only v2 methods and events for system information, RED connection status, traffic, network, DHCP leases, services, add-ons and update status. Build on the existing `system.info` and `red.status` events.
- [ ] Compare the v2 data with API v1 on IPFire and verify that it covers the agreed monitoring scope and the independently defined API v2 data contract.
- [ ] Resolve the remaining v1 monitoring differences: SMART `remaining_lifetime` and `uncorrectable_errors`, backup job status, and Pakfire job completion, exit code and error details. Evaluate IPv6 neighbors and whether clients need the original route text.

#### 7.3 Extend user and client access management

- [x] Store explicit client permissions for basic status and monitoring. Preserve access for existing `monitoring` and `status` records.
- [x] Select client permissions with checkboxes in the WebGUI and manage them from the CLI. Keep token replacement and revocation available. Users sign in through the existing IPFire WebGUI.
- [x] Test permission changes, legacy records, token replacement and access checks for requests and events locally.
- [x] Run the full suite on titan, including TLS WebSocket concurrency. All 282 tests passed.
- [x] Verify the checkbox UI on IPFire with the Java client. Tested each read permission individually, both together, and no permissions. With no permissions, the connection succeeded and `watch-all` returned `access_denied`.
- [x] Verify token replacement on IPFire.
- [x] Verify on IPFire that granting and revoking permissions takes effect on an open WebSocket connection.
- [ ] Add permissions alongside the corresponding API methods for RED connection control, update installation, approved log reads and proxy configuration reads and changes.

#### 7.4 Migrate approved API v1 management operations

- [x] Set the first management priority: connect and disconnect RED (online/offline), independent of any client application.
- [ ] Define the RED control request/response contract and a separate action-specific write permission; use the native IPFire connection controls, validate requests and expose accepted/running/succeeded/failed outcomes where applicable. Keep `red.status` authoritative for the actual connection state. Test permission denial, idempotent requests and disconnect/reconnect on an explicitly authorized test system.
- [ ] Evaluate the remaining v1 administrative operations (upgrade and reboot) separately, including permission and safety requirements.
- [ ] Evaluate PPP profile listing and switching, active DNS resolver checks, backup downloads and add-on service controls. Define permissions for any approved operations.
- [ ] After the permission model is in place, implement the operations approved in the feature scope. Define validation, permission checks, and how clients get confirmation or failure status.
- [ ] Verify the approved operations on IPFire before enabling them for clients.

#### 7.5 Install and operate API v2 on IPFire

- [x] Add a SysV init script and document boot and shutdown integration.
- [x] Verify that both services start after reboot on IPFire Core Update 205, the API listens on the saved GREEN address and the management page reaches the administration service.
- [x] Provide a dedicated `api-admin.cgi` management page for API v2 client access and allowed networks.
- [x] Add a Services menu entry and separate API daemon runtime and autostart controls.
- [x] Verify that the management page loads in the native IPFire WebGUI.
- [x] Verify that existing v1 clients continue to receive monitoring data from `api.cgi`.
- [x] Verify that creating a client in the IPFire WebGUI displays its token.
- [x] Verify that deleting a client through the IPFire WebGUI removes it from the client list.
- [x] Verify automatic application of network settings saved through the WebGUI on IPFire.
- [x] Verify daemon log rotation on IPFire Core Update 206. The daemon kept its PID and an established Java WebSocket client continued to receive events.
- [x] Add daemon log entries for client connections, disconnections and rejections. Cover authentication failures and omission of credentials in local tests.
- [ ] Run the updated connection-log integration test on a host with loopback TCP and verify the new entries on IPFire. Route internal API handler errors through the daemon logger.
- [ ] Document installation and configuration.

#### 7.6 Monitoring candidates from the IPFire WebGUI

The review of IPFire Core Update 206 identified these additions. Agree on the data sources and acceptance tests before implementation.

| WebGUI area | Candidate for API v2 |
| --- | --- |
| Home page | Implemented the active WAN interface and gateway in `red.status` and IPv4 addresses with prefix lengths on zone interfaces; verified live on Core Update 207 (2026-12-28). The gateway matched the PPPoE default route, GREEN and ORANGE prefixes were present, and the physical RED interface remained distinct. All 396 local tests passed. Review zone-level status and transparent proxy mode when examining the proxy page. |
| CPU and load | 1-, 5- and 15-minute load averages implemented and verified on Core Update 207 (live WebSocket event; values consistent with the telemetry chart at a different sampling time). Individual CPU time counters and frequency per logical CPU in MHz implemented and verified on Core Update 207: all four logical CPU frequencies returned; individual counters reproduce the legacy `total` and `idle`. The local test suite passed all 304 tests. |
| Memory | Shared memory and swap totals, free space and usage in bytes implemented and verified in a live WebSocket event on Core Update 207; swap usage matched the telemetry chart at 48 KiB. Total RAM, cache and buffers were consistent. Added used RAM and percentage based on MemTotal minus MemAvailable; compared Core 207 telemetry PDF (571.69 MiB, 7.34%) with nearby API sample (574.58 MiB, 7.38%); new fields verified live on Core 207 (2026-12-28), with exact byte arithmetic and percentage. Upstream telemetry's memory graph computes the same difference and percentage. All 403 local tests passed. |
| Services | RSS in bytes for system and add-on services and add-on autostart implemented using the Core 207 WebGUI process sources (`VmRSS`, `addonctrl status` and `boot-status`). Existing boolean service structures remain compatible. Verified on Core 207 (2026-12-27): running services return positive RSS, stopped services return zero, and Transmission reports RSS and enabled autostart. |
| Disks and filesystems | Implemented mount-point space and inode usage (`disk.filesystems`) and dynamic block-device/partition counters (`disk.devices`); verified live on Core 207 (2026-12-28), including root, boot, EFI and all four SATA partitions. 359 local tests passed. Dynamic direct ATA/SATA SMART inventory and explicit active/standby/unknown state implemented with standby-safe probing; active SATA and legacy SMART output verified live on Core 207 (2026-12-28). Standby/unsupported cases tested with fixtures. Other transports remain unknown without safe power-state detection. See 7.2 for missing SMART fields. |
| MD RAID status | Implemented read-only Linux MD monitoring via sysfs, reporting array name, RAID level, state, degraded disk count and rebuild/resync progress. Empty inventory verified live on Core 207 (2026-12-28); degraded and rebuild cases tested with fixtures. All 383 local tests passed. |
| Network diagnostics | Implemented the current Conntrack entry count and limit as `network.conntrack`; verified in the live WebSocket event on Core Update 207 (2026-12-27). All 344 local tests passed. IPv4 gateway latency implemented as network.gateway_latency using Telemetry, with an optional cached one-hop tracepath fallback; live-tested on Core 207 (2026-12-28). Firewall sources report packet and byte counters by rule comment; verify their installed databases and units before exposing them. Implemented route flags such as `linkdown` and `onlink`; all 463 local tests passed. Live Core 207 test passed on 2026-12-29: ORANGE route reported `linkdown`, other routes had empty flag lists; IPsec table was empty. |
| Connections | Implemented aggregate Conntrack counts by protocol, IPv4/IPv6, TCP state and reply status in `network.conntrack.breakdown`. Native WebUI source, bounded background sampling; live Core 207 test passed on 2026-12-29: 625 entries (333 TCP, 291 UDP, 1 ICMP). TCP state, address family and reply status counts agree with the corresponding totals. All 477 local tests passed. Evaluate whether clients need individual entries and define filters, result limits and permissions before exposing addresses and ports. |
| Net-Traffic | Implemented daily/monthly and lifetime byte totals in `network.traffic_volume` using vnStat 2.13 JSON schema 2, bounded read-only background sampling. Preserve timestamps and stale/unknown data; never aggregate overlapping interfaces. Live Core 207 test passed 2026-12-31: seven interfaces and all 19 reported totals equal RX+TX; PPPoE daily 57,372,136,725 bytes and monthly 3,495,535,001,611 bytes, database age 36 seconds. Stale blue0 (last updated 2023) has null day/month; eth3 and orange0 report measured zeros. All 514 Perl tests and the Java filter test passed. Evaluate five-minute, hourly and top-day periods later if needed. |
| OpenVPN statistics | `vpn.openvpn` method/event implemented: Roadwarrior status-version 3, source timestamp, nullable active session count, names, VPN addresses, exact byte counters, duration, cipher; configured Net-to-Net tunnels and bounded read-only `state all` query on IPFire management socket. All 546 Perl tests and the Java VPN filter test passed. Core 207 live acceptance on 2026-12-31 confirmed one authenticated Roadwarrior session (AES-256-GCM, correct source timestamps, increasing RX/TX byte counters), then zero sessions and an empty list after disconnect while the server remained running. No configured Net-to-Net tunnels (empty list); connected/disconnected site-to-site states tested with a local management socket fixture, not a real peer. |
| Hardware sensors | Compare the ACPI thermal zones shown in the WebGUI with `system.info.sensors` on IPFire. Add readings for zones missing from the current sensor output. |
| Historical metrics | Core Update 207 replaces collectd with [telemetryd](https://www.ipfire.org/blog/ipfire-2-29-core-update-207-released-see-what-your-firewall-is-doing). Optional later capability: evaluate demand from independent clients, then check data sources and compatibility with earlier Core Updates before implementing historical queries. Evaluate access to IPFire's stored time series and their summaries together for CPU, frequency, load, memory, disk I/O, internal and external traffic, network diagnostics and temperatures. Live traffic counters already cover WAN and local zones. |
| WIO add-on | Evaluate optional read-only device monitoring. Include hostname or FQDN, IP address, zone, whether checks are enabled, check method, last check time and online/offline/unknown state. Read existing WIO results and distinguish stale or unavailable results. |
| IPTraffic add-on | Evaluate optional read-only traffic totals per monitored client and direction for all time, month, week and today. Check the period boundaries and consider per-client time series as part of historical metrics. The ARP device list is already covered by `network.neighbors`. |

The IPTraffic overview and its expandable ARP table were verified on Core Update 206 after adapting the add-on's subnet check and language handling. The API integration remains a candidate.

**Gateway latency (2026-12-28):** Core 207 confirmed the RRD schema `latency stddev loss`: the provider gateway did not answer direct ICMP Echo but did answer one-hop UDP tracepath with ICMP Time Exceeded. Implemented the monitoring method/event `network.gateway_latency`, using the fixed IPv4 RRD via `rrdtool lastupdate`. Convert seconds to milliseconds; retain original loss percentage, timestamps, ages and stale flags (420 seconds). Select current Telemetry RTT only with usable loss below 100%, and offer optional independent fallback on fresh complete loss with connected RED and configured root-managed target. Validate the route and first-hop address, bound the command and cache attempts for 300 seconds in the background worker. Missing RRD/tool, unknown or stale data do not cause unsolicited traffic. RED status is unchanged; standalone historical access remains optional. Java network filter includes the new event. All 445 local Perl tests and the Java filter test passed. Verified live on Core 207 via the WebSocket client: Telemetry reported 100% loss and null RTT, while tracepath obtained two replies from the confirmed gateway averaging 34.204 ms. Both measurements retained independent timestamps and values.

**Telemetry reuse (research, 2026-12-28):** The public upstream [telemetry source](https://git.ipfire.org/?p=telemetry.git;a=summary) at `68e4e6918b2a5707998d3ff8d9e339bf66a18174` defines gateway latency, firewall counters (iptables/nftables), Conntrack count/limit, VPN statistics, network counters/rates, disk/SMART including NVMe, RAID, CPU/memory, load, PSI, service resources, sensors, DNS, IPS and wireless statistics. Build options and available devices determine which sources actually exist on each IPFire installation. Inventory the deployed Core 207 RRDs before mapping fields.

Keep existing live methods. First reuse specific stored measurements such as gateway latency through a small, bounded, read-only adapter. A general historical-metrics interface is an optional later capability for independent clients needing data from before they connected, not a prerequisite for the core API or RED management. Upstream uses `/var/lib/telemetry`, a 60-second collection interval and a 300-second normal write interval. Include timestamps, resolution, consolidation function and explicit units; unknown/stale data must not be presented as current or zero. Distinguish RRD raw counters (lastupdate) from consolidated per-second rates (fetch). Do not trigger recurring flushes or additional pings merely for API requests. Use predefined datasets and validated object IDs rather than arbitrary paths. Preserve existing compatibility on pre-207 systems. Conntrack protocol/state breakdown, live VPN session state, exact vnStat period totals, WIO and IPTraffic still require separate evaluation. Validate the RRD schema on Core 207 first.

#### 7.7 API candidates from the System menu

The [IPFire System menu documentation](https://www.ipfire.org/docs/configuration/system) and the Core Update 208 screenshots of Mail Service and SSH Access inform this review.

| WebGUI area | Candidate for API v2 |
| --- | --- |
| Home and dial-up | `red.status` already reports WAN connection state and the active PPP profile. The gateway and zone addresses are tracked in 7.6. Evaluate profile names and connection type, keeping provider credentials private. Profile switching is tracked in 7.4. |
| Wireless client | On systems that use Wi-Fi for RED, evaluate read-only link status and signal strength when available. Keep WLAN credentials private. |
| Mail service | Evaluate whether enabled/configured status is useful for notification diagnostics. Keep SMTP credentials and recipient addresses outside the monitoring response. |
| SSH access | `services.status` reports whether the SSH daemon is running. Evaluate reporting the effective port and authentication modes for administrative diagnostics. Review the need and permissions for any session details separately. |
| Backup | `backups.list` covers the archive inventory. Prioritize reporting the last successful backup and the outcome of the latest job when reliable metadata exists. Evaluate creation and download as permission-controlled operations. |
| System information (Fireinfo) | `system.info` already reads selected fields from the local Fireinfo profile. Evaluate whether the profile submission setting is useful to report. |
| Hardware vulnerabilities | Evaluate a read-only summary of local kernel-reported mitigation states. Keep an unavailable or unknown state distinct from a resolved or inapplicable finding. |
| Shutdown and reboot | `updates.status` already reports whether an update requires a reboot. Consider reboot under the management permissions work in 7.4. Defer shutdown and reboot with a filesystem check unless a client needs them. |
| GUI settings and credits | No monitoring requirement identified. |

#### 7.8 API candidates from the Network menu

This inventory uses the CGI sources and the open zone configuration page. Existing local CGI copies were retained when collecting the remaining sources. Verify release-specific details against the target Core Update before implementation.

| WebGUI area | Candidate for API v2 |
| --- | --- |
| Zone configuration | `network.interfaces` reports zone interfaces and `network.vlans` reports configured VLANs. Evaluate read-only physical port assignments per zone, including unassigned ports, native or tagged membership and VLAN IDs. Distinguish the physical RED port from the logical PPPoE interface. Report bridge STP state and priority where relevant. Zone IPv4 addresses and prefix lengths are tracked in 7.6. |
| Domain Name System | `network.dns` reports resolver configuration and server lists. Evaluate resolver health and per-server reachability. Account for the active check in 7.4 and include the sample time or an unavailable status. |
| Web proxy | `services.status.web_proxy` indicates whether Squid is running. Evaluate read-only enablement and transparent mode by zone, along with effective ports. This covers the gap identified on the home page. |
| URL filter | Evaluate enablement and the last successful blacklist update time as optional status fields. |
| Update Accelerator | Where used, evaluate cache size, cached file count, bytes served from cache and pending downloads. |
| DHCP server | `dhcp.leases` reports runtime leases. Add static reservations and enabled address pools by zone. Calculate utilization from address ranges and active leases and verify it on IPFire. DHCP DNS update credentials stay private. |
| Link Layer Discovery Protocol | `services.status.lldp` reports the service state. Optionally expose LLDP peers with local interface, device name, peer port and advertised VLAN ID. |
| Captive portal | Optional read-only monitoring from `captive.cgi` and `/var/ipfire/captive/{settings,clients}`: enablement for GREEN and BLUE and an active client count. The copied `captive/` directory contains the client-facing login, redirect and logo scripts. Keep coupon codes private. |
| Connection Scheduler | If needed, report scheduled RED actions with their profile and schedule. |
| Edit hosts | `network.hosts` already covers static hosts, including enabled state and PTR settings. Evaluate edits as management operations. |
| DNS forwarding | Read configured forwarding rules with zone or domain, target nameservers, enabled state and DNSSEC exceptions. `network.dns` currently reports global resolver configuration. |
| Static routes | Evaluate saved routes with destination, gateway, remark and enabled state. `network.routes` reports effective kernel routes. The saved list also contains disabled entries. |
| Assign MAC address | For diagnostics, distinguish a configured RED MAC override from the effective address. `network.interfaces` already reports the MAC address of the reported interface. |
| Wake on LAN | Evaluate the saved device list if needed. Treat sending wake requests as a permission-controlled management operation. |

For read-only monitoring, evaluate DHCP reservations and pool utilization, DNS forwarding and per-zone proxy mode first. Follow with saved static routes and LLDP peers as needed.

#### 7.9 API candidates from the Services menu

The review uses the local CGI sources and the [IPFire Services menu documentation](https://www.ipfire.org/docs/configuration/services). The API v2 management page is covered in 7.5.

| WebGUI page and source | Current coverage and candidate for API v2 |
| --- | --- |
| IPsec (`vpnmain.cgi`) | `services.status.vpn` reports the IKE service state. Evaluate reading the name, enablement and negotiated connection state per configured tunnel. `network.routes` already exposes IPsec routes. |
| WireGuard (`wireguard.cgi`) | V2 has no peer status. Evaluate the peer display name, last handshake timestamp and byte counters. Report the timestamp as observed and define a time threshold for any status indicator. |
| OpenVPN (`ovpnmain.cgi`) | `services.status` and `certificates.status` already cover the roadwarrior service and client certificates. Session counts and site-to-site tunnel states are tracked in 7.6. Evaluate server and CA certificate expiry if needed. |
| Dynamic DNS (`ddns.cgi`) | Enabled DynDNS names from `/var/ipfire/ddns/config` are exposed as `red.status.dyndns_names`, without WIO or credentials. Names are configuration, independent of connection state or DNS synchronization. All 457 local tests passed; the enabled names were verified in the live WebSocket event on Core Update 207 (2026-12-29). Checked Core 208 compatibility against the [official source](https://git.ipfire.org/?p=ipfire-2.x.git;a=blob;f=html/cgi-bin/ddns.cgi;hb=fbd537b7b4df04980fe454915cb4386b31b01d0a): ninth nsupdate server field, unchanged enabled field, wildcard and Namecheap @. Additional regression tests confirm existing behavior, legacy records and exclusion of server and credentials; no API code change. Live testing on Core 208 is pending. Evaluate enablement, provider, result and timestamp of the last update attempt per configured entry where the source exposes them. Keep credentials private. |
| Time server (`time.cgi`) | `services.status.ntp` reports the daemon state. Add synchronization status and last synchronization time where a reliable source provides them. |
| Quality of Service (`qos.cgi`) | Optionally report enablement, configured uplink and downlink, and bytes and dropped packets by class where available from the runtime source. Class graphs belong to the historical metrics work in 7.6. |
| ExtraHD (`extrahd.cgi`) | Relate detected and mounted devices to mount points and mount status. Filesystem usage by mount point is tracked in 7.6. Evaluate mounting and unmounting as management operations if needed. |
| Optional WLAN access point (`wlanap.cgi`) | Where installed, evaluate read-only operational state, interface, channel and station count. Keep WLAN keys private. |

Evaluate NTP synchronization and VPN states first for monitoring. Compare transient states and unavailable data sources with the target Core Update.

#### 7.10 API candidates from the Firewall menu

The inventory uses the local CGI sources and the [IPFire Firewall menu documentation](https://www.ipfire.org/docs/configuration/firewall). Start with read-only states and aggregate counters. Define permissions in 7.3 for detailed configuration views.

| WebGUI page and source | Current coverage and candidate for API v2 |
| --- | --- |
| Firewall rules (`firewall.cgi`) | Evaluate counts of enabled and disabled rules and whether the saved configuration differs from the applied configuration. Assess a structured detail view if needed. |
| Firewall groups (`fwhosts.cgi`) | If needed, inventory network, host, location and service objects and their group references for read-only configuration review. |
| Firewall options (`optionsfw.cgi`) | Evaluate a read-only summary of effective default policies and logging options. |
| Intrusion prevention (`ids.cgi`) | `services.status.ips` reports the service state. Evaluate enablement by zone and the last successful ruleset update by provider. IPS events are covered in 7.12. |
| DNS firewall (`dnsbl.cgi`) | Evaluate enablement, list status and aggregate block counts where a reliable source exists. Expose custom block and allow lists only if needed. |
| IP address blocklists (`ipblocklist.cgi`) | Evaluate enablement, update status and aggregate hits by list. Events are covered in 7.12. |
| Location block (`location-block.cgi`) | Read enablement and, if needed, configured countries or groups. |
| BLUE access (`wireless.cgi`) | If needed, report enablement and permitted device count. Define permissions before exposing a device list. |
| iptables (`iptables.cgi`) | Evaluate aggregate packet and byte counters for the categories identified in 7.6. Treat saved rules and effective runtime rules as separate data sources. |

Compare IPS ruleset status and firewall counters with the WebGUI first. Firewall write operations require a separate scope decision in 7.3 and 7.4.

#### 7.11 API candidates from the IPFire menu

| WebGUI page and source | Current coverage and candidate for API v2 |
| --- | --- |
| Pakfire (`pakfire.cgi`) | `updates.status` reports Core and package updates, running activity and reboot requirement. `addons.status` reports installed add-ons with versions and service state. Add catalog freshness using the server, Core and package list timestamps available in Pakfire. Job completion, end time and error details are tracked in 7.2. |
| Package management within Pakfire | Evaluate a read-only catalog of available add-ons and versions if needed. Installation, removal, catalog refresh and upgrades are management operations. Define job status and required permissions for any approved actions. |

The [IPFire Pakfire documentation](https://www.ipfire.org/docs/configuration/ipfire) and local CGI source inform this review. Verify timestamp and job-status semantics against the target Core Update.

#### 7.12 API candidates from the Logs menu

The local copies in `Server-Dateien/logs.cgi/` identify the sources below. The [IPFire Logs menu documentation](https://www.ipfire.org/docs/configuration/logs) provides the menu reference. `logs.cgi/api.cgi` identifies itself as IPFire API v1 revision 0.2.1. The daemon's own log is covered in 7.5.

| WebGUI page | Verified source in the CGI copy | Candidate for API v2 |
| --- | --- | --- |
| Log summary | `summary.dat` reads daily reports in `/var/log/logwatch/`. | Evaluate reusing the existing daily summaries. Custom interval totals by source or severity may need aggregation from the underlying events. |
| Log settings | `config.dat` uses `/var/ipfire/logging/settings`. | If needed, read retention, detail level and remote logging enablement. Changes are management operations. |
| System log | `log.dat` uses `/var/log/messages` and `/var/log/mail`, including rotations. | Evaluate bounded structured events with timestamp, source and message from approved categories. |
| Firewall log, IP/port/country views and IP address blocklist log | `firewalllog*.dat`, `ipblocklists.dat` and `showrequestfrom*.dat` use `/var/log/messages` and its rotations. | Prioritize counts by period, category or blocklist. Share parsing and filters across the overview and any later permission checks for detail queries. |
| IPS log | `ids.dat` uses `/var/log/suricata/fast.log` and its rotations. | Evaluate counts by severity or category. Consider filtered events with timestamps and signature identifiers later. |
| OpenVPN roadwarrior connection log | `ovpnclients.dat` queries `/var/ipfire/ovpn/clients.db` (SQLite). | Evaluate historical connection counts and session durations. Live sessions are tracked in 7.6. |
| Proxy log, proxy reports and URL filter log | `proxylog.dat` uses Squid access logs, `calamaris.dat` uses Squid logs and SARG reports, and `urlfilter.dat` uses SquidGuard logs. | Evaluate aggregate accesses and blocks first. Detail views with client data and visited URLs require separate permissions and a concrete use case. |

Start with the daily summaries and aggregate firewall and IPS events if the available data supports them. During implementation, verify fields and archive formats on the target system. For detail queries, define approved sources, time windows and result limits. Verify pagination across rotation and archives. Omit passwords, tokens and keys from the output.

### Phase 8 — Client-independent validation and compatibility

- [ ] Verify the documented API contract (requests, responses, events, permissions and error outcomes) with a generic client and automated tests.
- [ ] Keep existing v1 installations compatible; migration of external applications is outside the API v2 project and is not a release prerequisite.
- [ ] Expand the API based on use cases, tests and community feedback without depending on one consumer.

### Long-term IPFire Coverage

- Complete the migration of API v1 information and extend coverage to other information available in a standard IPFire installation.
- Add read and management access to standard IPFire settings incrementally.
- Make the logs of a standard IPFire installation accessible for analysis by clients.

### Optional final step — Java test client distribution

- [ ] After the main API v2 monitoring and management functions are complete, evaluate an optional standalone Windows package for the Java test client, with a bundled runtime (for example via `jpackage`) so a separate Java installation is not required. Keep the platform-independent JAR targeting Java 11 or later as the primary distribution. Verify Windows startup, package size and runtime redistribution terms before release.

## Development Notes

External clients use the same documented, language-independent API. Their integrations are separate from API v2 development. `api.cgi` remains available for compatibility with existing installations and receives necessary maintenance and bug fixes.

The API v2 is being developed incrementally. Features, interfaces and implementation details may change during development.

The first milestone is a minimal, TLS-protected WebSocket server capable of accepting a connection and responding to a simple JSON request.

## License

GPL-3.0
