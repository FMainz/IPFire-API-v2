# IPFire API v2

![IPFire API v2](docs/images/ipfire-api-logo-v2.svg)

[Deutsch](README_de.md)

IPFire API v2 is a general-purpose interface for IPFire. Independent clients can retrieve status and monitoring data and, as the API evolves, manage selected IPFire settings and operations with explicit permissions. The current test version provides **read-only access**; write operations are planned, not yet available. Clients authenticate with a token over WebSocket with TLS (WSS). Requests, responses and events use **JSON**.

## Install on IPFire

**Beta note.** The installer does not automatically restore the previous installation on failure. An interrupted upgrade can leave a partially updated set of files. Back up any existing API v2 installation before upgrading and stop before starting the services if installation fails.

### 1. Prepare the installation

Download the [IPFire installation archive](https://raw.githubusercontent.com/FMainz/IPFire-API-v2/main/downloads/ipfire-api-v2-v0.1.0-beta.1.tar.gz) and copy it to `/tmp` on IPFire. As `root`, extract it and change into the extracted directory. Use the actual archive name if it differs.

```sh
cd /tmp &&
tar -xzf ipfire-api-v2-v0.1.0-beta.1.tar.gz &&
cd ./ipfire-api
```

**Only for an existing API v2 installation**, stop the running services before copying the new files:

```sh
{ [ ! -x /etc/rc.d/init.d/ipfire-api-v2 ] || /etc/rc.d/init.d/ipfire-api-v2 stop; }
```

### 2. Install the files

From `ipfire-api/`, choose **one** option. Both display newly created directories and each copied file's source and destination. Any existing v1 file at `/srv/web/ipfire/cgi-bin/api.cgi` is preserved.

**a) Display output in the terminal**

```sh
bash ./install.sh
```

**b) Display output and save a log**

```sh
bash -o pipefail -c 'bash ./install.sh 2>&1 | tee /tmp/ipfire-api-install.log'
```

`tee` displays the output and errors and writes them to `/tmp/ipfire-api-install.log`. With `pipefail`, the command also reports installer failures.

### 3. Check the installation and start the services

After a successful installation, check that Perl can load the installed modules. If Perl reports `syntax OK`, the next command starts the services. The final `status` command displays their state.

```sh
/usr/bin/perl -c /usr/local/sbin/ipfire-api-daemon.pl &&
/etc/rc.d/init.d/ipfire-api-v2 start &&
/etc/rc.d/init.d/ipfire-api-v2 status
```

In the IPFire web interface, open **Services → IPFire API v2**, save the allowed client networks and create a monitoring client. Copy the token when it appears. Start the API daemon on that page if it is stopped.

## Java test client

The [Java client](https://raw.githubusercontent.com/FMainz/IPFire-API-v2/main/examples/java/ipfire-events.jar) is a separate download for your computer. The IPFire archive contains the files and instructions needed on IPFire.

Run `java -jar ipfire-events.jar` with Java 11 or later. Enter the hostname from your IPFire certificate and paste the token. The defaults are protocol `wss` and port `8444`. You can also paste a full address such as `wss://ipfire.local:8444/` into the host field. For a self-signed certificate, select a trusted copy of the public certificate. The client displays JSON events after connecting. Select multiple event checkboxes to filter the display, or select **Alle verfügbaren** to show everything.

## Daemon logging and rotation

The IPFire init script writes daemon lifecycle and client messages to `/var/log/ipfire-api-v2/daemon.log`. Startup failures, direct Perl warnings, and the administration service still go to syslog.

WebSocket connections and disconnections are logged at `INFO` with the authenticated client name and numeric peer address and port. Rejected TCP connections, rejected upgrades and TLS handshake failures are logged at `WARN`. The connection log entries omit tokens and token digests.

The installer adds `/etc/logrotate.d/ipfire-api-v2`. When logrotate runs, it rotates a nonempty log weekly or sooner if it exceeds 10 MiB. It keeps four archives and starts compressing each archive on the following rotation. The rotation sends `SIGHUP` to the daemon to reopen the log while existing WebSocket connections stay open. To request a reopen manually on IPFire, run `/etc/rc.d/init.d/ipfire-api-v2 daemon-reopen-log` as root.

When starting `ipfire-api-daemon.pl` directly, set `IPFIRE_API_LOG_FILE` to use a file. Without it, daemon messages go to stderr. `IPFIRE_API_LOG_LEVEL` sets the minimum level (`TRACE`, `DEBUG`, `INFO`, `WARN`, or `ERROR`) and defaults to `INFO`.

### Net-Traffic volume

`network.traffic_volume` (method and event, permission `monitoring.read`) reads stored vnStat byte counts in a bounded background query. `interfaces` is keyed by vnStat interface names, with `day`, `month`, `total`, `updated_at`, `age_seconds`, `stale`, and `calendar_basis`. Day and month identify their calendar period and vnStat period start; absent current periods are `null`, measured zeros remain zero. The database may retain removed interfaces; updates older than ten minutes are marked stale. Monthly period boundaries are those provided by vnStat. Never add PPPoE, VLAN and physical interface counters; choose the WAN interface shown as `wan_device` in `red.status`. Live counters are unchanged.

`vpn.openvpn` (method and event, permission `monitoring.read`) reports current Roadwarrior sessions from IPFire’s OpenVPN status-version 3 file. `roadwarrior.server_running`, `active_sessions`, `status_at` and `sessions` distinguish a stopped server, a running server with no clients, and an unavailable/stale status file. Each session includes the certificate common name, optional username, VPN IPv4/IPv6 address, remote endpoint, bytes received/sent from the server’s perspective, connection start, duration at the source timestamp and data channel cipher. `net_to_net` lists configured site-to-site connection names, enabled/running flags and tunnel state; the read-only OpenVPN management state query is bounded, and unavailable states are unknown. No credentials or keys are returned; no tunnels are created, stopped or reconfigured. Diagnostics are sampled in the background about every 30 seconds; data older than 90 seconds is not presented as current.

### Optional gateway latency fallback

The monitoring method/event `network.gateway_latency` reads IPFire Telemetry's stored IPv4 gateway RTT, standard deviation (milliseconds) and loss (percent). The original sample and its age remain visible, even if stale; the selected RTT is null when no valid measurement is available. If a fresh sample reports 100% loss and RED is connected, a local administrator can enable an independent one-hop UDP tracepath fallback by writing a numeric IPv4 address beyond the gateway into `/etc/sysconfig/ipfire-api-v2.tracepath-target` (one line, root-managed). No target is selected by default. The route and replying first hop must match the RED gateway. Attempts are bounded and cached for five minutes; removing the file disables the fallback on the next background sample. The method and event expose the selected source and timestamp plus separate Telemetry and tracepath data. Tracepath RTT does not replace the original packet-loss value or determine RED status.

## Installed file tree on IPFire

```text
/
├── etc/rc.d/init.d/ipfire-api-v2
├── etc/logrotate.d/ipfire-api-v2
├── srv/web/ipfire/cgi-bin/api-admin.cgi
├── usr/local/
│   ├── sbin/
│   │   ├── ipfire-api-admin.pl
│   │   ├── ipfire-api-clients.pl
│   │   └── ipfire-api-daemon.pl
│   └── lib/
│       ├── IPFire/
│       │   └── API -> ../API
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
│           ├── Logger.pm
│           ├── NetworkConfig.pm
│           ├── NetworkPolicy.pm
│           ├── NetworkSettings.pm
│           ├── OpenVPN.pm
│           ├── Pakfire.pm
│           ├── Protocol.pm
│           ├── Red.pm
│           ├── RequestLimit.pm
│           ├── Server.pm
│           ├── Services.pm
│           ├── Smart.pm
│           ├── System.pm
│           └── WebSocket.pm
├── var/ipfire/menu.d/EX-ipfire-api-v2.menu
└── var/log/ipfire-api-v2/daemon.log (created on daemon startup)
```

Perl looks for a module such as `IPFire::API::Server` at `IPFire/API/Server.pm` relative to `/usr/local/lib`. The link sits in `/usr/local/lib/IPFire/`. From there, `../API` points to the module directory at `/usr/local/lib/API/`.

| File | Purpose |
|---|---|
| `install.sh` | Copies files from the extracted archive to their destinations |
| `ipfire-api-daemon.pl` | Starts the API for monitoring clients |
| `ipfire-api-admin.pl` | Starts the local Web UI administration service |
| `ipfire-api-clients.pl` | Creates, lists and revokes client tokens |
| `api-admin.cgi` | API administration page in the IPFire web interface |
| `EX-ipfire-api-v2.menu` | Menu entry under Services |
| `ipfire-api-v2` | Init script to start, stop and check the services |
| `IPFire/API -> ../API` | Maps the Perl namespace to the module directory |
| `AdminPage.pm` | Renders the API administration page |
| `AdminProtocol.pm` | Local message format between the CGI and administration service |
| `AdminService.pm` | Local management of clients, listeners and service state |
| `Auth.pm` | Validates client tokens, roles and revocations |
| `Backups.pm` | Lists existing backup metadata |
| `Certificates.pm` | Reads Web UI and OpenVPN certificate metadata |
| `Client.pm` | Manages individual connections and event subscriptions |
| `Config.pm` | Loads paths, TLS and listener settings |
| `DHCP.pm` | Reads the DHCP lease database |
| `Diagnostics.pm` | Collects neighbor, routing and certificate data in the background |
| `NetworkConfig.pm` | Reads DNS settings and static hosts |
| `NetworkPolicy.pm` | Checks allowed client networks |
| `NetworkSettings.pm` | Validates and stores listener zone selections |
| `OpenVPN.pm` | Read-only Roadwarrior and site-to-site VPN status |
| `Pakfire.pm` | Reads package data, update status and the reboot marker |
| `Protocol.pm` | Dispatches JSON requests and subscriptions |
| `Red.pm` | Collects RED/WAN connection status |
| `RequestLimit.pm` | Limits requests per client token |
| `Server.pm` | Runs the TLS listener and event loop |
| `Services.pm` | Reads service and add-on status, including UPS readings |
| `Smart.pm` | Collects drive SMART data in the background |
| `System.pm` | Reads system status, interfaces, traffic and VLANs |
| `WebSocket.pm` | Handles the WebSocket handshake and frames |

[Milestones and tests in the development log](https://github.com/FMainz/IPFire-API-v2/blob/main/DEVELOPMENT_LOG.md)
