# IPFire API v2

![IPFire API v2](docs/images/ipfire-api-logo-v2.svg)

[Deutsch](README_de.md)

IPFire API v2 provides IPFire data for monitoring, Home Assistant and custom clients. The current test version provides **read-only access**. Clients authenticate with a token over WebSocket with TLS (WSS). Requests, responses and events use **JSON**.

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

Run `java -jar ipfire-events.jar` with Java 11 or later. Enter a URL such as `wss://ipfire.local:8444/`, using the hostname from your IPFire certificate, and paste the token. For a self-signed certificate, select a trusted copy of the public certificate. The client displays JSON events after connecting.

## Installed file tree on IPFire

```text
/
├── etc/rc.d/init.d/ipfire-api-v2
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
└── var/ipfire/menu.d/EX-ipfire-api-v2.menu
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
