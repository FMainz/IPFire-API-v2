# IPFire API v2 – Entwicklungslog

[Anleitung für Tester](README_de.md) · [English development log](DEVELOPMENT_LOG.md)

Das Installationsarchiv im Projektverzeichnis mit
`bash deploy/ipfire/build-package.sh ipfire-api-v2-v0.1.0-beta.1.tar.gz` erstellen.
`examples/java/ipfire-events.jar` kommt als separater Download dazu.

Ein modularer, Perl-basierter API-Dienst für IPFire, der sichere Fernverwaltung und Monitoring über WebSocket mit TLS ermöglicht.
Diese Version wurde mit ChatGPT erstellt. Sie basiert auf meiner IPFire API.

> **Entwicklungsstand:** Frühe Entwicklungsphase. Die API ist noch nicht voll funktionsfähig.

## Inhaltsverzeichnis

- [Projektziele](#projektziele)
- [Geplante Architektur](#geplante-architektur)
  - [Aufgaben der Module](#aufgaben-der-module)
- [IPFire-Kompatibilität](#ipfire-kompatibilität)
  - [Client-Zugriff auf IPFire verwalten](#client-zugriff-auf-ipfire-verwalten)
  - [Verbindungs- und Anfragelimits](#verbindungs--und-anfragelimits)
  - [Erlaubte Client-Netze konfigurieren](#erlaubte-client-netze-konfigurieren)
  - [API-Verwaltungsseite verwenden](#api-verwaltungsseite-verwenden)
  - [Beide Dienste auf IPFire automatisch starten](#beide-dienste-auf-ipfire-automatisch-starten)
  - [TLS-Listener auf IPFire testen](#tls-listener-auf-ipfire-testen)
  - [JSON-Anfrage senden](#json-anfrage-senden)
  - [Monitoring-Ereignisse abonnieren](#monitoring-ereignisse-abonnieren)
  - [Java-Ereignisclient starten](#java-ereignisclient-starten)
  - [API auf IPFire testen](#api-auf-ipfire-testen)
- [Entwicklungsplan](#entwicklungsplan)
  - [Phase 1 – Projektgrundlagen](#phase-1--projektgrundlagen)
  - [Phase 2 – TLS-Server](#phase-2--tls-server)
  - [Phase 3 – WebSocket-Protokoll](#phase-3--websocket-protokoll)
  - [Phase 4 – JSON-API-Protokoll](#phase-4--json-api-protokoll)
  - [Phase 5 – Authentifizierung und Sicherheit](#phase-5--authentifizierung-und-sicherheit)
  - [Phase 6 – Monitoring und Ereignisse](#phase-6--monitoring-und-ereignisse)
  - [Phase 7 – IPFire-Integration](#phase-7--ipfire-integration)
  - [Phase 8 – Clientunabhängige Prüfung und Kompatibilität](#phase-8--clientunabhängige-prüfung-und-kompatibilität)
  - [Langfristiger IPFire-Funktionsumfang](#langfristiger-ipfire-funktionsumfang)
- [Hinweise zur Entwicklung](#hinweise-zur-entwicklung)
- [Lizenz](#lizenz)

## Projektziele

**Grundsatz (28.12.2026):** API v2 ist eine allgemeine, clientunabhängige Schnittstelle für IPFire. Monitoring und berechtigte Verwaltung von IPFire-Einstellungen sind gleichwertige Ziele. Der Java-Testclient dient als Protokolltest und Beispiel, nicht als Vorgabe des API-Funktionsumfangs. Fremdintegrationen sind eigenständige Projekte und keine Voraussetzung für API-Funktionen oder Releases. Historische Daten sind eine optionale Ergänzung für konkrete Anwendungsfälle; Live-Status und sichere Verwaltungsfunktionen haben Vorrang.


API v2 soll eine allgemeine Schnittstelle für IPFire sein. Langfristig sollen externe Clients alle Standardeinstellungen, verfügbaren Informationen und Protokolle einer Standardinstallation abrufen und die Standardeinstellungen verwalten können. Die dauerhafte Zwei-Wege-Verbindung ermöglicht auch den Empfang von Ereignissen.

Folgende Anforderungen sollen mit dieser Imlementierung erfüllt werden:

- Um keinen zusätzlichen Interpreter auf IPFire installieren zu müssen, wird Perl als Programmiersprache benutzt,
- Da IPFire unterschiedliche Prozessorarchitekturen unterstützt, werden keine Binary-Blobs erstellt
- Bereits auf IPFire vorhandene Module sind zu verwenden.
- Zusätzliche Laufzeitabhängigkeiten vermeiden.
- Sichere WebSocket-Verbindungen (WSS) bereitstellen.
- Mehrere Clients gleichzeitig unterstützen.
- JSON für Anfragen, Antworten und Ereignisse verwenden.
- Monitoring und Verwaltungsfunktionen schrittweise ergänzen.
- Unabhängig von der bestehenden IPFire API v1 bleiben.

Die Entwicklung erfolgt schrittweise. Getestet wird auf einer echten IPFire-Installation.

## Geplante Architektur

Die API soll als eigenständiger Perl-Daemon laufen.

Als erstes Kommunikationsprotokoll ist WebSocket über TLS (WSS) auf TCP-Port `8444` vorgesehen.

Projektstruktur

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
├── t/ – Automatisierte Tests und Skript für den API-Kurztest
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

### Aufgaben der Module

| Modul | Aufgabe |
|---|---|
| `Auth.pm` | Client-Tokens, Authentifizierung und Ermittlung der Rolle |
| `AdminPage.pm` | WebGUI-Formulare zur Verwaltung von Clients und Netzwerkeinstellungen mit Authentifizierung |
| `AdminProtocol.pm` | Verpacken lokaler Nachrichten zwischen CGI und Verwaltungsdienst |
| `AdminService.pm` | Lokale Verwaltungsanfragen und Prüfung der WebGUI-Prozesse |
| `Config.pm` | Serverkonfiguration, lokale Adresse, Port und Pfade zu den TLS-Zertifikaten |
| `NetworkPolicy.pm` | Prüfung lokaler Adressen und der Client-Netze |
| `NetworkSettings.pm` | Validierung und atomares Speichern der Netzwerkeinstellungen der Verwaltungsseite |
| `Server.pm` | TCP-/TLS-Listener, Verbindungsverwaltung und Ereignisschleife |
| `Client.pm` | Einzelne Client-Verbindungen und ihr Verbindungszustand |
| `WebSocket.pm` | WebSocket-Handshake, Verarbeitung von Frames und Protokollsteuerung |
| `Protocol.pm` | Verarbeitung von JSON-Nachrichten, Weiterleitung von Anfragen an die zuständige Methode und Antworten |
| `System.pm` | Lesender Zugriff auf Systeminformationen |
| `ipfire-api-daemon.pl` | Startpunkt des API-Dienstes |

## IPFire-Kompatibilität

Die ersten Abhängigkeitsprüfungen wurden mit folgenden Versionen durchgeführt.

- IPFire 2.29 Core Update 205
- Perl 5.42.2

Dabei wurde die Verfügbarkeit der folgenden Module geprüft.

| Perl-Modul | Status |
|---|---|
| `IO::Socket::INET` | Verfügbar |
| `IO::Socket::SSL` | Verfügbar |
| `Net::SSLeay` | Verfügbar |
| `IO::Select` | Verfügbar |
| `Digest::SHA` | Verfügbar |
| `MIME::Base64` | Verfügbar |
| `Protocol::WebSocket` | Nicht verfügbar |

Die bestehende API v1 verwendet bereits JSON.

Nach der ersten Einschätzung lässt sich ein WebSocket-Server ohne zusätzliche Perl-Pakete umsetzen. Das muss noch praktisch überprüft werden.

### Client-Zugriff auf IPFire verwalten

Die folgenden Befehle im Projektverzeichnis mit demselben lokalen Benutzerkonto ausführen, unter dem der Daemon läuft.

```sh
perl bin/ipfire-api-clients.pl add testuser
perl bin/ipfire-api-clients.pl add health-check status
perl bin/ipfire-api-clients.pl list
perl bin/ipfire-api-clients.pl set-permissions health-check status.read monitoring.read
perl bin/ipfire-api-clients.pl rotate health-check
perl bin/ipfire-api-clients.pl revoke testuser
```

Die IPFire-WebGUI bietet eine Checkbox pro Berechtigung. Auf der lokalen Kommandozeile lassen sich dieselben Rechte zuweisen. Für neue Clients sind beide Leserechte voreingestellt. Bestehende `monitoring`-Einträge erhalten beide Rechte, bestehende `status`-Einträge nur `status.read`. Ihre Tokens bleiben gültig. Die CLI unterstützt diese Namen weiterhin als Vorlagen für `add` und `set-role`.

| Berechtigung | Umfang |
| --- | --- |
| `status.read` | `system.ping`, `system.info` und das Ereignis `system.info` |
| `monitoring.read` | Alle übrigen derzeit verfügbaren lesenden Methoden und ihre Ereignisse |

Beide Rechte lassen sich unabhängig voneinander vergeben. Ein Abonnement mit `*` umfasst die durch die aktuellen Rechte erlaubten Ereignisse. Sind alle Checkboxen abgewählt, bleibt der Token gültig und verliert den Zugriff auf API-Daten.

Beim Anlegen und Ersetzen wird der Token einmalig angezeigt. Das Werkzeug speichert einen SHA-256-Hash im privaten Client-Verzeichnis des Daemons. Clients senden beim WebSocket-Upgrade über TLS den Header `Authorization: Bearer <token>`. Bei fehlenden, ungültigen oder widerrufenen Tokens antwortet der Server mit HTTP 401. Bei einer Änderung der Berechtigungen bleibt der aktuelle Token gültig. Nach einem Tokenwechsel oder dem Löschen des Clients ist der alte Token für neue Verbindungen und für nachfolgende Anfragen und Ereignisse auf offenen Verbindungen ungültig. Der Daemon prüft die aktuellen Berechtigungen bei jeder Anfrage und vor dem Senden von Ereignissen.

### Verbindungs- und Anfragelimits

Der API-Daemon akzeptiert bis zu 32 gleichzeitige Verbindungen. Dazu zählen auch Verbindungen während des TLS-Handshakes oder des WebSocket-Upgrades. Alle Verbindungen, die denselben authentifizierten Token verwenden, teilen sich ein Anfragekontingent. Ein Client kann bis zu 10 Anfragen unmittelbar hintereinander senden. Das Kontingent füllt sich um 2 Anfragen pro Sekunde wieder auf. Ist es ausgeschöpft, beantwortet der Daemon Anfragen mit gültiger ID mit `rate_limited`. Die WebSocket-Verbindung bleibt offen, damit der Client es später erneut versuchen kann. WebSocket-Steuerframes verbrauchen kein Kontingent.

### Erlaubte Client-Netze konfigurieren

Ohne gespeicherte Einstellungen oder ausdrückliche Vorgabe lauscht der Daemon auf `127.0.0.1`. Für eine manuelle Konfiguration `IPFIRE_API_HOST` auf eine bestimmte lokale IPFire-Adresse setzen und in `IPFIRE_API_ALLOWED_NETWORKS` die IPv4-Client-Netze als kommaseparierte Liste in CIDR-Schreibweise angeben. Die Adressen im Beispiel durch die eigene IPFire-Adresse und das freizugebende Client-Netz ersetzen.

```sh
IPFIRE_API_HOST=192.168.2.1 IPFIRE_API_ALLOWED_NETWORKS=192.168.2.0/24 \
  perl bin/ipfire-api-daemon.pl
```

Der Daemon prüft die Quell-IP-Adresse jeder TCP-Verbindung vor dem TLS-Handshake. Auch Clients aus erlaubten Netzen benötigen einen gültigen Token. Eine explizite Netzwerkliste ersetzt die Loopback-Standardwerte. Bei einem Loopback-Listener mit eigener Liste `127.0.0.0/8` aufnehmen, wenn lokale IPv4-Clients zugelassen werden sollen. Der Listener lauscht auf einer konkreten IP-Adresse. Außerhalb von Loopback ist eine explizite Netzwerkliste erforderlich. Änderungen an diesen Umgebungsvariablen gelten ab dem Start des Daemons. Vor der Aktualisierung manuell konfigurierte Listener-Adressen und CIDR-Listen auf IPv4-Einträge umstellen.

### API-Verwaltungsseite verwenden

`/cgi-bin/api.cgi` liefert weiterhin JSON für bestehende v1-Clients. Die Antwort enthält weiterhin die bisherigen Monitoring-Daten. Die vorhandenen Anfragen zum Verbinden, Trennen, Aktualisieren und Neustarten verwenden weiterhin ihre bisherigen API-Header. In der angemeldeten IPFire-WebGUI unter **Dienste → IPFire API v2** lassen sich API-v2-Clients und erlaubte Netze verwalten. Die Seite ist direkt unter `/cgi-bin/api-admin.cgi` erreichbar. Den Token eines neuen Clients kopieren, wenn er angezeigt wird.

Das Installationsskript im nächsten Abschnitt richtet den Menüeintrag und das Init-Skript ein. Unter **API daemon** ändern **Start** und **Stop** den aktuellen Betriebszustand. **Start at system boot** steuert den nächsten Systemstart. Der Verwaltungsdienst läuft weiter, sodass sich die API auch im gestoppten Zustand starten und konfigurieren lässt.

Der Verwaltungsdienst prüft, ob die Gegenstelle am Unix-Socket dem WebGUI-Benutzer entspricht. Er nutzt dasselbe private Client-Verzeichnis wie der Daemon.

Unter **Network access** im Bereich **Allowed networks** die Zonen auswählen. Bei einer frischen Einrichtung ist GREEN vorausgewählt. ORANGE und BLUE stehen zur Auswahl, sofern sie eingerichtet sind. Für jede ausgewählte Zone wird ein Listener auf der IPFire-Adresse der jeweiligen Schnittstelle aktiviert. Er akzeptiert Verbindungen aus dem IPv4-Subnetz dieser Zone. Adresse und Subnetz stehen neben dem Kontrollkästchen.

Beim Speichern wird die Zonenauswahl in `/var/ipfire/api-v2-network.json` geschrieben. Ein laufender API-Daemon lädt die Listener innerhalb von etwa einer Sekunde automatisch neu. Ändert sich die Listener-Konfiguration, werden bestehende WebSocket-Verbindungen geschlossen. Die Clients können sich anschließend neu verbinden. Kann ein neuer Listener nicht geöffnet werden, protokolliert der Daemon den Fehler, behält die bisherigen Listener und versucht es erneut. Die IPFire-Firewallregeln gelten weiterhin. Gegebenenfalls muss der API-Port auf der IPFire-Adresse der Zone freigegeben werden. Die WebGUI regelt ihren Zugriff selbst.

Eine Änderung über die WebGUI ersetzt zuvor manuell gespeicherte Listener- und CIDR-Einstellungen. `IPFIRE_API_HOST` oder `IPFIRE_API_ALLOWED_NETWORKS` aktiviert für diesen Prozess den manuellen Betrieb mit einem einzelnen Listener. Dabei sind automatische Konfigurationsupdates deaktiviert.

### Beide Dienste auf IPFire automatisch starten

Das Installationsskript legt die Dienstprogramme und das Client-Werkzeug unter `/usr/local/sbin/` ab, alle Perl-Module unter `/usr/local/lib/API/` und die CGI-Dateien unter `/srv/web/ipfire/cgi-bin/`. Der relative Symlink `/usr/local/lib/IPFire/API -> ../API` stellt den Perl-Namensraum für die Dienste und die WebGUI bereit. Die installierten Programme laufen unabhängig vom Projektverzeichnis. Für die Client-Verwaltung auf der Kommandozeile steht `/usr/local/sbin/ipfire-api-clients.pl` zur Verfügung.

Die Verzeichnisse `bin/`, `cgi-bin/`, `deploy/ipfire/` und `lib/` mit derselben relativen Struktur nach `/tmp/ipfire-api-v2-install/` auf IPFire kopieren. Das Skript `deploy/ipfire/install.sh` kommt dabei nach **`/tmp/ipfire-api-v2-install/deploy/ipfire/install.sh`**, neben `ipfire-api-v2` und `EX-ipfire-api-v2.menu`.

Der Installer erhält eine vorhandene `/srv/web/ipfire/cgi-bin/api.cgi`. Manuell gestartete Prozesse in ihren Terminals mit Strg+C beenden. Bei einer bestehenden Installation zuerst die Prozesse mit dem bisherigen Init-Skript stoppen, bevor es ersetzt wird. Auf IPFire als `root` ausführen.

```sh
cd /tmp/ipfire-api-v2-install &&
test -r deploy/ipfire/install.sh &&
{ [ ! -x /etc/rc.d/init.d/ipfire-api-v2 ] || /etc/rc.d/init.d/ipfire-api-v2 stop; } &&
bash -o pipefail -c 'bash deploy/ipfire/install.sh 2>&1 | tee /tmp/ipfire-api-install.log' &&
/etc/rc.d/init.d/ipfire-api-v2 start &&
/etc/rc.d/init.d/ipfire-api-v2 status
```

Der Installer zeigt neu angelegte Ordner, den symbolischen Link beim Anlegen und für jede kopierte Datei den Quell- und Zielpfad an. `tee` zeigt die Ausgabe und Fehlermeldungen an und schreibt sie gleichzeitig nach `/tmp/ipfire-api-install.log`. Mit `pipefail` wird der anschließende Dienststart bei einem Installationsfehler übersprungen.

Das Init-Skript liest den Apache-Benutzer aus `/etc/httpd/conf/uid.conf`. Die vorhandenen Clienteinträge und Netzwerkeinstellungen werden aus `/var/ipfire/` weiterverwendet. Das temporäre Verzeichnis dient nur zur Installation.

Sobald beide Prozesse laufen, den automatischen Start nach der Netzwerkkonfiguration sowie das Stoppen beim Herunterfahren oder Neustart einrichten.

```sh
ln -s ../init.d/ipfire-api-v2 /etc/rc.d/rc3.d/S99ipfire-api-v2 &&
ln -s ../init.d/ipfire-api-v2 /etc/rc.d/rc0.d/K20ipfire-api-v2 &&
ln -s ../init.d/ipfire-api-v2 /etc/rc.d/rc6.d/K20ipfire-api-v2
```

Die Startlinks starten den Verwaltungsdienst und berücksichtigen die Autostart-Einstellung des API-Daemons. Der API-Autostart ist standardmäßig aktiviert. Beim Deaktivieren wird `/etc/sysconfig/ipfire-api-v2.no-autostart` angelegt.

Mit `/etc/rc.d/init.d/ipfire-api-v2 stop`, `restart` oder `status` lassen sich beide Prozesse gemeinsam verwalten. Ein gemeinsamer Neustart berücksichtigt die Autostart-Einstellung. Mit `daemon-start` oder `daemon-stop` lässt sich der API-Daemon einzeln steuern. Seine und die Meldungen des Verwaltungsdienstes stehen als `ipfire-api-daemon` und `ipfire-api-admin` im IPFire-Systemprotokoll. Nach dem nächsten IPFire-Neustart mit `status` den Zustand und mit `ss -ltnp 'sport = :8444'` den erwarteten Listener prüfen. Anschließend die Verwaltungsseite öffnen und prüfen, ob sie den Verwaltungsdienst erreicht.

### TLS-Listener auf IPFire testen

Die API benötigt mindestens TLS 1.2. Sie verwendet standardmäßig das Zertifikat und den privaten Schlüssel der IPFire-WebGUI. Clients müssen das Zertifikat gegen eine vertrauenswürdige Zertifizierungsstelle und den erwarteten Servernamen prüfen. Bei einem selbstsignierten IPFire-Zertifikat ist eine vertrauenswürdige Kopie des öffentlichen Zertifikats als CA-Datei verwenden. Der private Schlüssel bleibt auf IPFire. Nur die Dienste, die ihn benötigen, sollen Lesezugriff erhalten. Nach einem Austausch des Zertifikats oder Schlüssels ist der Daemon neu starten.

Für einen lokalen Test im Projektverzeichnis auf IPFire den Daemon mit expliziten Loopback-Einstellungen starten.

```sh
IPFIRE_API_HOST=127.0.0.1 IPFIRE_API_ALLOWED_NETWORKS=127.0.0.0/8 perl bin/ipfire-api-daemon.pl
```

In einer zweiten Shell auf derselben IPFire-Installation mit dem Listener verbinden.

```sh
openssl s_client -connect 127.0.0.1:8444 \
  -servername ipfire.local -verify_hostname ipfire.local \
  -CAfile /etc/httpd/server.crt -verify_return_error </dev/null
```

`ipfire.local` durch den Namen aus dem eigenen IPFire-Zertifikat ersetzen. Der Daemon lässt bis zu fünf Sekunden für den TLS-Handshake und weitere fünf Sekunden für das WebSocket-Upgrade zu. Zum Anhalten `Ctrl+C` drücken oder `SIGTERM` an den Daemon-Prozess senden. Der Daemon schließt Listener und Client-Verbindungen, gibt `IPFire API v2 stopped` aus und beendet sich erfolgreich. Wurde das Serverzertifikat von einer CA ausgestellt, deren Zertifikat für `-CAfile` verwenden.

Die API-v2-Dienstprotokolle enthalten Start- und Stoppereignisse, Zeitüberschreitungen und allgemeine Fehlermeldungen. Bearer-Tokens, Token-Hashes und rohe Client-Anfragen werden ausgelassen.

Zur Prüfung des Handshake-Timeouts in der zweiten Shell auf IPFire eine TCP-Verbindung ohne TLS öffnen.

```sh
time timeout 8 bash -c 'exec 3<>/dev/tcp/127.0.0.1/8444; cat <&3'
```

Die Verbindung sollte nach etwa fünf Sekunden geschlossen werden. Der Daemon sollte `TLS handshake failed: timed out` protokollieren. Unmittelbar danach den [API-Kurztest](#api-auf-ipfire-testen) ausführen, um sicherzustellen, dass der Daemon einen weiteren Client bedient.

Für den Test des WebSocket-Upgrades in der zweiten Shell den folgenden Befehl ausführen.

```sh
key=$(openssl rand -base64 16)
read -rs -p 'Client token: ' token
printf '\n'
printf 'GET / HTTP/1.1\r\nHost: 127.0.0.1:8444\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: %s\r\nAuthorization: Bearer %s\r\n\r\n' "$key" "$token" |
  openssl s_client -quiet -connect 127.0.0.1:8444 \
    -CAfile /etc/httpd/server.crt -verify_return_error
unset token
```

Erwartet werden `HTTP/1.1 101 Switching Protocols` und ein `Sec-WebSocket-Accept`-Header. Nach dem Upgrade bleibt die Verbindung offen. Der Daemon wartet bis zu 30 Sekunden auf jeden Frame. Für das Senden eines Antwortframes sind bis zu fünf Sekunden vorgesehen. Bei einer Zeitüberschreitung schließt der Daemon die Verbindung. Die geltenden Limits stehen unter [Verbindungs- und Anfragelimits](#verbindungs--und-anfragelimits). Eine Nachricht darf einschließlich ihrer Fragmente maximal 64 KiB groß sein. Auf Ping folgt Pong. Close beendet die Verbindung.

### JSON-Anfrage senden

Pro WebSocket-Textnachricht ein JSON-Objekt senden. Jede Anfrage enthält eine Zeichenkette `id` mit 1 bis 128 Zeichen sowie eine Zeichenkette `method`. Die erste Methode `system.ping` nimmt keine Parameter entgegen. Das Feld `params` kann entfallen oder ein leeres Objekt enthalten.

```json
{"id":"ping-1","method":"system.ping"}
```

Die Antwort enthält dieselbe ID und ein `result`- oder `error`-Objekt, wie im folgenden Beispiel.

```json
{"id":"ping-1","result":{"pong":true}}
```

Fehler enthalten `code` und `message`. Hat die Anfrage keine gültige ID, lautet die Antwort-ID `null`. Aktuell sind die Fehlercodes `invalid_json`, `invalid_request`, `method_not_found`, `invalid_params`, `access_denied`, `rate_limited` und `internal_error` vorgesehen. Schlägt eine Methode intern fehl, enthält die Antwort weiterhin die Anfrage-ID. Der Client kann dieselbe Verbindung weiterverwenden.

`{"id":"info-1","method":"system.info"}` liefert Systeminformationen. Die Methode erfordert die Rolle `monitoring` und nimmt keine Parameter entgegen.

| Felder | Werte |
| --- | --- |
| `hostname`, `ipfire_release`, `uptime_seconds`, `kernel_version` | Hostname, IPFire-Version, ganze Sekunden seit dem Start und laufender Kernel |
| `architecture`, `cpu_model`, `cpu_count`, `model`, `vendor`, `virtual` | Hardwaredaten aus Fireinfo. Für die Architektur dient der Kernel als Ersatzquelle. |
| `cpu.total`, `cpu.idle` | Kumulative CPU-Zähler aus `/proc/stat`. Der Leerlaufzähler enthält die I/O-Wartezeit; beide bisherigen Definitionen bleiben unverändert. |
| `cpu.user`, `cpu.nice`, `cpu.system`, `cpu.idle_raw`, `cpu.iowait`, `cpu.irq`, `cpu.softirq`, `cpu.steal`, `cpu.guest`, `cpu.guest_nice` | Einzelne kumulative CPU-Zeitzähler aus `/proc/stat`. Gastzeit ist bereits in User/Nice enthalten und darf nicht erneut addiert werden. `idle_raw` enthält keine I/O-Wartezeit. Prozentwerte aus Differenzen zwischen Messungen berechnen. |
| `cpu_frequency_mhz` | Aktuelle Frequenz in MHz pro logischer CPU-ID. Bevorzugt Hardwarewert `cpuinfo_cur_freq`, sonst `scaling_cur_freq` (aktueller cpufreq-Policy-Wert), alternativ `/proc/cpuinfo`. Fehlende oder offline befindliche CPU-Messwerte sind `null`; ohne erkennbare CPU ist das gesamte Objekt `null`. |
| `load_average.1m`, `load_average.5m`, `load_average.15m` | Numerischer Linux Load Average aus `/proc/loadavg`, keine Prozentwerte oder kumulativen CPU-Zähler |
| `memory.total`, `memory.available`, `memory.free`, `memory.buffers`, `memory.cached`, `memory.shared` | Byte-Werte aus `/proc/meminfo`; `shared` entspricht `Shmem` |
| `memory.used`, `memory.use_percent` | `MemTotal - MemAvailable` in Bytes und Prozent des Gesamtspeichers, auf zwei Dezimalstellen gerundet. Fehlende oder widersprüchliche Eingaben ergeben `null`. |
| `memory.swap_total`, `memory.swap_free`, `memory.swap_used` | Swap in Bytes aus `/proc/meminfo`; belegt = Gesamt minus frei (Null bei deaktiviertem Swap; `null` bei fehlenden oder widersprüchlichen Ausgangswerten) |
| `disk.root` | `total`, `used` und `available` in Bytes sowie `use_percent` |
| `disk.sda` | Abgeschlossene Lese- und Schreibvorgänge, gelesene und geschriebene Sektoren, laufende I/O-Vorgänge und I/O-Zeit in Millisekunden aus `/proc/diskstats` |
| `disk.filesystems` | Lokale Dateisystembelegung pro Mountpoint: `source`, `filesystem_type`, `total`, `used`, `available` (Bytes), `use_percent` sowie `inodes` mit den entsprechenden Anzahlen und Prozentwert. |
| `disk.devices` | Zähler pro Blockgerät und Partition aus `/proc/diskstats`, nach tatsächlichem Kernelnamen. Dieselben Felder wie `disk.sda`; Sektoren zählen je 512 Bytes, I/O-Zeit in Millisekunden. |
| `smart` | Letzter SMART-Gesundheitsstatus und verfügbare Messwerte für `/dev/sda` mit `sampled_at` in Unix-Sekunden |
| `smart_devices` | Ganze Laufwerke nach Kernelname, letzte gültige SMART-Messwerte, `power_state` (active/standby/unknown) sowie `power_state_sampled_at` (Unix-Sekunden). |
| `disk.raid` | Linux-MD-Verbünde: Name, Level, Zustand, Anzahl konfigurierter und fehlender Laufwerke, Synchronisationsaktion und -fortschritt soweit verfügbar. |
| `sensors` | Optionale Hardware-Sensorwerte in der Struktur von `sensors -j` |

Fehlende Messwerte erscheinen als `null`. Bei einem System ohne `sda` gilt das für `disk.sda`. Die Werte zum Root-Dateisystem können bis zu fünf Sekunden lang für mehrere Verbindungen wiederverwendet werden.

Dateisystemdaten werden alle 30 Sekunden im Hintergrund erfasst; die normale lokale GNU-`df`-Liste lässt Duplikate und Pseudodateisysteme aus und schließt Netzlaufwerke aus. Nicht verfügbare Daten und nicht unterstützte Inode-Werte sind `null`. Die bisherigen Felder `disk.root` und `disk.sda` bleiben unverändert. Geräte- und Partitionszähler überlappen sich und dürfen nicht pauschal summiert werden.

SMART wird beim Start im Hintergrund und danach höchstens einmal pro Stunde je
Laufwerk erfasst. Die Geräteübersicht stammt aus `/sys/block`; Partitionen,
optische Laufwerke, RAM-/Loop-Geräte und MD-Verbünde sind keine SMART-Ziele.
Direkte ATA-/SATA-Geräte werden nacheinander mit explizitem Gerätetyp und
`smartctl -n standby,3,5` geprüft. Ohne automatische Geräteerkennung werden
SMART-Lesezugriffe bei Standby, Schlaf oder nicht unterstützter Zustandsprüfung
übersprungen. Andere Transportarten (darunter NVMe und USB-Bridges) melden
`unknown`, ohne sie abzufragen, da dort keine aufweckfreie Zustandsprüfung
gesichert ist. Bei Standby oder Fehler bleiben die letzten gültigen SMART-Werte
und deren `sampled_at` erhalten. Der separate Zeitpunkt
`power_state_sampled_at` kennzeichnet die letzte Zustandsbeobachtung.
`active` umfasst auch ATA-Idle (drehend) und bezeichnet eine erfolgreiche
SMART-Messung, `standby` auch Sleep. Das alte Feld `smart` bleibt die letzte
gültige Messung für `/dev/sda` (oder `null`). Die Messwerte enthalten soweit
verfügbar Temperatur, Betriebsstunden, Einschaltzyklen und SMART-Fehleranzahl.

Die MD-Übersicht liest ausschließlich die Kernelattribute unter
`/sys/block/*/md`, ohne Laufwerke zu öffnen oder mdadm aufzurufen. Eine leere
Liste bedeutet, dass es keine MD-Verbünde gibt; `null` steht für eine nicht
verfügbare Übersicht. `degraded` zählt fehlende Laufwerke und ist kein Boolean.
Beim Wiederaufbau beziehungsweise bei einer Synchronisierung erscheinen
abgeschlossene und gesamte Sektoren sowie `sync_percent`, sofern verfügbar;
im Ruhezustand wird kein aktueller Fortschritt gemeldet.

Der Daemon verwendet das Ergebnis von `sensors -j` bis zu einer Minute lang für alle Clients. Fehlt das Programm oder liefert es keine verwertbaren Messwerte, fehlt auch das Feld `sensors` in der Antwort.

`{"id":"traffic-1","method":"red.traffic"}` liefert die kumulierten Zähler für empfangene und gesendete Bytes auf RED. Die Methode erfordert die Rolle `monitoring` und nimmt keine Parameter entgegen. Sie ermittelt die Schnittstelle über `/var/ipfire/red/iface` und liest dieselben Linux-Zähler wie `api.cgi`.

```json
{"id":"traffic-1","result":{"rx_bytes":1048576,"tx_bytes":262144}}
```

Ist die Schnittstelle oder einer der Zähler nicht verfügbar, sind beide Werte `null`. Clients können aus aufeinanderfolgenden Messungen die Datenrate berechnen. Sinkt ein Zähler, sollten sie das betroffene Messintervall für die Berechnung überspringen.

`{"id":"net-1","method":"network.interfaces"}` liefert die konfigurierten Zonen RED, GREEN, ORANGE und BLUE und ihre zugeordneten Schnittstellen. Die Zonenangaben stammen aus Fireinfo. Fehlen sie dort, dienen die Ethernet-Gerätezuordnungen als Ersatz. Unter `interfaces` steht je Zone der Gerätename `device` mit `rx_bytes`, `tx_bytes` und folgenden Angaben, soweit verfügbar.

| Felder | Werte |
| --- | --- |
| `ipv4_addresses` | Aktuelle IPv4-Adressen als `address` und `prefix_length` je konfigurierter Schnittstelle; leere Liste ohne IPv4-Adresse, `null` wenn nicht verfügbar. Hintergrundmessung alle 30 Sekunden. |
| `mac_address`, `mtu`, `operstate` | MAC-Adresse, MTU in Bytes und Linux-Betriebszustand |
| `speed_mbps`, `duplex`, `link_detected` | Aktuelle Link-Geschwindigkeit, Duplexmodus und Trägersignal aus sysfs |
| `vendor_id`, `device_id`, `bus_info` | Hardwarekennungen und Busadresse |
| `driver`, `driver_version`, `firmware_version` | Treiber und Firmware |
| `supported_link_modes`, `advertised_link_modes`, `link_partner_advertised_link_modes`, `max_supported_speed_mbps` | Unterstützte und angebotene Link-Modi sowie maximale unterstützte Geschwindigkeit |
| `supports_auto_negotiation`, `auto_negotiation` | Unterstützung und Einstellung der automatischen Aushandlung |

Fehlende Schnittstellen und nicht verfügbare Werte erscheinen als `null`. Optionale Hardwareangaben aus `ethtool` können bis zu einer Minute lang für mehrere Verbindungen wiederverwendet werden. Die Methode erfordert die Rolle `monitoring` und nimmt keine Parameter entgegen.

`{"id":"traffic-all","method":"network.traffic"}` liefert unter `interfaces` den Gerätenamen und die kumulierten Byte-Zähler `rx_bytes` und `tx_bytes` pro Zone. RED verwendet wie `red.traffic` die aktive WAN-Schnittstelle aus `/var/ipfire/red/iface`. GREEN, ORANGE und BLUE verwenden ihre Ethernet-Gerätezuordnungen. Fehlende Schnittstellen und Zähler erscheinen als `null`. Die Methode erfordert die Rolle `monitoring` und nimmt keine Parameter entgegen.

`{"id":"leases-1","method":"dhcp.leases"}` liest je IPv4-Adresse den letzten vollständigen Lease-Datensatz aus `/var/state/dhcp/dhcpd.leases`. Das Array `leases` enthält aktive, abgelaufene und unbefristete Leases mit IP, MAC, Hostname, verfügbaren Zeitstempeln, Bindungsstatus und dem Originaldatensatz in `lease_lines`. Das Feld enthält die ursprünglichen Zeilen als Array ohne Zeilenendzeichen. `uid_hex` enthält die DHCP-Client-ID als kleingeschriebene Hex-Bytes mit Doppelpunkten oder `null`, wenn keine ID ausgelesen werden kann. Für `hostname` hat `client-hostname` Vorrang vor `ClientHostName`. `status` und `expired` beschreiben den Ablauf. `binding_state` ist der vom DHCP-Server erfasste Status. Der Client entscheidet, was er anzeigt. Eine nicht lesbare Datei ergibt `"leases":null`. Eine lesbare Datei ohne Leases ergibt `"leases":[]`. Die Methode erfordert die Rolle `monitoring` und nimmt keine Parameter entgegen.

Die parameterlosen Methoden `services.status` und `addons.status` erfordern die Rolle `monitoring`. Die gleichnamigen Abos liefern eine erste Momentaufnahme und anschließend Änderungen.

`services.status` liefert die v1-Systemdienste in `services` mit `true` (läuft) oder `false` (läuft nicht). Die separate Map `rss_bytes` verwendet dieselben Dienstnamen und summiert `VmRSS` der zugeordneten laufenden Prozesse in Bytes. Gestoppte Dienste liefern 0, nicht oder unvollständig ermittelbare Messwerte `null`. Die Summe ist RSS, nicht der eindeutige physische Speicher. `addons.status` liefert installierte Pakfire-Add-ons in `addons` nach Paketname. Jeder Eintrag enthält `version`, `release`, `running` und die Einzelzustände in `services`. Die Maps `rss_bytes` und `autostart` je Add-on verwenden dieselben Dienstnamen. RSS wird wie in der WebUI von Core 207 anhand expliziter Prozess-IDs aus dem lesenden Befehl `addonctrl status` berechnet; bei einem laufenden Dienst ohne PID-Angabe bleibt die Messung `null`. Der lesende Befehl `addonctrl boot-status` liefert unabhängig vom Laufzustand den Autostart (`true`/`false`/`null`). Ein Add-on gilt als laufend, wenn mindestens einer seiner Dienste läuft. Pakete ohne Dienste bekommen `running: null`. Nicht ermittelbare Zustände sind `null`. Der Daemon erfasst die Add-ons etwa einmal pro Minute im Hintergrund. Bis zur ersten Messung oder bei fehlender Paketdatenbank ist `addons` gleich `null`.

Die parameterlose Methode `updates.status` erfordert die Rolle `monitoring`.
Das gleichnamige Abo liefert eine erste Momentaufnahme und danach Änderungen.

`pakfire_version` enthält die Pakfire-Version samt Architektur. `core` enthält die IPFire-Version sowie den installierten und verfügbaren Core-Release. `core_update` zeigt an, ob ein Core-Update vorliegt. `package_updates` zählt installierte Pakete mit neuerem Release. `available` listet die verfügbaren Updates mit Versionen und Release-Nummern auf. Eine leere Liste bedeutet, dass keine Updates vorliegen. Sind die Daten dafür unvollständig, ist `available` gleich `null`. Die Angaben zu Core und Paketen bleiben unabhängig voneinander verfügbar, soweit die jeweilige Quelle lesbar ist.

`operation.status` meldet anhand der Pakfire-Sperrdatei `idle`, `running` oder `unknown`. Bei `running` enthält `started_at` den Zeitstempel der Sperrdatei. Pakfire kann dabei auch nur die Paketlisten aktualisieren. `reboot_required` folgt der IPFire-Markierungsdatei. Die API liest die vorhandenen lokalen Daten. Eine Abfrage löst keine Aktualisierung der Paketlisten aus.

Die parameterlosen Methoden `network.dns` und `network.hosts` erfordern die Rolle `monitoring`. Die gleichnamigen Abos liefern eine erste Momentaufnahme und danach Änderungen.

`network.dns` liefert in `settings` das DNS-Protokoll, die Einstellung für Provider-DNS und beide Safe-Search-Einstellungen. `configured_servers` enthält manuelle und bekannte Provider-Resolver einschließlich deaktivierter Einträge. `enabled_servers` enthält die aktivierten Resolver. Manuelle Einträge können einen TLS-Hostnamen und einen Kommentar enthalten. Die Listen geben die Konfiguration wieder.

`network.hosts` liefert in `hosts` auch deaktivierte statische Hosts. Jeder Eintrag enthält IP-Adresse, Hostname, vollständigen Namen, optional die Domain sowie die Einstellungen für Aktivierung und PTR-Eintrag. Eine nicht lesbare Datei ergibt `"hosts":null`. Eine lesbare Datei ohne Einträge ergibt `"hosts":[]`.

`addons.status` liefert die USV-Daten des optionalen IPFire-Add-ons `apcupsd` unter `addons.apcupsd.ups`. Dazu gehören Status, Ladestand, geschätzte Restlaufzeit, Last, Modell und Name. Im Java-Client erscheinen die Werte unter **Add-ons**.

Die folgenden Methoden erfordern die Rolle `monitoring` und nehmen keine Parameter entgegen. Die gleichnamigen Abos liefern eine erste Momentaufnahme und danach Änderungen.

| Methode | Ergebnis |
| --- | --- |
| `network.vlans` | `vlans` enthält die VLANs der IPFire-Zonenkonfiguration mit VLAN-ID, übergeordnetem Gerät, Zonenschnittstelle und MAC-Adressen. |
| `network.neighbors` | `neighbors` enthält IPv4-Adressen, Schnittstellen, MAC-Adressen und Zustände aus der Nachbartabelle des Kernels. |
| `network.routes` | `routes` und `ipsec_routes` enthalten die IPv4-Hauptroutingtabelle und die IPsec-Tabelle 220. Fehlt die IPsec-Tabelle, ist das Array leer. Jede Route enthält `flags` aus der JSON-Ausgabe von iproute2 (z. B. `linkdown`, `onlink`); `[]` bedeutet keine gemeldeten Flags, `null` keine verfügbare Flag-Liste. Next-Hop-Flags bei Multipath bleiben erhalten. |
| `certificates.status` | `apache` beschreibt das auf Port 444 tatsächlich ausgelieferte WebGUI-Zertifikat. `openvpn.clients` enthält Status und Ablaufdatum der OpenVPN-Clientzertifikate. |
| `backups.list` | `system`, `addons` und `isos` enthalten Dateinamen, Größe in Bytes und Änderungszeit. `addons_available` listet Add-ons mit Backup-Unterstützung. |

Der Daemon erfasst Kerneltabellen und Zertifikate alle 30 Sekunden im Hintergrund. Bis zur ersten Messung können Werte `null` oder `unavailable` sein. Im Java-Client erscheinen die Netzwerkdaten unter **Netzwerk**, die übrigen beiden unter **Zertifikate, Backups**.

Die lesende Methode `network.conntrack` (Berechtigung `monitoring.read`) und
das gleichnamige Ereignis liefern `count` und `limit` aus den Kernel-Zählern
`nf_conntrack_count` und `nf_conntrack_max`. Beide Werte sind Anzahlen von
Einträgen, keine Byte-Angaben. Fehlende oder ungültige Werte sind einzeln
`null`; 0 ist gültig. Das Ereignis liefert den ersten Datensatz und danach
etwa alle fünf Sekunden eine Aktualisierung unter dem Java-Filter **Netzwerk**.
Zusätzlich enthält `breakdown` alle 30 Sekunden einen unabhängigen, im
Hintergrund aggregierten Datenbestand aus IPFires WebUI-Hilfsprogramm
`/usr/local/bin/getconntracktable`: `sampled_at` (Unix-Sekunden), `total`
(gelesene Einträge), `by_protocol`, `by_family`, `tcp_states` und
`reply_status` (`reply_seen` oder `unreplied`). Nicht aufgeführte Kategorien
einer gültigen Messung haben null Einträge (0); unbekannte Protokollnummern
werden als `protocol_N` und fehlende TCP-Zustände als `unknown` gezählt.
Die Summe der Protokolle entspricht `breakdown.total`, nicht unbedingt dem
separat erfassten Live-Zähler `count`. Bei fehlender Quelle, Fehler,
Zeitlimit (3 s), mehr als 262144 Einträgen oder Alter >90 s ist
`breakdown` gleich `null`. Eine erfolgreich gelesene leere Tabelle ergibt
`total: 0` und leere Zählobjekte. Einzelne Verbindungen, Adressen oder
Ports werden nicht ausgegeben.

### Monitoring-Ereignisse abonnieren

Ein authentifizierter Monitoring-Client kann Ereignisse auf seiner WebSocket-Verbindung abonnieren.

```json
{"id":"watch-1","method":"events.subscribe","params":{"event":"system.info"}}
```

Die Antwort lautet `{"id":"watch-1","result":{"event":"system.info","subscribed":true}}`. Direkt danach sendet der Daemon die ersten Systemdaten und anschließend etwa einmal pro Minute eine Aktualisierung. Ein direkter Aufruf von `system.info` liefert die Systemdaten auf Anfrage. Eine Benachrichtigung enthält den Ereignisnamen und die Daten. Sie hat keine Anfrage-ID. Das Beispiel zeigt einen Ausschnitt.

```json
{"event":"system.info","data":{"hostname":"ipfire","ipfire_release":"IPFire","uptime_seconds":3600}}
```

Zur Überwachung der RED-Schnittstelle das Ereignis `red.status` abonnieren.

```json
{"id":"watch-red","method":"events.subscribe","params":{"event":"red.status"}}
```

Der Daemon sendet nach der Abo-Bestätigung eine Momentaufnahme und prüft danach etwa alle fünf Sekunden auf Änderungen an Status, Verbindungsbeginn, Profil, WAN-IPv4-Adresse, Hostname, aktive WAN-Schnittstelle, Gateway oder aktivierten DynDNS-Namen. Mit `{"id":"red-now","method":"red.status"}` kann ein Client mit der Rolle `monitoring` jederzeit eine aktuelle Momentaufnahme abrufen.

```json
{"event":"red.status","data":{"status":"connected","connected_since":1795383000,"duration":3661,"duration_text":"1h 1m 1s","profile":"VDSL 100","external_ip":"192.0.2.42","external_hostname":"gateway.example.test","wan_device":"ppp0","gateway_ip":"192.0.2.1","dyndns_names":["host.example.test"]}}
```

`dyndns_names` enthält die aktivierten, normalisierten und sortierten DynDNS-Namen aus IPFire (auch bei getrenntem RED). `[]` bedeutet keine aktivierten Namen, `null` bedeutet Konfiguration nicht lesbar. Keine Zugangsdaten, keine DNS-Abfrage, keine Aussage zum Synchronisationsstatus. Änderungen lösen ein neues RED-Ereignis aus.


Der Status lautet `connected`, solange die IPFire-Markierungsdatei `red/active` existiert. Bei `red/keepconnected` und laufendem `pppd` ohne aktive Verbindung lautet er `connecting`. Die weiteren Zustände lauten `disconnected` und `unknown`. `connected_since` enthält die Änderungszeit der Markierungsdatei in Unix-Sekunden. `duration` gibt die Verbindungsdauer zum Zeitpunkt der Abfrage in Sekunden an. Die laufende Zeit allein löst kein neues Ereignis aus. `profile` stammt aus den PPP-Einstellungen. `external_ip` ist die IPv4-Adresse der RED-Verbindung, die auch hinter NAT liegen kann. Der Daemon löst `external_hostname` im Hintergrund auf. Solange kein Name vorliegt, ist der Wert `null`. `wan_device` benennt die aktive RED-Schnittstelle aus
`red/iface` (bei PPPoE gegebenenfalls verschieden vom physischen RED-Port).
`gateway_ip` liefert den nächsten Hop der benutzbaren IPv4-Standardroute
mit niedrigster Metrik für diese Schnittstelle aus `/proc/net/route`.
Bei einer direkten PPP-Standardroute wird der gültige aktuelle Peer
aus `red/remote-ipaddress` verwendet. Bei getrennter Verbindung sind beide
Felder `null`; ein fehlendes oder mehrdeutiges Gateway ebenfalls.

Das Ereignis `red.traffic` liefert die Byte-Zähler nach der Abo-Bestätigung und danach etwa alle fünf Sekunden, auch bei unveränderten Werten.

```json
{"id":"watch-traffic","method":"events.subscribe","params":{"event":"red.traffic"}}
{"event":"red.traffic","data":{"rx_bytes":1048576,"tx_bytes":262144}}
```

Das Ereignis `network.interfaces` liefert nach der Abo-Bestätigung einen ersten Datensatz und danach etwa einmal pro Minute eine Aktualisierung. Die Daten entsprechen der Methodenantwort.

Das Ereignis `network.traffic` liefert einen ersten Datensatz und danach etwa alle fünf Sekunden eine Aktualisierung. Der Java-Filter **Verkehr** zeigt dieses Ereignis und `red.traffic` an.

`network.traffic_volume` liest eine kompakte vnStat-JSON-Zusammenfassung (Schema 2) alle 30 Sekunden im Diagnose-Hintergrundprozess. Einträge je Schnittstelle enthalten `day`, `month`, `total` mit `rx_bytes`, `tx_bytes`, `total_bytes` sowie für Perioden `period`, `period_start` (Unix-Sekunden). `updated_at` ist der vnStat-Datenbankzeitpunkt; `sampled_at` die API-Abfragezeit. `age_seconds`, `stale` (>600 s oder unbekannt) und `calendar_basis` (local/utc) kennzeichnen die Aktualität/Kalenderbasis. Fehlende aktuelle Perioden sind null; kein aktueller Datenbankzugriff ergibt `interfaces: null`. Der Java-Filter Verkehr umfasst das etwa minütlich geprüfte Ereignis. Abweichende vnStat-Monatsrotation wird durch den Originalperiodenbeginn sichtbar; die API ersetzt fehlende aktuelle Kalenderlabels nicht durch alte Werte. Kein eigener Zähler, keine Summierung über überlappende Schnittstellen.

Das Ereignis `dhcp.leases` liefert einen ersten Datensatz und danach etwa einmal pro Minute eine Aktualisierung. Der Java-Client hat dafür den Filter **DHCP** und verarbeitet Nachrichten bis 1.048.576 Zeichen.

`events.unsubscribe` mit denselben `params` aufrufen, um Benachrichtigungen abzubestellen. Jedes Ereignis lässt sich unabhängig abonnieren und abbestellen. Mit `{"event":"*"}` als `params` lassen sich alle vom Server angebotenen Monitoring-Ereignisse abonnieren oder abbestellen. Jede Benachrichtigung behält ihren Ereignisnamen. Beide Anfragen lassen sich gefahrlos wiederholen. Jedes Abo gehört zur jeweiligen Verbindung. Nach einer Wiederverbindung muss der Client es erneut anlegen. Vor jeder eingeplanten Benachrichtigung prüft der Daemon den Client-Token.

### Java-Ereignisclient starten

Zum Testen von IPFire API v2 steht ein einfacher grafischer Java-Client bereit. Er verbindet sich über WSS und zeigt die Abo-Antworten sowie die JSON-Benachrichtigungen an. Er verwendet nur die Java-Standardbibliothek. Das [Beispiel-JAR](examples/java/ipfire-events.jar) herunterladen und mit Java 11 oder neuer über `java -jar ipfire-events.jar` starten. Wer den Client aus dem Quellcode bauen möchte, benötigt ein JDK.

```sh
cd examples/java
javac -encoding UTF-8 --release 11 -d build/classes IPFireEvents.java IPFireEventsWindow.java
jar --create --file build/ipfire-events.jar --main-class IPFireEvents -C build/classes .
```

Den grafischen Client aus einer Desktop-Sitzung starten.

```sh
java -jar build/ipfire-events.jar
```

Die WebSocket-URL eingeben, etwa `wss://ipfire.local:8444/`, und den Token in das verdeckte Eingabefeld einfügen. Verwendet IPFire ein selbstsigniertes Zertifikat, im Zertifikatsfeld eine vertrauenswürdige Kopie des öffentlichen Zertifikats auswählen. Der Zertifikatsdialog zeigt standardmäßig PEM-Dateien an. Über **Alle Dateien** lassen sich Zertifikate mit anderer Dateiendung auswählen.

Der grafische Client und der Kommandozeilenmodus abonnieren alle Monitoring-Ereignisse, auch wenn der Server ein neues Ereignis hinzufügt. **Alle verfügbaren** zeigt jede eingehende Nachricht. Die einzelnen Ereignisfilter lassen sich per Checkbox kombinieren. **Alle verfügbaren** hebt die Einzelauswahl auf. Die Filter lassen sich während der Verbindung wechseln; das Sammelabo bleibt aktiv. Das Sammelabo erfordert einen aktualisierten API-v2-Daemon.

Bricht eine zuvor erfolgreich aufgebaute Verbindung ab, versucht der grafische Client die Wiederverbindung mit zunehmender Wartezeit von bis zu 30 Sekunden und stellt das Sammelabo wieder her. **Trennen** bricht die Wiederverbindungsversuche ab. Wird der Token abgelehnt oder schlägt die Zertifikatsprüfung fehl, hält der Client an, damit sich die Einstellungen korrigieren lassen.

Wird beim Start des JARs eine URL übergeben, läuft der Client im Kommandozeilenmodus.

```sh
java -jar build/ipfire-events.jar wss://ipfire.local:8444/ ipfire-public.pem
```

Bei einem selbstsignierten IPFire-Zertifikat eine vertrauenswürdige Kopie des öffentlichen Serverzertifikats verwenden. Bei einem von einer CA ausgestellten Zertifikat das Zertifikat der ausstellenden CA im PEM-Format übergeben. Ohne zweites Argument verwendet Java seinen Standard-Truststore. Java prüft den Servernamen in beiden Fällen. Den Client-Token bei der Eingabeaufforderung eingeben. Im nicht interaktiven Betrieb kann der Token auch über die Standardeingabe übergeben werden. Den Client mit Strg+C beenden.

### API auf IPFire testen

In der ersten SSH-Sitzung den Daemon wie oben beschrieben mit den Loopback-Testeinstellungen starten. In einer zweiten Bash-Sitzung auf IPFire im Projektverzeichnis den folgenden Befehl ausführen und einen gültigen Client-Token eingeben.

```sh
read -rs -p 'Client token: ' token
printf '\n'
printf '%s\n' "$token" | perl -Ilib t/ipfire-smoke.pl ipfire.local
unset token
```

`ipfire.local` durch den Namen aus dem eigenen IPFire-Zertifikat ersetzen. Zum Testen des laufenden Dienstes auf GREEN die IP-Adresse seines Listeners als zweites Argument übergeben, etwa `perl -Ilib t/ipfire-smoke.pl ipfire.local 192.168.0.254`. Wurde das Zertifikat von einer CA ausgestellt, als drittes Argument den Pfad zu deren Zertifikat übergeben. Erwartet werden die geprüfte TLS-Version, `Upgrade OK`, `Pong OK`, `system.ping OK`, die Systeminformationen als JSON, `system.info OK` und `Close OK`.

Den Test für gleichzeitige Verbindungen auf IPFire aus dem Projektverzeichnis mit `perl -Ilib t/server-concurrency.t` starten. Er startet einen eigenen Daemon auf einem freien Loopback-Port und verwendet ein temporäres, mit OpenSSL erzeugtes Zertifikat. Er prüft, ob andere Clients weiterhin eine Antwort erhalten, während ein TLS-Handshake oder ein WebSocket-Frame unvollständig bleibt. Zudem prüft er das Beenden mit `SIGTERM` und die erneute Verwendung des Listener-Ports, weist fehlende und ungültige Tokens ab und prüft den Widerruf im laufenden Betrieb. Zwei konfigurierte Zonen-Listener müssen denselben Port mit getrennten Quellnetzen verwenden können. Der Test prüft außerdem TLS-Versionen, Zertifikatsvertrauen und Hostnamenprüfung sowie, dass keine Zugangsdaten im Daemon-Protokoll auftauchen.

Die vollständige Testsuite auf Entwicklungssystemen mit `prove -l t` ausführen.

| Umgebungsvariable | Standardwert |
|---|---|
| `IPFIRE_API_HOST` | `127.0.0.1` |
| `IPFIRE_API_ALLOWED_NETWORKS` | `127.0.0.0/8` für Loopback-Listener |
| `IPFIRE_API_PORT` | `8444` |
| `IPFIRE_API_CERT_FILE` | `/etc/httpd/server.crt` |
| `IPFIRE_API_KEY_FILE` | `/etc/httpd/server.key` |
| `IPFIRE_API_CLIENT_DIR` | `/var/ipfire/api-v2-clients` |
| `IPFIRE_API_NETWORK_SETTINGS_FILE` | `/var/ipfire/api-v2-network.json` |
| `IPFIRE_API_ADMIN_SOCKET` | `/run/ipfire-api-v2-admin/control.sock` |

## Entwicklungsplan

### Phase 1 – Projektgrundlagen

- [x] GitHub-Repository erstellen.
- [x] Branch `develop` anlegen.
- [x] Erste Architektur festlegen.
- [x] Projektverzeichnisse anlegen.
- [x] Perl- und TLS-Abhängigkeiten auf IPFire Core 205 prüfen.
- [x] Eine erste Version von `Config.pm` erstellen.
- [x] Grundgerüst von `Server.pm` erstellen.
- [x] `ipfire-api-daemon.pl` implementieren.
- [x] Perl-Syntax und das Laden der Module prüfen.
- [x] Verwendbare Pfade zum TLS-Zertifikat und zum privaten Schlüssel bestätigen.
- [x] Konfigurierbare Adresse und konfigurierbaren Port für den Listener einbauen.

### Phase 2 – TLS-Server

- [x] TLS-Listener implementieren.
- [x] Eingehende Client-Verbindungen annehmen.
- [x] Verbindungszeitlimits und Fehlerbehandlung implementieren.
- [x] Auf IPFire Core Update 205 prüfen, dass ein TLS-Handshake abläuft und der nächste Client erfolgreich bedient wird.
- [x] Nicht blockierende TLS-Operationen mit `IO::Select` verwenden.
- [x] Mehrere gleichzeitige Clients unterstützen und über TLS auf Linux-Loopback prüfen.
- [x] Mehrere gleichzeitige Clients auf IPFire Core Update 205 prüfen.
- [x] Geordneten Start und geordnetes Beenden implementieren.
- [x] Start, Beenden mit `SIGTERM`, Trennen der Clients und Wiederverwendung des Ports auf IPFire Core Update 205 prüfen.
- [x] Einen TLS-1.3-Handshake über Loopback auf IPFire prüfen.

### Phase 3 – WebSocket-Protokoll

- [x] HTTP-Handshake für das WebSocket-Upgrade implementieren.
- [x] Header `Sec-WebSocket-Key` validieren.
- [x] Antwortheader `Sec-WebSocket-Accept` erzeugen.
- [x] HTTP-Upgrade über TLS auf IPFire prüfen.
- [x] Client-Frames auswerten und Steuerframes des Servers kodieren.
- [x] Maskierung durch den Client und fragmentierte Nachrichten unterstützen.
- [x] Ping-/Pong-Frames implementieren.
- [x] Close-Frames und das Aufräumen von Verbindungen implementieren.
- [x] Nachrichtengrößen begrenzen und das Protokoll validieren.
- [x] Ping/Pong und Close über TLS auf IPFire prüfen.
- [x] WebSocket-Verbindung und beide JSON-Methoden mit `wscat` auf Debian 13 über lokales TLS prüfen.

### Phase 4 – JSON-API-Protokoll

- [x] Einheitliches JSON-Nachrichtenformat festlegen.
- [x] IDs für Anfragen und Antworten implementieren.
- [x] Strukturierte Fehlerantworten implementieren.
- [x] Eine einfache Anfrage `system.ping` ergänzen.
- [x] `system.ping` und die Antwort-ID über TLS auf IPFire prüfen.
- [x] Eine erste lesende Anfrage `system.info` ergänzen.
- [x] `system.info` über TLS auf IPFire Core Update 205 prüfen.
- [x] Anfragen anhand des Methodennamens an die zuständige Funktion weiterleiten.
- [x] Automatisierte Protokolltests ergänzen.

### Phase 5 – Authentifizierung und Sicherheit

- [x] Für jeden Client einen eigenen Bearer-Token verlangen.
- [x] Eine Monitoring-Rolle mit Lesezugriff definieren und bei jeder Anfrage ihre Berechtigungen prüfen.
- [x] Lokale Befehle zum Anlegen, Auflisten und Widerrufen von Client-Zugängen ergänzen.
- [x] Client-Authentifizierung und Widerruf auf IPFire Core Update 205 prüfen.
- [x] Den Listener auf eine konkrete Adresse beschränken und die Liste erlaubter Client-Netze vor TLS prüfen.
- [x] Auf IPFire Core Update 205 prüfen, dass die Netzliste eine freigegebene Loopback-Adresse zulässt und Verbindungen aus anderen Netzen vor TLS schließt.
- [x] Gleichzeitige Verbindungen begrenzen und API-Anfragen je authentifiziertem Client über alle seine Verbindungen hinweg drosseln.
- [x] Auf IPFire Core Update 205 prüfen, dass Verbindungen mit demselben Token das Anfragelimit teilen, andere Tokens davon unabhängig sind und Anfragen nach Wiederauffüllen des Kontingents wieder erfolgreich sind.
- [x] Eingabevalidierung und Fehlerbehandlung der API v2 prüfen. Fehlerhafte Upgrades, Methodenfehler und die Validierung des Netzwerkformulars testen.
- [x] Auf IPFire Core Update 205 prüfen, dass die Verwaltungsseite die GREEN-Auswahl speichert und die API weiterhin auf der GREEN-Adresse lauscht.
- [x] Die API-v2-Protokollierung prüfen und bestätigen, dass der Daemon keine Tokens oder Token-Hashes protokolliert.
- [x] Mindestens TLS 1.2 verlangen sowie Zertifikatsvertrauen und Hostnamenprüfung testen.
- [x] Auf IPFire Core Update 205 prüfen, dass TLS 1.2 und 1.3 funktionieren, TLS 1.1 abgewiesen wird, der Client nicht vertrauenswürdige Testzertifikate und solche mit unpassendem Namen ablehnt und das Daemon-Protokoll keine Test-Tokens oder deren Hashes enthält.

### Phase 6 – Monitoring und Ereignisse

- [x] Client-Abos für `system.info` implementieren.
- [x] Nachrichtenformate für Ereignisse festlegen.
- [x] Vom Server ausgelöste Benachrichtigungen implementieren.
- [x] Auf IPFire prüfen, dass ein Client `system.info` empfängt und nach dem Abbestellen keine weiteren Ereignisse erhält.
- [x] Prüfen, dass der grafische Java-Client `system.info` über WSS abonniert und regelmäßige Ereignisse von IPFire Core Update 205 anzeigt.
- [x] Benachrichtigungen zum Zustand der RED-Schnittstelle mit Anfangszustand und Änderungserkennung ergänzen.
- [x] Auf IPFire den anfänglichen RED-Status und simulierte Statuswechsel prüfen.
- [x] Abos beim Schließen der zugehörigen WebSocket-Verbindung entfernen.
- [x] Auf IPFire prüfen, dass sich der grafische Java-Client erneut verbindet und die ausgewählten Abos wiederherstellt.
- [x] Den PEM-Dateifilter im Zertifikatsdialog des grafischen Java-Clients prüfen.
- [ ] MQTT als mögliche künftige Schnittstelle für Ereignisse bewerten.

### Phase 7 – IPFire-Integration

#### 7.1 Funktionsumfang der API v2 festlegen

- [x] Die lesenden Funktionen und Verwaltungsoperationen von API v1 (`api.cgi`) und deren nachgewiesene Nutzung erfassen. Siehe [Bestandsaufnahme der API v1](docs/api-v1-inventory.md) (Englisch).
- [x] Alle lesenden Funktionen aus API v1 in den Migrationsumfang von API v2 aufnehmen.
- [ ] Die Reihenfolge der Migration festlegen. Pro Funktion die v2-Methode oder das Ereignis, die erforderliche Berechtigung und den Abnahmetest festhalten.
- [ ] Neue v2-Funktionen separat priorisieren. Den Umfang jeder Veröffentlichung anhand der Anforderungen der Clients und der Rückmeldungen aus der Community festlegen.

#### 7.2 Monitoring von API v1 auf v2 übertragen

- [x] Wiederverwendbare IPFire-Systemschnittstellen und Funktionen ermitteln.
- [x] Die benötigten lesenden v2-Methoden und Ereignisse für Systeminformationen, RED-Verbindungsstatus, Datenverkehr, Netzwerk, DHCP-Leases, Dienste, Add-ons und Update-Status implementieren. Auf den bestehenden Ereignissen `system.info` und `red.status` aufbauen.
- [ ] Die v2-Daten auf IPFire mit API v1 vergleichen und prüfen, ob sie den vereinbarten Monitoring-Umfang und den unabhängig von Clients definierten API-Datenvertrag abdecken.
- [ ] Offene Unterschiede zu v1 klären: SMART-Felder `remaining_lifetime` und `uncorrectable_errors`, Backup-Auftragsstatus sowie Abschlussstatus, Exitcode und Fehlerdetails von Pakfire-Aufträgen. IPv6-Nachbarn und den Bedarf an der ursprünglichen Routenzeile prüfen.

#### 7.3 Benutzer- und Clientverwaltung erweitern

- [x] Basisstatus und Monitoring als einzelne Client-Berechtigungen speichern. Die Rechte bestehender `monitoring`- und `status`-Einträge erhalten.
- [x] Client-Berechtigungen per Checkbox in der WebGUI und über die Kommandozeile verwalten. Tokenwechsel und Widerruf bleiben verfügbar. Benutzer melden sich über die bestehende IPFire-WebGUI an.
- [x] Rechteänderungen, bestehende Einträge, Tokenwechsel und Rechte für Anfragen und Ereignisse lokal testen.
- [x] Die gesamte Testsuite auf titan einschließlich paralleler TLS-WebSocket-Verbindungen ausführen. Alle 282 Tests bestanden.
- [x] Die Checkboxen auf IPFire mit dem Java-Client prüfen. Beide Leserechte einzeln, gemeinsam und ohne Rechte getestet. Ohne Rechte war die Verbindung erfolgreich und `watch-all` lieferte `access_denied`.
- [x] Den Tokenwechsel auf IPFire prüfen.
- [x] Auf IPFire bestätigen, dass das Setzen und Entziehen von Rechten bei bestehender WebSocket-Verbindung wirksam wird.
- [ ] Berechtigungen zusammen mit den jeweiligen API-Methoden ergänzen. Vorgemerkt sind RED verbinden und trennen, Updates installieren, freigegebene Protokolle lesen sowie Proxy-Einstellungen lesen und ändern.

#### 7.4 Freigegebene Verwaltungsoperationen aus API v1 übertragen

- [x] Erste Verwaltungspriorität festgelegt: RED verbinden und trennen (online/offline), unabhängig vom verwendeten Client.
- [ ] Den RED-Steuerungs-Aufruf und seine Antworten sowie eine separate, funktionsbezogene Schreibberechtigung festlegen. Native IPFire-Verbindungssteuerung verwenden, Anfragen validieren und je nach Operation Annahme, laufenden Auftrag, Erfolg oder Fehler melden. `red.status` bleibt maßgeblich für den tatsächlichen Verbindungszustand. Rechteverweigerung, gefahrlose Wiederholung und Trennen/Verbinden auf einem ausdrücklich freigegebenen Testsystem prüfen.
- [ ] Die übrigen v1-Verwaltungsoperationen (Update und Neustart) separat einschließlich Berechtigungen und Sicherheitsanforderungen bewerten.
- [ ] PPP-Profilliste und Profilwechsel, aktive DNS-Resolver-Tests, Backup-Downloads und die Steuerung von Add-on-Diensten bewerten. Für freigegebene Operationen die Berechtigungen festlegen.
- [ ] Nach Einführung des Berechtigungsmodells die im Funktionsumfang freigegebenen Operationen implementieren. Validierung, Rechteprüfung und die Rückmeldung von Erfolg oder Fehler an Clients festlegen.
- [ ] Freigegebene Operationen auf IPFire prüfen, bevor Clients sie verwenden können.

#### 7.5 API v2 auf IPFire installieren und betreiben

- [x] Ein SysV-Init-Skript ergänzen und seine Einbindung in Start und Herunterfahren dokumentieren.
- [x] Auf IPFire Core Update 205 prüfen, dass beide Dienste nach einem Neustart anlaufen, die API auf der gespeicherten GREEN-Adresse lauscht und die Verwaltungsseite den Verwaltungsdienst erreicht.
- [x] Unter `api-admin.cgi` eine eigene API-v2-Verwaltungsoberfläche für Client-Zugänge und erlaubte Netze bereitstellen.
- [x] Einen Menüeintrag unter Dienste und getrennte Bedienelemente für den laufenden API-Daemon und seinen Autostart hinzufügen.
- [x] Prüfen, dass sich die Verwaltungsseite in der IPFire-WebGUI öffnen lässt.
- [x] Prüfen, dass bestehende v1-Clients die Monitoring-Daten weiterhin über `api.cgi` erhalten.
- [x] Prüfen, dass die IPFire-WebGUI beim Anlegen eines Clients dessen Token anzeigt.
- [x] Prüfen, dass beim Löschen eines Clients über die IPFire-WebGUI dessen Eintrag aus der Client-Liste verschwindet.
- [x] Auf IPFire prüfen, dass über die WebGUI gespeicherte Netzwerkeinstellungen automatisch wirksam werden.
- [x] Die Logrotation des Daemons auf IPFire Core Update 206 prüfen. Der Daemon behielt seine PID und ein bereits verbundener Java-WebSocket-Client empfing weiterhin Ereignisse.
- [x] Daemon-Logeinträge für Client-Anmeldungen, Trennungen und Ablehnungen ergänzen. Fehlgeschlagene Anmeldungen und das Auslassen von Zugangsdaten lokal testen.
- [ ] Den aktualisierten Integrationstest für Verbindungslogs auf einem Host mit TCP-Loopback ausführen und die neuen Einträge auf IPFire prüfen. Interne Fehler bei API-Aufrufen über den Daemon-Logger ausgeben.
- [ ] Installation und Konfiguration dokumentieren.

#### 7.6 Monitoring-Kandidaten aus der IPFire-WebUI

Der Rundgang auf IPFire Core Update 206 hat diese möglichen Erweiterungen ergeben. Vor der Umsetzung die Datenquellen und Abnahmetests festlegen.

| Bereich der WebUI | Kandidat für API v2 |
| --- | --- |
| Startseite | Aktive WAN-Schnittstelle und Gateway in `red.status` sowie IPv4-Adressen mit Präfixlänge je Zonenschnittstelle implementiert und am 28.12.2026 live unter Core Update 207 geprüft. Das Gateway stimmt mit der PPPoE-Standardroute überein; GREEN und ORANGE melden Präfixe, der physische RED-Port bleibt getrennt. Alle 396 lokalen Tests bestanden. Zonenstatus und transparenten Proxy-Modus bei der Proxy-Seite weiter prüfen. |
| CPU und Last | Load Average für 1, 5 und 15 Minuten implementiert und auf Core Update 207 geprüft (Live-WebSocket-Ereignis; Werte mit dem Telemetriediagramm bei abweichender Messzeit plausibel). Einzelne CPU-Zeitzähler und Taktfrequenz je logischer CPU in MHz implementiert und auf Core Update 207 geprüft: alle vier logischen CPU-Frequenzen vorhanden; die Einzelzähler ergeben exakt die bisherigen Werte `total` und `idle`. Alle 304 lokalen Tests bestanden. |
| Arbeitsspeicher | Gemeinsam genutzter Speicher und Swap-Größe, freier und belegter Swap in Bytes implementiert und auf Core Update 207 im Live-WebSocket-Ereignis geprüft. Die Swap-Belegung stimmte mit 48 KiB exakt mit dem Telemetriediagramm überein; RAM-Größe, Cache und Puffer waren plausibel. Belegten RAM und Prozentwert als MemTotal minus MemAvailable ergänzt; Vergleich Core 207: Telemetrie-PDF 571,69 MiB (7,34 %), zeitnaher API-Datensatz 574,58 MiB (7,38 %). Neue Felder am 28.12.2026 unter Core 207 live geprüft (Bytes und Prozentwert stimmen exakt mit der Berechnung überein). Die Speicher-Grafik im offiziellen telemetry-Quellcode verwendet dieselbe Differenz und Prozentberechnung. Alle 403 lokalen Tests bestanden. |
| Dienste | RSS in Bytes für System- und Add-on-Dienste sowie separater Add-on-Autostart implementiert anhand der Datenquellen der Core-207-WebUI (`VmRSS`, `addonctrl status` und `boot-status`). Bestehende Boolean-Strukturen bleiben kompatibel. Unter Core 207 am 27.12.2026 geprüft: laufende Dienste melden positiven RSS, gestoppte Dienste 0; Transmission meldet RSS und aktiven Autostart. |
| Laufwerke und Dateisysteme | Speicher- und Inode-Belegung je Mountpoint (`disk.filesystems`) sowie dynamische Blockgeräte-/Partitionszähler (`disk.devices`) implementiert und am 28.12.2026 unter Core 207 im Live-Ereignis geprüft (Root, Boot, EFI und alle vier SATA-Partitionen). Alle 359 lokalen Tests bestanden. Dynamische direkte ATA-/SATA-SMART-Abfragen und expliziter Zustand `active`/`standby`/`unknown` mit Standby-Schutz implementiert; aktive SATA-Platte und alter SMART-Datensatz am 28.12.2026 live unter Core 207 geprüft. Standby und nicht unterstützte Abfragen mit Testdaten geprüft. Andere Transportarten bleiben ohne sichere Zustandsprüfung unbekannt. Offene SMART-Felder stehen in 7.2. |
| MD-RAID-Status | Lesendes Linux-MD-Monitoring über sysfs implementiert: Name, RAID-Level, Zustand, Anzahl fehlender Laufwerke und Wiederaufbau-/Synchronisationsfortschritt. Leere Liste am 28.12.2026 live unter Core 207 geprüft; fehlende Quelle, degradierte Verbünde und Wiederaufbau mit Testdaten geprüft. Alle 383 lokalen Tests bestanden. |
| Netzwerkdiagnose | Aktuelle Anzahl und Limit der Conntrack-Einträge als `network.conntrack` implementiert und am 27.12.2026 per Live-WebSocket-Ereignis unter Core Update 207 geprüft. Alle 344 lokalen Tests bestanden. IPv4-Gateway-Latenz als network.gateway_latency mit Telemetry und optionaler zwischengespeicherter Ein-Hop-Tracepath-Ersatzmessung implementiert und unter Core 207 im Live-Test geprüft (28.12.2026). Firewall-Quellen erfassen Pakete und Bytes nach Regelkommentar; installierte Datenbanken und Einheiten vor Ausgabe prüfen. Routenflags wie `linkdown` und `onlink` implementiert; alle 463 lokalen Tests bestanden. Live-Test unter Core 207 am 29.12.2026 erfolgreich: ORANGE-Route mit `linkdown`, übrige Routen mit leeren Flag-Listen; IPsec-Tabelle leer. |
| Verbindungen | Aggregierte Conntrack-Zahlen nach Protokoll, IPv4/IPv6, TCP-Zustand und gesehenen Antworten in `network.conntrack.breakdown` implementiert. Native WebUI-Datenquelle, zeitlich und mengenmäßig begrenzte Hintergrundmessung; Live-Test unter Core 207 am 29.12.2026 erfolgreich; 625 Einträge (333 TCP, 291 UDP, 1 ICMP). Summen der TCP-Zustände, Adressfamilien und Antwortzustände stimmen überein. Alle 477 lokalen Tests bestanden. Den Bedarf an einzelnen Einträgen klären und Filter, Ergebnisgrenzen und Berechtigungen festlegen, bevor Adressen und Ports ausgegeben werden. |
| Net-Traffic | Tages-/Monats- und Gesamtsummen als `network.traffic_volume` implementiert: vnStat 2.13 JSON-Schema 2, lesender Hintergrundabruf. Aktuelle Perioden und echte Nullwerte getrennt von historischen/fehlenden Daten; Zeitstempel und Veraltungskennzeichen. PPPoE/VLAN/physische Schnittstellen getrennt. Live-Abnahme unter Core 207 am 31.12.2026 erfolgreich: sieben Schnittstellen, 19 ausgegebene Summen stimmen mit RX+TX überein; PPPoE 57.372.136.725 Bytes am Tag und 3.495.535.001.611 Bytes im Monat; 36 Sekunden Datenalter. `blue0` veraltet (2023), Tag/Monat null; `eth3` und `orange0` echte Nullwerte. Alle 514 Perl-Tests und Java-Filtertest bestanden. Fünfminuten- und Stundensummen sowie Top-Tage später bei Bedarf. |
| OpenVPN-Statistiken | `vpn.openvpn` Methode/Ereignis umgesetzt: Roadwarrior-Statusformat 3, Quellzeitpunkt, nullable Sitzungszahl, Namen, VPN-Adressen, exakte Bytezähler, Dauer, Cipher; konfigurierte Standorttunnel und begrenzte lesende `state all`-Abfrage über IPFire-Management-Socket. Alle 546 Perl-Tests und der Java-VPN-Filtertest bestanden. Live-Abnahme unter Core 207 am 31.12.2026 erfolgreich: eine authentifizierte Roadwarrior-Sitzung (AES-256-GCM, stimmige Quellzeitpunkte und steigende RX-/TX-Bytezähler), nach Trennung ab 15:11:02 null Sitzungen und leere Liste bei weiterhin laufendem Server. Keine konfigurierten Net-to-Net-Tunnel (leere Liste); Standorttunnelzustände mit lokalem Management-Socket getestet, aber kein realer Gegenpart vorhanden. |
| Hardwaresensoren | Die ACPI-Thermalzonen der WebUI mit `system.info.sensors` auf IPFire vergleichen. Messwerte für fehlende Zonen ergänzen. |
| Verlaufsabruf | Core Update 207 ersetzt collectd durch [telemetryd](https://www.ipfire.org/blog/ipfire-2-29-core-update-207-released-see-what-your-firewall-is-doing). Optionale spätere Funktion: Bedarf unabhängiger Clients und dann Datenquellen und Kompatibilität mit älteren Core Updates prüfen. Den Zugriff auf gespeicherte IPFire-Zeitreihen und deren Zusammenfassungen gemeinsam für CPU, Takt, Last, Speicher, Laufwerks-I/O, internen und externen Netzwerkverkehr, Netzwerkdiagnose und Temperaturen bewerten. Live-Zähler für WAN und lokale Zonen sind vorhanden. |
| Add-on WIO | Eine optionale, lesende Geräteübersicht prüfen. Hostname oder FQDN, IP-Adresse, Zone, aktivierte Prüfung, Prüfmethode, letzten Prüfzeitpunkt und Zustand `online`/`offline`/`unknown` erfassen. Bestehende WIO-Ergebnisse lesen und veraltete oder nicht verfügbare Daten kenntlich machen. |
| Add-on IPTraffic | Optionalen Lesezugriff auf empfangene und gesendete Datenmengen je überwachtem Client für Gesamt, Monat, Woche und Heute prüfen. Zeitraumgrenzen abgleichen und Clientdiagramme beim Verlaufsabruf berücksichtigen. Die ARP-Geräteliste ist über `network.neighbors` bereits verfügbar. |

Die IPTraffic-Übersicht und ihre aufklappbare ARP-Tabelle wurden auf Core Update 206 nach Anpassung der Subnetzprüfung und der Sprachtexte im Add-on geprüft. Die API-Anbindung ist vorgemerkt.

**Gateway-Latenz (28.12.2026):** Unter Core 207 wurde das RRD-Schema `latency stddev loss` bestätigt. Das Provider-Gateway beantwortete keinen ICMP-Echo-Ping, jedoch UDP-Tracepath mit einem Hop per ICMP Time Exceeded. Monitoring-Methode/Ereignis `network.gateway_latency` implementiert: festes IPv4-RRD per `rrdtool lastupdate`; Sekunden in Millisekunden, Original-Paketverlust, Zeitstempel, Alter und Veraltungskennzeichen (420 Sekunden). Aktuelle Telemetry-RTT bei gültigem Verlust unter 100 %, sonst optionale eigene Ersatzmessung ausschließlich bei aktuellem vollständigem Verlust, verbundenem RED und root-verwaltetem Ziel. Route und erster antwortender Hop müssen zum Gateway passen, begrenzte Befehlsdauer und 300 Sekunden Cache im Hintergrund. Fehlendes RRD/Tool und unbekannte oder veraltete Daten lösen keine unaufgeforderten Messungen aus. RED-Status bleibt unverändert, generische Verlaufsschnittstelle optional. Java-Netzwerkfilter ergänzt. Alle 445 lokalen Perl-Tests sowie der Java-Filtertest bestanden. Live-Test per WebSocket unter Core 207 erfolgreich: Telemetry meldete 100 % Verlust und null als RTT, während Tracepath zwei Antworten des bestätigten Gateways mit durchschnittlich 34,204 ms lieferte. Beide Messungen behalten eigene Zeitstempel und Werte.

**Wiederverwendung von telemetry (Recherche, 28.12.2026):** Der öffentliche [telemetry-Quellcode](https://git.ipfire.org/?p=telemetry.git;a=summary) im Stand `68e4e6918b2a5707998d3ff8d9e339bf66a18174` definiert Gateway-Latenz, Firewall-Zähler (iptables/nftables), Conntrack-Anzahl/Limit, VPN-Statistik, Netzwerk-Zähler und -Raten, Laufwerks-/SMART-Werte einschließlich NVMe, RAID, CPU/RAM, Load, PSI, Dienstressourcen, Sensoren, DNS, IPS und WLAN-Statistik. Build-Optionen und vorhandene Geräte bestimmen, welche Quellen tatsächlich auf einem IPFire-System verfügbar sind. Die installierten RRDs von Core 207 vor einer Feldzuordnung erfassen.

Bestehende Live-Methoden behalten. Zuerst gezielt vorhandene Messwerte wie die Gateway-Latenz über einen kleinen, begrenzten, rein lesenden Telemetrie-Zugriff nutzen. Eine allgemeine Verlaufsschnittstelle bleibt eine optionale spätere Funktion für unabhängige Clients, die Daten aus der Zeit vor ihrer Verbindung benötigen; keine Voraussetzung für die Kern-API oder RED-Steuerung. Upstream verwendet `/var/lib/telemetry`, 60 Sekunden Messintervall und normalerweise 300 Sekunden Schreibintervall. Zeitstempel, Auflösung, Aggregation und Einheiten mitliefern; unbekannte oder veraltete Werte nicht als aktuell oder Null ausgeben. RRD-Rohzähler (lastupdate) von verdichteten Raten pro Sekunde (fetch) unterscheiden. Keine regelmäßigen Flushes oder zusätzlichen Pings für API-Anfragen auslösen. Vordefinierte Datensätze und validierte Objektkennungen statt beliebiger Dateipfade zulassen. Bestehende Kompatibilität vor Core 207 bewahren. Conntrack-Aufteilung nach Protokoll/Zustand, aktuelle VPN-Sitzungen, exakte vnStat-Zeitraumsummen, WIO und IPTraffic gesondert bewerten. Zuerst das RRD-Schema unter Core 207 prüfen.

#### 7.7 API-Kandidaten aus dem Menü System

Grundlage sind die [IPFire-Dokumentation zum Menü System](https://www.ipfire.org/docs/configuration/system) und die Screenshots zu Mailversand und Fernwartung auf Core Update 208.

| Bereich der WebUI | Kandidat für API v2 |
| --- | --- |
| Startseite und Einwahl | `red.status` liefert bereits den WAN-Verbindungszustand und das aktive PPP-Profil. Gateway und Zonenadressen sind in 7.6 erfasst. Profilnamen und Verbindungstyp prüfen. Zugangsdaten des Providers bleiben geschützt. Der Profilwechsel ist in 7.4 erfasst. |
| WLAN-Client | Bei Nutzung von WLAN für RED den lesenden Abruf von Verbindungszustand und, soweit verfügbar, Signalstärke prüfen. WLAN-Zugangsdaten bleiben geschützt. |
| Mailversand | Prüfen, ob die Angaben „aktiviert“ und „konfiguriert“ bei der Diagnose von Benachrichtigungen helfen. SMTP-Zugangsdaten und Empfängeradressen gehören nicht in die Monitoring-Antwort. |
| Fernwartung | `services.status` meldet, ob der SSH-Daemon läuft. Für die administrative Diagnose den wirksamen Port und die erlaubten Anmeldeverfahren prüfen. Bedarf und Berechtigungen für Sitzungsdetails eigens klären. |
| Sicherung | `backups.list` liefert den Dateibestand. Die letzte erfolgreiche Sicherung und das Ergebnis des jüngsten Auftrags priorisieren, sofern verlässliche Metadaten vorliegen. Erstellung und Download als Operationen mit eigener Berechtigung prüfen. |
| Systeminformationen (Fireinfo) | `system.info` liest bereits ausgewählte Felder des lokalen Fireinfo-Profils. Prüfen, ob der Status der Profilübermittlung relevant ist. |
| Hardware-Schwachstellen | Eine lesende Übersicht der vom lokalen Kernel gemeldeten Schutzmaßnahmen prüfen. Fehlende oder unbekannte Zustände von behobenen oder nicht zutreffenden Befunden unterscheiden. |
| Herunterfahren und Neustart | `updates.status` meldet bereits, ob nach einem Update ein Neustart erforderlich ist. Neustart im Rahmen der Verwaltungsrechte in 7.4 bewerten. Herunterfahren und Neustart mit Dateisystemprüfung erst bei Bedarf vorsehen. |
| WebUI-Einstellungen und Danksagungen | Kein Bedarf fürs Monitoring erkennbar. |

#### 7.8 API-Kandidaten aus dem Menü Netzwerk

Die Bestandsaufnahme stützt sich auf die CGI-Quellen und die geöffnete Zonenansicht. Bereits vorhandene lokale CGI-Kopien wurden beim Ergänzen des Bestands beibehalten. Versionsabhängige Details vor der Umsetzung auf dem Ziel-Core-Update prüfen.

| Bereich der WebUI | Kandidat für API v2 |
| --- | --- |
| Zonen einrichten | `network.interfaces` liefert die Zonenschnittstellen und `network.vlans` die konfigurierten VLANs. Die lesende Zuordnung physischer Ports je Zone prüfen, einschließlich unbelegter Ports, nativer oder getaggter Zuordnung und VLAN-IDs. Den physischen RED-Port von der logischen PPPoE-Schnittstelle unterscheiden. Bei Bridges gegebenenfalls STP-Status und Priorität ausgeben. IPv4-Adressen und Präfixlängen der Zonen sind in 7.6 erfasst. |
| Domain Name System | `network.dns` liefert Resolver-Konfiguration und Serverlisten. Resolver-Funktion und Erreichbarkeit je Server als Diagnose prüfen. Den aktiven Test aus 7.4 berücksichtigen und Messzeit beziehungsweise nicht verfügbaren Status ausweisen. |
| Web-Proxy | `services.status.web_proxy` meldet, ob Squid läuft. Aktivierung und transparenten Modus je Zone sowie die wirksamen Ports lesend prüfen. Damit den offenen Punkt der Startseite abdecken. |
| URL-Filter | Aktivierung und Zeitpunkt der letzten erfolgreichen Sperrlistenaktualisierung als optionale Statuswerte prüfen. |
| Update-Accelerator | Bei Nutzung Cache-Größe, Anzahl gespeicherter Dateien, aus dem Cache gelieferte Bytes und ausstehende Downloads prüfen. |
| DHCP-Server | `dhcp.leases` liefert die Laufzeitleases. Statische Reservierungen und aktivierte Adresspools je Zone ergänzen. Poolbelegung anhand von Adressbereichen und aktiven Leases berechnen und auf IPFire abgleichen. DHCP-DNS-Update-Schlüssel bleiben geschützt. |
| Link-Layer-Discovery-Protokoll | `services.status.lldp` liefert den Dienstzustand. Optional erkannte LLDP-Nachbarn mit lokaler Schnittstelle, Gerätename, Gegenport und gemeldeter VLAN-ID ausgeben. |
| Captive-Portal | Optional lesend auswerten. `captive.cgi` und `/var/ipfire/captive/{settings,clients}` liefern die Grundlage für die Aktivierung in GREEN und BLUE sowie die Zahl aktiver Clients. Im kopierten Ordner `captive/` liegen die Anmeldung, die Weiterleitung und das Logo für Portalnutzer. Gutscheincodes bleiben geschützt. |
| Connection Scheduler | Bei Bedarf geplante RED-Aktionen mit Profil und Zeitplan lesend ausgeben. |
| Hosts bearbeiten | `network.hosts` deckt statische Hosts samt Aktivierungsstatus und PTR-Einstellung bereits ab. Änderungen als Verwaltungsoperation bewerten. |
| DNS-Weiterleitung | Konfigurierte Weiterleitungen mit Zone bzw. Domain, Ziel-Nameservern, Aktivierungsstatus und DNSSEC-Ausnahme lesend erfassen. Derzeit liefert `network.dns` die globale Resolver-Konfiguration. |
| Statische Routen | Gespeicherte Routen mit Ziel, Gateway, Anmerkung und Aktivierungsstatus prüfen. `network.routes` liefert die wirksamen Kernel-Routen. Die gespeicherte Liste enthält auch deaktivierte Einträge. |
| MAC-Adresse zuweisen | Bei Diagnosebedarf konfigurierte RED-MAC-Vorgabe und wirksame MAC-Adresse unterscheiden. `network.interfaces` liefert bereits die MAC der gemeldeten Schnittstelle. |
| Wake On LAN | Bei Bedarf die gespeicherte Geräteliste prüfen. Das Aufwecken als Verwaltungsoperation mit eigener Berechtigung bewerten. |

Für lesendes Monitoring zuerst DHCP-Reservierungen und Poolbelegung, DNS-Weiterleitungen sowie den Proxy-Modus je Zone prüfen. Gespeicherte statische Routen und LLDP-Nachbarn folgen nach Bedarf.

#### 7.9 API-Kandidaten aus dem Menü Dienste

Abgleich anhand der lokalen CGI-Quellen und der [IPFire-Dokumentation zum Menü Dienste](https://www.ipfire.org/docs/configuration/services). Die API-v2-Verwaltungsseite ist bereits in 7.5 erfasst.

| WebUI-Seite und Quelle | Stand und Kandidat für API v2 |
| --- | --- |
| IPsec (`vpnmain.cgi`) | `services.status.vpn` meldet den IKE-Dienstzustand. Optional je konfiguriertem Tunnel Name, Aktivierung und Zustand der ausgehandelten Verbindung lesen. IPsec-Routen sind über `network.routes` bereits verfügbar. |
| WireGuard (`wireguard.cgi`) | V2 liefert keinen Peer-Status. Pro Peer Anzeigename, Zeitpunkt des letzten Handshakes und Bytezähler prüfen. Ein älterer Handshake ist als Messwert auszugeben. Für eine Statusanzeige deren Zeitgrenze festlegen. |
| OpenVPN (`ovpnmain.cgi`) | Roadwarrior-Dienst und Clientzertifikate sind über `services.status` und `certificates.status` abgedeckt. Sitzungszahlen und Zustand der Standorttunnel stehen in 7.6. Bei Bedarf Ablaufdaten der Server- und CA-Zertifikate prüfen. |
| Dynamisches DNS (`ddns.cgi`) | Aktivierte DynDNS-Namen aus `/var/ipfire/ddns/config` werden als `red.status.dyndns_names` ausgegeben; ohne WIO, ohne Zugangsdaten. Die Namen sind unabhängig vom Verbindungszustand und keine Aussage über DNS-Synchronisation. Alle 457 lokalen Tests bestanden; aktivierte Namen am 29.12.2026 per Live-WebSocket unter Core Update 207 verifiziert. Core-208-Kompatibilität anhand des [offiziellen Quellcodes](https://git.ipfire.org/?p=ipfire-2.x.git;a=blob;f=html/cgi-bin/ddns.cgi;hb=fbd537b7b4df04980fe454915cb4386b31b01d0a) geprüft: neuntes Feld für nsupdate-Server, unverändertes Aktivierungsfeld, Wildcards und Namecheap-@. Zusätzliche Regressionstests bestätigen das bestehende Verhalten einschließlich alter Datensätze und den Ausschluss von Server und Zugangsdaten; kein API-Code geändert. Live-Test unter Core 208 steht noch aus. Für konfigurierte Einträge Aktivierung, Provider, Status und Zeitpunkt des letzten Aktualisierungsversuchs prüfen, soweit die Quelle diese Felder liefert. Zugangsdaten bleiben geschützt. |
| Zeitserver (`time.cgi`) | `services.status.ntp` meldet den Laufzustand. Synchronisationszustand und Zeitpunkt der letzten Synchronisierung ergänzen, soweit zuverlässig verfügbar. |
| Dienstgüte / QoS (`qos.cgi`) | Optional Aktivierung, konfigurierten Up- und Downlink sowie Bytes und verworfene Pakete je Klasse erfassen, sofern die Laufzeitquelle diese Werte liefert. Klassendiagramme gehören zum Verlaufsabruf aus 7.6. |
| ExtraHD (`extrahd.cgi`) | Erkannten und eingehängten Datenträgern Mountpoints und Zustand zuordnen. Belegung je Mountpoint ist bereits in 7.6 vorgemerkt. Ein- und Aushängen erst bei Bedarf als Verwaltungsoperation bewerten. |
| Optionaler WLAN-Access-Point (`wlanap.cgi`) | Bei vorhandenem Add-on lesend Betriebszustand, Schnittstelle, Kanal und Stationsanzahl prüfen. WLAN-Schlüssel bleiben geschützt. |

Für das Monitoring zuerst NTP-Synchronisierung und VPN-Zustände prüfen. Kurzzeitige Zustandswechsel und fehlende Statusquellen auf dem Ziel-Core-Update abgleichen.

#### 7.10 API-Kandidaten aus dem Menü Firewall

Die Zuordnung folgt den lokalen CGI-Quellen und der [IPFire-Dokumentation zum Menü Firewall](https://www.ipfire.org/docs/configuration/firewall). Der erste Umfang besteht aus lesenden Zuständen und aggregierten Kennzahlen. Für detaillierte Konfigurationsansichten die Berechtigungen aus 7.3 festlegen.

| WebUI-Seite und Quelle | Stand und Kandidat für API v2 |
| --- | --- |
| Firewallregeln (`firewall.cgi`) | Anzahl aktivierter und deaktivierter Regeln sowie Abweichung zwischen gespeicherter und angewandter Konfiguration prüfen. Eine strukturierte Detailansicht bei Bedarf bewerten. |
| Firewallgruppen (`fwhosts.cgi`) | Bei Bedarf Netz-, Host-, Standort- und Dienstobjekte samt Gruppenreferenzen für eine lesende Konfigurationsprüfung erfassen. |
| Firewalloptionen (`optionsfw.cgi`) | Eine lesende Übersicht der wirksamen Standardrichtlinien und der Protokollierungsoptionen prüfen. |
| Einbruchsprävention / IPS (`ids.cgi`) | `services.status.ips` liefert den Dienstzustand. Aktivierung nach Zone und Zeitpunkt der letzten erfolgreichen Regelsatzaktualisierung je Anbieter prüfen. IPS-Ereignisse stehen in 7.12. |
| DNS-Firewall (`dnsbl.cgi`) | Aktivierung und Status der Listen sowie aggregierte Blockierungen prüfen, sofern eine belastbare Quelle vorhanden ist. Benutzerdefinierte Sperr- und Freigabelisten nur bei Bedarf ausgeben. |
| IP-Adress-Sperrlisten (`ipblocklist.cgi`) | Aktivierung, Aktualisierungszustand und aggregierte Treffer je Liste prüfen. Ereignisse stehen in 7.12. |
| Standortblockierung (`location-block.cgi`) | Aktivierung und bei Bedarf die konfigurierten Länder oder Gruppen lesend erfassen. |
| Zugriff auf BLAU (`wireless.cgi`) | Bei Bedarf Aktivierung und Anzahl freigegebener Geräte erfassen. Für eine Geräteliste die Berechtigung vorab festlegen. |
| iptables (`iptables.cgi`) | Aggregierte Paket- und Bytezähler für die bereits in 7.6 vorgemerkten Kategorien prüfen. Gespeicherte Regeln und wirksame Laufzeitregeln als getrennte Datenquellen behandeln. |

Zuerst den IPS-Regelsatzstatus und die Firewall-Zähler mit der WebUI abgleichen. Schreibende Firewall-Operationen benötigen eine eigene Entscheidung in 7.3 und 7.4.

#### 7.11 API-Kandidaten aus dem Menü IPFire

| WebUI-Seite und Quelle | Stand und Kandidat für API v2 |
| --- | --- |
| Pakfire (`pakfire.cgi`) | `updates.status` liefert Core- und Paketupdates, laufende Aktivität und Neustartbedarf. `addons.status` liefert installierte Add-ons mit Version und Dienstzustand. Katalogalter anhand der in Pakfire angezeigten Zeitpunkte für Server-, Core- und Paketlisten ergänzen. Abschlussstatus, Endzeit und Fehlerdetails laufender Aufträge sind in 7.2 erfasst. |
| Paketverwaltung in Pakfire | Einen lesenden Katalog der verfügbaren Add-ons und Versionen bei Bedarf prüfen. Installation, Entfernen, Katalogaktualisierung und Upgrade gehören zu den Verwaltungsoperationen. Für freigegebene Aktionen Auftragsstatus und Rechte festlegen. |

Die [IPFire-Dokumentation zu Pakfire](https://www.ipfire.org/docs/configuration/ipfire) und der lokale CGI-Stand dienen als Grundlage. Zeitstempel und Auftragsstatus mit dem Ziel-Core-Update abgleichen.

#### 7.12 API-Kandidaten aus dem Menü Protokolle

Die lokalen Kopien unter `Server-Dateien/logs.cgi/` belegen die folgenden Datenquellen. Als Referenz für das Menü dient die [IPFire-Dokumentation zum Menü Protokolle](https://www.ipfire.org/docs/configuration/logs). `logs.cgi/api.cgi` ist laut Dateikopf IPFire API v1, Revision 0.2.1. Das eigene Protokoll des API-Daemons ist in 7.5 beschrieben.

| WebUI-Seite | Im CGI geprüfte Datenquelle | Kandidat für API v2 |
| --- | --- | --- |
| Protokollübersicht | `summary.dat` liest Tagesberichte aus `/var/log/logwatch/`. | Vorhandene Tagesberichte als ersten lesenden Umfang prüfen. Frei wählbare Intervallsummen nach Quelle oder Schweregrad gegebenenfalls aus den Einzelereignissen berechnen. |
| Protokolleinstellungen | `config.dat` verwendet `/var/ipfire/logging/settings`. | Bei Bedarf Aufbewahrung, Detailgrad und Aktivierung der externen Protokollierung lesen. Änderungen sind Verwaltungsoperationen. |
| Systemprotokoll | `log.dat` verwendet `/var/log/messages` und `/var/log/mail` samt rotierter Dateien. | Begrenzte strukturierte Ereignisse mit Zeitstempel, Quelle und Meldung aus freigegebenen Kategorien prüfen. |
| Firewall-Protokoll, Ansichten nach IP, Port und Land sowie IP-Adress-Sperrlisten-Protokoll | `firewalllog*.dat`, `ipblocklists.dat` und `showrequestfrom*.dat` verwenden `/var/log/messages` samt rotierter Dateien. | Trefferzahlen je Zeitraum, Kategorie oder Sperrliste priorisieren. Für Übersicht und spätere berechtigte Detailabfragen dieselbe Auswertung und dieselben Filter verwenden. |
| IPS-Protokoll | `ids.dat` verwendet `/var/log/suricata/fast.log` samt rotierter Dateien. | Trefferzahlen nach Schweregrad oder Kategorie prüfen. Später gefilterte Einzelereignisse mit Zeitstempel und Signaturkennung bewerten. |
| OpenVPN-Roadwarrior-Verbindungsprotokoll | `ovpnclients.dat` fragt `/var/ipfire/ovpn/clients.db` ab (SQLite). | Historische Verbindungszahlen und Sitzungsdauern prüfen. Die Live-Sitzungsübersicht ist in 7.6 vorgemerkt. |
| Proxy-Protokoll, Proxy-Berichte und URL-Filter-Protokoll | `proxylog.dat` verwendet Squid-Zugriffsprotokolle, `calamaris.dat` Squid-Protokolle und SARG-Berichte, `urlfilter.dat` SquidGuard-Protokolle. | Aggregierte Zugriffs- und Sperrzahlen zuerst bewerten. Detailansichten mit Clientdaten und besuchten URLs erfordern eine eigene Berechtigung und einen konkreten Anwendungsfall. |

Mit Tagesberichten und aggregierten Firewall- und IPS-Ereignissen beginnen, sofern die verfügbaren Daten dafür ausreichen. Felder und Archivformate bei der Umsetzung auf dem Zielsystem prüfen. Für Detailabfragen freigegebene Quellen, Zeitfenster und Ergebnisgrenzen festlegen. Weiterblättern über Rotation und Archivdateien hinweg prüfen. Passwörter, Tokens und Schlüssel in Ausgaben auslassen.

### Phase 8 – Clientunabhängige Prüfung und Kompatibilität

- [ ] Den dokumentierten API-Vertrag (Anfragen, Antworten, Ereignisse, Berechtigungen und Fehlerzustände) mit einem generischen Client und automatisierten Tests prüfen.
- [ ] Bestehende v1-Installationen kompatibel halten. Die Migration externer Anwendungen ist nicht Bestandteil des API-v2-Projekts und keine Release-Voraussetzung.
- [ ] Die API anhand konkreter Anwendungsfälle, Tests und Rückmeldungen aus der Community erweitern, unabhängig von einem bestimmten Client.

### Langfristiger IPFire-Funktionsumfang

- Die Informationen aus API v1 vollständig übernehmen und den Umfang um weitere Informationen einer IPFire-Standardinstallation ergänzen.
- Standardeinstellungen von IPFire schrittweise zum Abrufen und Verwalten bereitstellen.
- Die Protokolle einer IPFire-Standardinstallation für die Auswertung durch Clients zugänglich machen.

### Optionaler letzter Schritt – Verteilung des Java-Testclients

- [ ] Nach Abschluss der wesentlichen API-v2-Monitoring- und Verwaltungsfunktionen eine optionale eigenständige Windows-Version des Java-Testclients mit gebündelter Laufzeitumgebung prüfen (zum Beispiel mit `jpackage`), damit keine separate Java-Installation erforderlich ist. Die plattformübergreifende JAR für Java 11 oder neuer bleibt der Standard. Start unter Windows, Paketgröße und Lizenzbedingungen der Laufzeitumgebung vor Veröffentlichung prüfen.

## Hinweise zur Entwicklung

Externe Clients verwenden dieselbe dokumentierte, programmiersprachenunabhängige API. Ihre Integration erfolgt unabhängig von der API-v2-Entwicklung. `api.cgi` bleibt für bestehende Installationen kompatibel verfügbar und erhält die nötige Wartung und Fehlerkorrekturen.

API v2 entsteht schrittweise. Funktionen, Schnittstellen und Implementierungsdetails können sich während der Entwicklung ändern.

Der erste Meilenstein ist ein minimaler TLS-geschützter WebSocket-Server, der eine Verbindung annimmt und eine einfache JSON-Anfrage beantwortet.

## Lizenz

GPL-3.0
