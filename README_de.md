# IPFire API v2

![IPFire API v2](docs/images/ipfire-api-logo-v2.svg)

[English](README.md)

IPFire API v2 ist eine allgemeine Schnittstelle für IPFire. Beliebige eigene Clients sollen Status- und Monitoring-Daten abrufen und mit expliziten Berechtigungen ausgewählte IPFire-Einstellungen und Verwaltungsoperationen ausführen können. Die aktuelle Testversion bietet **lesenden Zugriff**; schreibende Funktionen sind geplant und noch nicht verfügbar. Clients verwenden einen Token und verbinden sich über WebSocket mit TLS (WSS). Anfragen, Antworten und Ereignisse verwenden **JSON**.

## Installation auf IPFire

**Hinweis zur Beta.** Der Installer stellt bei einem Fehler die vorherige Installation nicht automatisch wieder her. Eine fehlgeschlagene Aktualisierung kann einen teilweise aktualisierten Dateistand hinterlassen. Sichere eine bestehende API-v2-Installation vor dem Update und brich bei einem Installationsfehler vor dem Dienststart ab.

### 1. Installation vorbereiten

Das [IPFire-Installationsarchiv](https://raw.githubusercontent.com/FMainz/IPFire-API-v2/main/downloads/ipfire-api-v2-v0.1.0-beta.1.tar.gz) herunterladen und nach `/tmp` auf IPFire kopieren. Als `root` das Archiv entpacken und in den entpackten Ordner wechseln. Den Archivnamen bei Bedarf an den Download anpassen.

```sh
cd /tmp &&
tar -xzf ipfire-api-v2-v0.1.0-beta.1.tar.gz &&
cd ./ipfire-api
```

**Nur bei einer bestehenden API-v2-Installation** die laufenden Dienste vor dem Kopieren der neuen Dateien stoppen:

```sh
{ [ ! -x /etc/rc.d/init.d/ipfire-api-v2 ] || /etc/rc.d/init.d/ipfire-api-v2 stop; }
```

### 2. Dateien installieren

Im Ordner `ipfire-api/` **eine** der beiden Varianten ausführen. Der Installer zeigt in beiden Fällen neu angelegte Ordner und die Quell- und Zielpfade der kopierten Dateien an. Eine vorhandene v1-Datei `/srv/web/ipfire/cgi-bin/api.cgi` bleibt erhalten.

**a) Ausgabe im Terminal**

```sh
bash ./install.sh
```

**b) Ausgabe zusätzlich in einer Logdatei speichern**

```sh
bash -o pipefail -c 'bash ./install.sh 2>&1 | tee /tmp/ipfire-api-install.log'
```

`tee` zeigt die Ausgabe einschließlich Fehlermeldungen an und schreibt sie gleichzeitig nach `/tmp/ipfire-api-install.log`. Mit `pipefail` meldet der Befehl auch einen Fehler des Installers.

### 3. Installation prüfen und Dienste starten

Nach erfolgreicher Installation die installierten Perl-Module prüfen. Meldet Perl `syntax OK`, startet der nächste Befehl die Dienste. `status` zeigt anschließend ihren Zustand an.

```sh
/usr/bin/perl -c /usr/local/sbin/ipfire-api-daemon.pl &&
/etc/rc.d/init.d/ipfire-api-v2 start &&
/etc/rc.d/init.d/ipfire-api-v2 status
```

In der IPFire-WebGUI unter **Dienste → IPFire API v2** die gewünschten Client-Netze speichern und einen Monitoring-Client anlegen. Den angezeigten Token kopieren. Ein gegebenenfalls gestoppter API-Daemon lässt sich dort starten.

## Java-Testclient

Der [Java-Client](https://raw.githubusercontent.com/FMainz/IPFire-API-v2/main/examples/java/ipfire-events.jar) ist ein separater Download für den eigenen Rechner. Das IPFire-Archiv enthält ausschließlich die dort benötigten Dateien und Anleitungen.

Mit Java 11 oder neuer `java -jar ipfire-events.jar` starten. Den Hostnamen aus dem IPFire-Zertifikat eingeben und den Token einfügen. Voreingestellt sind das Protokoll `wss` und der Port `8444`. Eine vollständige Adresse wie `wss://ipfire.local:8444/` lässt sich ebenfalls ins Hostfeld einfügen. Bei einem selbstsignierten Zertifikat eine vertrauenswürdige Kopie des öffentlichen Zertifikats auswählen. Nach dem Verbinden zeigt der Client die JSON-Ereignisse an. Über die Checkboxen lassen sich mehrere Ereignisgruppen gleichzeitig anzeigen; **Alle verfügbaren** zeigt alle Ereignisse.

## Daemon-Protokoll und Logrotation

Das IPFire-Init-Skript schreibt Meldungen zum Betrieb des Daemons und zu Client-Verbindungen nach `/var/log/ipfire-api-v2/daemon.log`. Startfehler, direkte Perl-Warnungen und Meldungen des Verwaltungsdienstes gehen weiterhin an Syslog.

Das Protokoll erfasst WebSocket-Verbindungen und Trennungen mit Stufe `INFO`, dem authentifizierten Clientnamen sowie IP-Adresse und Port der Gegenstelle. Abgelehnte TCP-Verbindungen und WebSocket-Upgrades sowie fehlgeschlagene TLS-Handshakes erscheinen mit Stufe `WARN`. Die Verbindungseinträge enthalten keine Tokens oder Token-Hashes.

Der Installer legt `/etc/logrotate.d/ipfire-api-v2` an. Bei jedem Aufruf prüft logrotate, ob die Protokolldatei zur wöchentlichen Rotation fällig ist oder bereits größer als 10 MiB ist. Leere Dateien werden übersprungen. Vier Archive bleiben erhalten. Jedes Archiv wird bei der folgenden Rotation komprimiert. Nach der Rotation öffnet der Daemon das Protokoll per `SIGHUP` erneut. Bestehende WebSocket-Verbindungen bleiben offen. Zum manuellen Wiederöffnen auf IPFire als Root `/etc/rc.d/init.d/ipfire-api-v2 daemon-reopen-log` ausführen.

Beim direkten Start von `ipfire-api-daemon.pl` legt `IPFIRE_API_LOG_FILE` die Protokolldatei fest. Ohne diese Variable schreibt der Daemon seine Meldungen nach stderr. `IPFIRE_API_LOG_LEVEL` setzt die Mindeststufe (`TRACE`, `DEBUG`, `INFO`, `WARN` oder `ERROR`). Die Voreinstellung ist `INFO`.

### Net-Traffic-Volumen

`network.traffic_volume` (Methode und Ereignis, Berechtigung `monitoring.read`) liest die gespeicherten vnStat-Bytewerte über eine begrenzte Hintergrundabfrage. `interfaces` enthält die vnStat-Schnittstellennamen mit `day`, `month`, `total`, `updated_at`, `age_seconds`, `stale` und `calendar_basis`. Tages- und Monatsfelder nennen ihre Kalenderperiode und den von vnStat gelieferten Periodenbeginn; fehlende aktuelle Perioden sind `null`, gemessene Nullwerte bleiben 0. Die Datenbank kann entfernte Schnittstellen enthalten; Daten älter als zehn Minuten sind als veraltet gekennzeichnet. Die Monatsgrenzen folgen den von vnStat gelieferten Perioden. PPPoE, VLAN und physische Schnittstellen niemals addieren; für WAN den in `red.status` genannten `wan_device` auswählen. Live-Zähler bleiben unverändert.

`vpn.openvpn` (Methode und Ereignis, Berechtigung `monitoring.read`) meldet aktuelle Roadwarrior-Sitzungen aus IPFires OpenVPN-Statusdatei (Format 3). `roadwarrior.server_running`, `active_sessions`, `status_at` und `sessions` unterscheiden einen gestoppten Server, einen laufenden Server ohne Clients und fehlende/veraltete Statusdaten. Pro Sitzung: Zertifikatsname, optionaler Benutzername, VPN-IPv4/IPv6, Gegenstelle, empfangene/gesendete Bytes aus Serversicht, Verbindungsbeginn, Sitzungsdauer zum Quellzeitpunkt und Datenkanal-Verschlüsselung. `net_to_net` listet konfigurierte Standorttunnel mit Name, Aktivierung, Prozess- und Verbindungszustand. Die rein lesende OpenVPN-Management-Abfrage ist zeitlich begrenzt; unbekannte Zustände bleiben unbekannt. Keine Zugangsdaten/Schlüssel, keine Änderung an Tunneln. Hintergrundabfrage etwa alle 30 Sekunden, Daten älter als 90 Sekunden werden nicht als aktuell ausgegeben.

### Optionale Ersatzmessung der Gateway-Latenz

Die Monitoring-Methode bzw. das Ereignis `network.gateway_latency` liest aus IPFire-Telemetry die IPv4-Gateway-Latenz, Standardabweichung (Millisekunden) und den Paketverlust (Prozent). Der ursprüngliche Messwert und sein Alter bleiben sichtbar, auch wenn er veraltet ist; ohne gültige Messung ist die ausgewählte RTT null. Meldet eine aktuelle Messung 100 % Verlust und RED ist verbunden, kann der lokale Administrator eine eigene UDP-Tracepath-Messung mit einem Hop aktivieren: eine numerische IPv4-Zieladresse hinter dem Gateway in `/etc/sysconfig/ipfire-api-v2.tracepath-target` eintragen (eine Zeile, root-verwaltet). Ohne Konfiguration wird kein Ziel automatisch verwendet. Route und antwortender erster Hop müssen zum RED-Gateway passen. Die begrenzten Messversuche werden fünf Minuten zwischengespeichert; Entfernen der Datei deaktiviert sie beim nächsten Hintergrundlauf. Die API liefert Messmethode und Zeitstempel sowie separat Telemetry- und Tracepath-Daten. Die Tracepath-Latenz ersetzt weder den ursprünglichen Paketverlust noch entscheidet sie über den RED-Verbindungsstatus.

## Zieldateibaum auf IPFire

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
└── var/log/ipfire-api-v2/daemon.log (entsteht beim Daemon-Start)
```

Perl sucht ein Modul wie `IPFire::API::Server` relativ zu `/usr/local/lib` unter `IPFire/API/Server.pm`. Der Link liegt im Ordner `/usr/local/lib/IPFire/`. Von dort führt `../API` zum Modulordner `/usr/local/lib/API/`.

| Datei | Aufgabe |
|---|---|
| `install.sh` | Kopiert die Dateien aus dem entpackten Archiv an ihre Ziele |
| `ipfire-api-daemon.pl` | Startet die API für Monitoring-Clients |
| `ipfire-api-admin.pl` | Startet den lokalen Verwaltungsdienst für die WebGUI |
| `ipfire-api-clients.pl` | Legt Client-Token an, listet und widerruft sie |
| `api-admin.cgi` | API-Verwaltungsseite in der IPFire-WebGUI |
| `EX-ipfire-api-v2.menu` | Menüeintrag unter Dienste |
| `ipfire-api-v2` | Init-Skript zum Starten, Stoppen und Prüfen der Dienste |
| `IPFire/API -> ../API` | Verknüpft den Perl-Namensraum mit dem Modulordner |
| `AdminPage.pm` | Darstellung der API-Verwaltungsseite |
| `AdminProtocol.pm` | Lokales Nachrichtenformat zwischen CGI und Verwaltungsdienst |
| `AdminService.pm` | Lokale Verwaltung von Clients, Listenern und Dienstzustand |
| `Auth.pm` | Prüft Client-Token, Rollen und Widerrufe |
| `Backups.pm` | Listet Metadaten vorhandener Sicherungen auf |
| `Certificates.pm` | Liest WebGUI- und OpenVPN-Zertifikatsdaten |
| `Client.pm` | Verwaltet einzelne Verbindungen und Ereignisabos |
| `Config.pm` | Lädt Pfade, TLS- und Listener-Einstellungen |
| `DHCP.pm` | Liest die DHCP-Lease-Datenbank |
| `Diagnostics.pm` | Erfasst Nachbarn, Routen und Zertifikate im Hintergrund |
| `NetworkConfig.pm` | Liest DNS-Einstellungen und statische Hosts |
| `NetworkPolicy.pm` | Prüft erlaubte Client-Netze |
| `NetworkSettings.pm` | Validiert und speichert die Auswahl der Listener-Zonen |
| `OpenVPN.pm` | Lesender Status von Roadwarrior und Standorttunneln |
| `Pakfire.pm` | Liest Paketdaten, Update-Status und den Neustart-Hinweis |
| `Protocol.pm` | Ordnet JSON-Anfragen und Abos den API-Methoden zu |
| `Red.pm` | Erfasst den RED-/WAN-Verbindungsstatus |
| `RequestLimit.pm` | Begrenzt Anfragen pro Client-Token |
| `Server.pm` | Betreibt den TLS-Listener und die Ereignisschleife |
| `Services.pm` | Liest Dienst- und Add-on-Status, einschließlich USV-Werten |
| `Smart.pm` | Erfasst SMART-Laufwerksdaten im Hintergrund |
| `System.pm` | Liest Systemzustand, Schnittstellen, Verkehr und VLANs |
| `WebSocket.pm` | Verarbeitet WebSocket-Handshake und Frames |

[Etappen und Tests im Entwicklungslog](https://github.com/FMainz/IPFire-API-v2/blob/main/DEVELOPMENT_LOG_de.md)
