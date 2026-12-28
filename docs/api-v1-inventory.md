# API v1 inventory

This inventory compares the standalone [IPFire-API CGI](https://github.com/FMainz/IPFire-API/blob/15da30e7d60bbc1e3f078e32e1e345284e810c28/cgi-bin/api.cgi), the [compatibility CGI in this repository](../cgi-bin/api.cgi), and the [HA-IPFire v0.3.7 coordinator](https://github.com/FMainz/HA-IPFire/blob/v0.3.7/custom_components/ipfire/coordinator.py). HA-IPFire v0.3.7 is a historically verified example consumer of v1, not a requirement or target for API v2. API v2 is client-independent; define its scope by IPFire data and authorized administration, not by the needs of any one application.

## Monitoring

| API v1 data | HA-IPFire v0.3.7 use | v2 coverage |
| --- | --- | --- |
| `system` version, Pakfire and kernel version, architecture, hardware, virtualization, uptime, CPU counters, memory, root filesystem and SMART temperature/errors | System and resource entities | The `system.info` method and event require `status.read`. They cover release, uptime, kernel, hardware, CPU, memory, local filesystem and inode usage, dynamic block-device counters and SMART readings (legacy `/dev/sda` and per-device data), and MD RAID status. Compare the fields with the IPFire sources and account for sampling intervals. Pakfire version is available through `updates.status`. |
| `connection` state, start time, duration, profile, external IP and hostname | WAN status and connection details | The `red.status` method and event provide state, start time, duration, PPP profile, WAN IPv4 address, reverse-resolved hostname, active WAN interface and gateway. |
| `traffic` cumulative RED receive/transmit byte counters | RED totals and calculated rates | The `red.traffic` method and event require the `monitoring` role. The hardware check is to compare `rx_bytes` and `tx_bytes` with sequential `api.cgi` and v2 readings, accounting for traffic between samples. |
| `network` zone state and `network.interfaces` device names, byte counters and NIC hardware | Zone status and interface traffic | The `network.interfaces` method and event require `monitoring`. It also reports current IPv4 addresses with prefix lengths. Compare zone flags, device names and successive byte readings with `api.cgi` on IPFire, and compare the link details with sysfs and `ethtool`. |
| `dhcp.leases` | DHCP lease entities | The `dhcp.leases` method and event report the latest complete record per IPv4 address, including expired entries. |
| `services`, `addons` | Service and add-on entities | `services.status` and `addons.status` cover system services, installed add-ons and their individual service states. |
| `system.core_update`, `system.package_updates`, `system.reboot_required`, `updates.available` and `updates.operation` | Update count, update details, operation state and reboot indicator | `updates.status` reports available updates, their counts, native Pakfire activity and the reboot marker. |
| `system.disk.sda` disk I/O | No use verified in v0.3.7. | Available in `system.info.disk.devices` for detected block devices and partitions, with `disk.sda` retained as a compatibility alias. |
| Hardware sensors | No use verified in v0.3.7. | Available as `system.info.sensors` when `sensors -j` reports readings. |
| Static hosts and DNS | The HA-IPFire development checkout reads both. | `network.hosts` and `network.dns` expose the static host list and the DNS configuration. |
| Neighbors, routes and VLANs | No use verified in v0.3.7. | `network.neighbors`, `network.routes` and `network.vlans` expose IPv4 kernel tables and the zone VLAN configuration. |
| Certificates and UPS | No use verified in v0.3.7. | `certificates.status` exposes WebGUI and OpenVPN certificate metadata. `addons.status` includes UPS readings under `addons.apcupsd.ups`. |
| Backup inventory | No use verified in v0.3.7. | `backups.list` lists system, add-on and ISO backup metadata. |

## CGI operations

| API v1 action | HA-IPFire v0.3.7 use | Availability in the v2 project |
| --- | --- | --- |
| `connect`, `disconnect` | RED connection buttons | Compatibility CGI |
| `upgrade`, `reboot` | System update and router restart entities | Compatibility CGI |
| `create_backup`, `download_backup`, `delete_backup` | No use verified | Standalone v1 CGI |
| `dns_check_servers`, `dns_add_server`, `dns_edit_server`, `dns_toggle_server`, `dns_delete_server`, `dns_save_settings` | No use verified | Standalone v1 CGI |

Phase 7.1 covers all v1 read-only data. The foundational read-only methods and events in phase 7.2 are implemented; systematic v1 parity against the independent API contract, and the remaining field-level differences, still need verification. The CGI actions above still need a decision about their v2 scope and permissions.
