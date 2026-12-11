# macsec-menubar

A menu bar app that answers "is my Mac safe on this network?" at a glance, and runs a full read-only security check on demand. Built for travelling: hotel Wi-Fi, a MiFi hotspot, a phone tether.

## The menu

| Line | Where it comes from |
|---|---|
| Network: Wi-Fi · 192.168.1.23 via 192.168.1.1 | default route, `ipconfig getifaddr`, `networksetup -listallhardwareports` |
| Router: Verizon MiFi (hotspot) · aa:bb:… | the router's own web page title, DHCP domain, `arp` |
| Public IP | https://myip.baldwinsung.com (through the system proxy settings) |
| Listening on the network: N ports | `netstat -an -p tcp` LISTEN sockets not on 127.0.0.1 / ::1 |
| Incoming connections | ESTABLISHED sockets to one of those listening ports, from another machine |
| Logged in remotely | `who` sessions with a remote host |
| Outgoing connections | the other ESTABLISHED sockets |
| Firewall: on, stealth on | `socketfilterfw` |

It refreshes every 60 s. The shield icon gets an exclamation mark when the firewall is off, something is connected in, or someone is logged in remotely.

**Run Security Check…** opens a report (Copy Report, Run Again) in six parts:

1. **Network**: interface, this Mac's IP, router IP + MAC + name, DHCP server and lease, DNS, public IP, VPN, other devices seen on the network (ARP).
2. **Listening**: each TCP port open to the network with the app (yours) or "(system service)" and the macOS service it belongs to (Remote Login, Screen Sharing, File Sharing, AirPlay…), ports on this Mac only, UDP.
3. **Who is connected**: incoming connections, local and remote login sessions, outgoing connection count and your apps that have them.
4. **macOS protection**: firewall + stealth + block-all, FileVault, SIP, Gatekeeper, automatic security responses (XProtect), macOS version, password after sleep.
5. **Sharing and discoverability**: AirDrop, guest user, automatic login, sharing services listening.
6. **Starts automatically**: non-Apple launch agents and daemons.

Every warning comes with a numbered suggestion at the end of the report.

## Read-only

It changes nothing and never asks for an admin password. As a normal user, `lsof` sees only your own processes, so system services are labelled "(system service)". macOS may ask for **Local Network** access the first time: that's for reading the router's web page title.

## Install

```
curl -fsSL https://raw.githubusercontent.com/baldwinsung/macsec-menubar/main/install.sh | bash
```

It downloads the latest release, checks its SHA-256, installs to /Applications and opens it. Or build from source (Xcode command line tools): `./build.sh`.

Releases are built by GitHub Actions on every push to main (`v<VERSION>.<commit count>`), signed with the same self-signed certificate as the other menu bar apps. **Help → Check for Updates** installs the latest release.

## License

MIT
