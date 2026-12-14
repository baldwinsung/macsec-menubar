<p align="center">
  <img src="screenshots/banner.png" alt="MacSecMenuBar: is my Mac safe on this network?" width="100%">
</p>

<p align="center">
  <a href="https://github.com/baldwinsung/macsec-menubar/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/baldwinsung/macsec-menubar?color=2ea043"></a>
  <a href="https://github.com/baldwinsung/macsec-menubar/actions/workflows/build.yml"><img alt="Build" src="https://github.com/baldwinsung/macsec-menubar/actions/workflows/build.yml/badge.svg"></a>
  <img alt="macOS 13+" src="https://img.shields.io/badge/macOS-13%2B-000000?logo=apple">
  <img alt="Swift" src="https://img.shields.io/badge/Swift-native-F05138?logo=swift&logoColor=white">
  <img alt="Read-only, no sudo" src="https://img.shields.io/badge/read--only-no%20sudo-1f6feb">
  <a href="LICENSE"><img alt="MIT License" src="https://img.shields.io/badge/license-MIT-8957e5"></a>
</p>

**Is my Mac safe on this network?** A tiny native macOS menu bar app that
answers that at a glance, and runs a full **read-only** security check
whenever you ask. Built for travelling: hotel Wi-Fi, airport lounges, a MiFi
hotspot, a phone tether.

```bash
curl -fsSL https://raw.githubusercontent.com/baldwinsung/macsec-menubar/main/install.sh | bash
```

| Glance at the menu | Run the full check (⌘R) |
|:---:|:---:|
| <img src="screenshots/macsec-menubar.png" width="420" alt="Mock-up of the menu: network, router, public IP, listening ports, outgoing connections and firewall state"> | <img src="screenshots/report.png" width="420" alt="Mock-up of the security check window: network, listening, connections, protections and suggestions"> |

<sub>Mock-ups with made-up values.</sub>

## ✨ What you get

| | |
|---|---|
| 📡 **Where you are** | Network, your IP, the router or hotspot by name, IP and MAC, and the public IP the internet sees |
| 👂 **What's listening** | Every port other devices on this network could connect to, and what's behind it |
| 🔌 **Who's connected** | Incoming connections, remote logins, and each app's outgoing connections, system services included |
| 🔥 **Your defences** | Firewall and stealth mode right in the menu; FileVault, SIP, Gatekeeper and more in the full check |
| 💡 **What to do** | Every warning comes with a plain-English fix |
| 🤫 **No snooping** | No analytics, no admin password, changes nothing |

The shield turns into ⚠︎ when the firewall is off, something is connected
**in**, or someone is logged in remotely.

> ⚠️ **Disclaimer:** This software is provided "as is", without warranty of any kind. The author(s) are not liable for any damages or issues arising from the use of this software. Use at your own risk. See [LICENSE](LICENSE) for full details.

> 🤖 **AI Disclosure:** This project was created with assistance from [Claude](https://claude.ai) by Anthropic.

---

## 📦 Install / upgrade

```bash
curl -fsSL https://raw.githubusercontent.com/baldwinsung/macsec-menubar/main/install.sh | bash
```

Downloads the latest [release](https://github.com/baldwinsung/macsec-menubar/releases),
checks its SHA-256, quits the running app, installs to `/Applications` and
opens it. **Help → Check for Updates…** does the same from the menu.

From source (needs Xcode command line tools: `xcode-select --install`):
`git clone https://github.com/baldwinsung/macsec-menubar.git && cd macsec-menubar && ./build.sh`

## 🔍 Run Security Check… (⌘R)

Opens a report you can copy or re-run, in six parts. Every ⚠️ and ❌ comes
with a numbered, plain-English suggestion at the end.

| | Section | What it checks |
|---|---|---|
| 📡 | **1. Network** | Interface, this Mac's IP, router IP + MAC + name, DHCP server and lease, DNS, public IP, VPN, other devices seen on the network (ARP) |
| 👂 | **2. Listening** | Each TCP port open to the network, with the app or macOS service behind it (Remote Login, Screen Sharing, File Sharing, AirPlay…); ports on this Mac only; UDP |
| 🔌 | **3. Who is connected** | Incoming connections, local and remote login sessions, outgoing connections and the apps holding them |
| 🔒 | **4. macOS protection** | Firewall + stealth + block-all, FileVault, SIP, Gatekeeper, automatic security responses (XProtect), macOS version, password after sleep |
| 📣 | **5. Sharing and discoverability** | AirDrop, guest user, automatic login, sharing services listening |
| 🚀 | **6. Starts automatically** | Non-Apple launch agents and daemons |

## 📋 The menu, line by line

It refreshes every 60 seconds.

| Line | Where it comes from |
|---|---|
| Network: Wi-Fi · 192.168.1.23 via 192.168.1.1 | default route, `ipconfig getifaddr`, `networksetup -listallhardwareports` |
| Router: … (hotspot) · aa:bb:… | the router's own web page title, DHCP domain, `arp` |
| Public IP | https://myip.baldwinsung.com, asked directly and through the system proxy settings; two lines when the answers differ. If direct is blocked, also asks https://1.1.1.1/cdn-cgi/trace through the proxy |
| Listening on the network | `nettop` (else `netstat`, else `lsof`) LISTEN sockets not on 127.0.0.1 / ::1 |
| Incoming connections | ESTABLISHED sockets to one of those listening ports, from another machine |
| Logged in remotely | `who` sessions with a remote host |
| Outgoing connections | the other ESTABLISHED sockets, not counting this app's own; repeats to the same address show once with ×N |
| Firewall | `socketfilterfw` |

**Copy Summary** (⌘C) puts those lines on the clipboard, handy for pasting
into a chat or a ticket.

## 👀 Read-only, by design

It **changes nothing** and **never asks for an admin password**. It only
reads what macOS already shows any user: `nettop`, `netstat`, `lsof`, `ifconfig`,
`socketfilterfw`, `fdesetup`, `csrutil`, `spctl` and friends.

- TCP connections come from `nettop`, which names every process. If it and
  `netstat` give nothing, `lsof` shows only your own apps, and the menu says so.
- macOS may ask for **Local Network** access the first time. That's only to
  read the router's web page title, so it can tell you *which* hotspot you're on.

Fixing what it finds is up to you. For example, the most common finding:

```bash
sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on --setstealthmode on
```

## 🔧 Builds and releases

GitHub Actions builds every push to `main` on macOS (`v<VERSION>.<commit count>`),
signed with the same self-signed certificate as the other menu bar apps.

More menu bar apps: [proxy-menubar](https://github.com/baldwinsung/proxy-menubar),
[toner-menubar](https://github.com/baldwinsung/toner-menubar),
[windowlayout-menubar](https://github.com/baldwinsung/windowlayout-menubar).

## 📄 License

MIT
