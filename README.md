# ANIKA VPN client: connection and privacy core

This repository holds the part of the [ANIKA VPN](https://anikavpn.com) apps for Android and Windows that
handles your traffic: the code that starts the tunnel, builds its configuration, protects against leaks and
writes logs. It is published so that anyone can read what the app does with a connection.

ANIKA VPN is a privacy and security VPN service of Anika Holding LLC (Wyoming, USA).

- Website: https://anikavpn.com
- Downloads: https://anikavpn.com/download
- Privacy Policy: https://anikavpn.com/legal/privacy

## What is here

| Folder | What it does |
|---|---|
| `core-wrapper/` | A thin Go wrapper around the official [Xray-core](https://github.com/XTLS/Xray-core), used as a library without patches. The exact Xray-core version is pinned in `go.mod`. Also the Windows kill switch (`killswitch_windows.go`) and the server ping worker. |
| `shared/src/commonMain/.../xray/` | `ConfigBuilder`: turns a server entry of the subscription into the configuration the core runs. |
| `shared/src/commonMain/.../vpn/`, `shared/src/desktopMain/.../vpn/` | The VPN layer shared by both platforms and its Windows part (tunnel adapter, system-proxy mode, kill switch control). |
| `androidApp/.../vpn/` | The Android VPN service, its watchdog process, the boot rule and the quick settings tile. |
| `shared/src/.../logs/` | The app's log and `LogSanitizer`, which masks what a log line may contain. |
| `shared/src/.../subscription/` | Loading and parsing of the subscription (the server list). |
| `androidApp/src/main/AndroidManifest.xml` | Every permission the Android app asks for. |
| `gradle/libs.versions.toml` | Every third-party library of the app. |

## Protocols

The apps connect with VLESS + REALITY (Vision) over TCP, XHTTP and Hysteria2, all implemented by Xray-core.
The app never changes the protocol or encryption settings it receives for a server; it only adds its own
inbounds, routing rules and DNS settings around them (`ConfigBuilder`).

## What you can check in this code

- **The core's access log is off.** `ConfigBuilder` always writes `"access": "none"` into the core's log
  settings. The error log stays on the device.
- **Logs are masked before they are shown, copied or exported.** `LogSanitizer` replaces links, e-mail
  addresses, UUIDs, IP addresses, host names and long keys.
- **DNS and IPv6 stay inside the tunnel.** The tunnel takes the IPv4 and IPv6 default routes; on Windows the
  core's own filters block DNS queries outside the tunnel. With IPv6 switched off in the settings, IPv6 is
  blocked inside the tunnel, not sent around it.
- **Windows kill switch.** Windows Filtering Platform rules block traffic outside the tunnel while the tunnel
  restarts or is down (`core-wrapper/killswitch_windows.go`).
- **Local proxy ports listen on 127.0.0.1 only.** In VPN mode they need a random login made for each session. In
  the system-proxy mode of the Windows app the HTTP port has no login, because the Windows proxy setting cannot
  carry one: any program on the same computer can use that port while this mode is on. The SOCKS port keeps its
  login.
- **No analytics, advertising or crash-reporting SDK.** See `gradle/libs.versions.toml` for the complete list.
  The Google libraries in that list are used for Sign in with Google, for Google Play purchases and for the
  Play Integrity check of the free trial.
- **Server failure reports are optional.** The app sends a report about a server that failed to connect only
  after the user agrees; it carries no account, key or device identifier. The reporting code is not part of this
  repository.
- **What the app sends when it loads the server list** (`subscription/Fetch.kt`): app name and version, a
  hashed device identifier (used to count devices of a subscription), operating system name and version,
  device model and language.

## VPN servers

The VPN servers run without access logging. What the service records, and for how long, is listed in the
[Privacy Policy](https://anikavpn.com/legal/privacy).

## What is not here

This repository is published for review. It is not the complete app and does not build into one. The user
interface, account sign-in, the free trial, purchases, release scripts and the server side are not included;
some files here refer to classes of those parts (for example the trial traffic counter).

Server addresses and keys are never part of the app's code: they arrive in the user's subscription.

## License

Copyright (C) 2026 Anika Holding LLC.

The code in this repository is licensed under the GNU Affero General Public License v3.0 only (see `LICENSE`).

Third-party components keep their own licenses: Xray-core is MPL-2.0; Wintun (`core-wrapper/wintun/LICENSE.txt`)
is distributed under its own license; the other libraries are listed in `core-wrapper/go.mod` and
`gradle/libs.versions.toml`.

## Security reports

Please report a security problem privately through https://anikavpn.com/support, not in a public issue.
