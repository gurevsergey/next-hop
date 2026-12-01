# next-hop

`hop` is a small command-line front end for [sing-box](https://sing-box.sagernet.org/) on Linux, written in Rust.
It turns a subscription link into a list of exit locations and lets you switch between them,
route individual apps and sites, and keep the whole thing running as a systemd user service.

```console
$ hop warsaw
→ 🇵🇱 Warsaw, Poland

$ hop rule tun firefox oulu
added: app  firefox                  tun → 🇫🇮 Oulu, Finland

$ hop off
main route direct, still through tunnel:
  app  firefox                  tun → 🇫🇮 Oulu, Finland
```

## What it does

- **Locations by name.** `hop de`, `hop berlin`, `hop germany`, `hop 12` — country code, city, country or
  number. Typos are forgiven, and `hop` with no arguments opens an `fzf` picker.
- **No reconnects on switch.** Location and on/off are sing-box selectors flipped over the Clash API,
  so the config and the tunnel interface stay as they are.
- **Per-app and per-site routing.** Send a program, a domain, a subnet or a whole `geosite-*` / `geoip-*`
  rule-set through a given location, directly, or nowhere. `tun` rules keep working while the main route is direct.
- **Latency and failover.** `hop ping`, `hop fastest`, and a timer that moves you to a live server
  in the same country when the current one stops answering.
- **Subscription updates.** Hourly in the background; the service restarts only when servers or keys
  actually change.
- **Kill switch.** An nftables table that rejects everything outside the tunnel and the LAN.
- **DNS that follows the traffic.** Each rule resolves through the same path it routes through;
  chosen domains can stay on your router's resolver.
- **Desktop bits.** Fish completions, a Waybar module and a rofi menu.

## Requirements

- Linux with systemd (user services)
- Rust 1.89+ and Cargo to build; the result is a single binary of about 3 MB
- `sing-box` at `/usr/bin/sing-box` — developed against 1.14; older releases may reject the generated config
- Optional: `fzf` (picker), `rofi` and `notify-send` (desktop menu and notifications), `nftables` and polkit (kill switch)

## Install

```sh
git clone https://github.com/gurevsergey/next-hop.git
cd next-hop
./install.sh
```

`install.sh` runs `cargo build --release --locked`, then copies `hop` to `~/.local/bin` and the fish
completions to `~/.config/fish/completions`.
Systemd units are written by `hop` itself on first start.

## Quick start

```sh
hop sub 'https://example.net/your-subscription'   # save the link
hop update                                        # fetch the locations
hop fastest                                       # connect to the quickest one
hop status
```

Supported subscription formats: a base64 or plain list of `vless://`, `vmess://`, `trojan://`, `ss://`
and `hysteria2://` links, or a ready sing-box JSON with `outbounds`.

## Commands

| Command | What it does |
|---|---|
| `hop` | pick a location in `fzf` |
| `hop <N\|query>` | connect by number, country code, city or country |
| `hop fastest [query]` | measure and connect to the quickest location |
| `hop ping [query]` | latency of all locations, or of one country/city |
| `hop toggle` | on/off, back to the last location |
| `hop off` | main route direct; `tun` rules keep working |
| `hop stop` | stop everything, kill switch included |
| `hop status` | service state and external IP |
| `hop list` | locations with the last measured latency |
| `hop log` | follow the sing-box log |
| `hop sub <url>` / `hop update` | save the subscription link / refresh locations |
| `hop auto [on\|off]` | hourly subscription update |
| `hop boot [on\|off]` | start at login |
| `hop killswitch [on\|off\|install]` | block traffic outside the tunnel |
| `hop rule …` | routing rules, see below |
| `hop preset [name]` | ready-made rule bundles: `ads`, `ru`, `ru-gov`, `ru-banks` |
| `hop sets [search]` | search `geosite-*` / `geoip-*` rule-sets |
| `hop config [key value]` | show or change settings |

## Rules

```sh
hop rule direct|tun|block [app|site|ip|set] <value> [location]
```

The type is guessed when omitted. A `tun` rule goes through the given location, or through the main one.

```sh
hop rule tun chrome oulu            # Chrome via Oulu, even after `hop off`
hop rule direct telegram-desktop    # an app, by process name
hop rule direct example.com         # a domain and its subdomains
hop rule direct 192.0.2.0/24        # a subnet
hop rule block geosite-category-ads-all
hop rule list
hop rule rm 2
```

Rule-sets come from [SagerNet/sing-geosite](https://github.com/SagerNet/sing-geosite) and
[SagerNet/sing-geoip](https://github.com/SagerNet/sing-geoip); any `.srs` URL works too.

## Settings

| Key | Default | Meaning |
|---|---|---|
| `local_dns` | empty | domains resolved by your router instead of the tunnel, comma-separated |
| `remote_dns` | `1.1.1.1` | DoH server for everything else, or `local` to use the router for all names |
| `ipv6` | `off` | return IPv6 addresses |
| `failover` | `on` | switch to another server of the same country when the current one dies |
| `log` | `warn` | sing-box log level |

```sh
hop config local_dns corp.lan,home.arpa
```

### Subscription TLS

Imported share links and sing-box JSON cannot set `tls.insecure`. Updates report
how many profiles requested it. Rendering also protects cached profiles from older
versions. After installing this version, run `hop reload` to re-render a running tunnel from
its existing cache, then `hop update` to refresh it. A change from a cached insecure setting triggers reconfiguration.

For a private CA, verify the CA independently and add a local `tls_trust` entry in
`~/.config/hop/state.json` while hop is idle. Match the exact profile, server, port
and TLS name. Use an absolute path readable by the service. Run `hop reload` to apply
the updated trust settings. Certificate and hostname verification remain enabled.

```json
{
  "tls_trust": {
    "office": {
      "server": "vpn.example.org",
      "port": 443,
      "server_name": "vpn.example.org",
      "ca_file": "/etc/hop/office-ca.pem"
    }
  }
}
```

## Kill switch

```sh
hop killswitch install   # prints the three `sudo install` commands to run once
hop killswitch on
```

The install step places an nftables ruleset, a system unit and a polkit rule that lets your user
start and stop that one unit without a password. Review the generated files in
`~/.config/hop/killswitch/` before running the printed commands.

## Waybar

```jsonc
"custom/hop": {
    "exec": "~/.local/bin/hop waybar",
    "return-type": "json",
    "interval": 10,
    "signal": 9,
    "on-click": "~/.local/bin/hop menu",
    "on-click-right": "~/.local/bin/hop toggle"
}
```

`hop` sends `SIGRTMIN+9` to Waybar after every switch, so the module updates at once. It does so only when
`~/.config/waybar/modules.jsonc` contains this module with `"signal": 9`. The module exposes the CSS
classes `on`, `rules` and `off`.

## How it works

`hop` renders one sing-box config with a `tun` inbound named `next-hop`, an outbound per location and
two selectors: `location` (which server) and `main` (that server or `direct`). Switching is a Clash API
call to `127.0.0.1:9097`; the config is rewritten and the service restarted only when rules, settings or
the server list change. Private networks are excluded from the tunnel by routes, and QUIC is rejected so
browsers fall back to TCP immediately. The tunnel gets an IPv6 address only when IPv6 is enabled in the kernel.

## Files

| Path | Contents |
|---|---|
| `~/.config/hop/state.json` | subscription link, rules, settings, API secret — mode `600` |
| `~/.config/hop/servers.json` | parsed locations with their keys — mode `600` |
| `~/.config/hop/config.json` | generated sing-box config — mode `600` |
| `~/.config/systemd/user/hop*.{service,timer,path}` | units written by `hop` |

## Uninstall

```sh
hop stop
systemctl --user disable --now hop.service hop-update.timer hop-watch.timer hop-reload.path
rm ~/.local/bin/hop ~/.config/fish/completions/hop.fish ~/.config/systemd/user/hop*
rm -r ~/.config/hop ~/.config/systemd/user/hop.service.d 2>/dev/null
```

If the kill switch was installed, also remove `/etc/hop`, `/etc/systemd/system/hop-killswitch.service`
and `/etc/polkit-1/rules.d/50-hop-killswitch.rules`.

## Development

```sh
cargo test
cargo build --release
```

| Module | Contents |
|---|---|
| `main.rs` | command-line interface and commands |
| `subscription.rs` | share links and sing-box JSON → outbounds |
| `config.rs` | the generated sing-box config |
| `rules.rs` | routing rules, presets, rule-sets |
| `names.rs` | location names and lookup by query |
| `api.rs` | Clash API client and downloads |
| `units.rs` | systemd units, kill switch files, notifications |
| `state.rs`, `net.rs`, `util.rs` | state file, IP network arithmetic, helpers |

## License

[MIT](LICENSE)
