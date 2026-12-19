**English** · [Русский](README.ru.md)

<p align="center"><img src="assets/icon.png" width="104" alt=""></p>
<h1 align="center">Netwatch</h1>
<p align="center">Linux VPN diagnostics and 3x-ui management through VPNBot.</p>

<p align="center">
  <a href="https://github.com/Hxrmfull/Netwatch/releases/latest"><img alt="Release" src="https://img.shields.io/github/v/release/Hxrmfull/Netwatch"></a>
  <a href="https://github.com/Hxrmfull/Netwatch/releases"><img alt="Downloads" src="https://img.shields.io/github/downloads/Hxrmfull/Netwatch/total"></a>
  <img alt="System: Linux" src="https://img.shields.io/badge/system-Linux-blue">
</p>

![Netwatch installer commands](docs/screenshot.png)

## Download

| File | Version |
| --- | --- |
| [Linux installer](https://github.com/Hxrmfull/Netwatch/releases/latest/download/install-vpn-stack.sh) | Latest |
| [SHA-256 checksum](https://github.com/Hxrmfull/Netwatch/releases/latest/download/install-vpn-stack.sh.sha256) | Latest |

```bash
release=https://github.com/Hxrmfull/Netwatch/releases/download/v0.4.1
curl -fLO "$release/install-vpn-stack.sh" &&
curl -fLO "$release/install-vpn-stack.sh.sha256" &&
sha256sum -c install-vpn-stack.sh.sha256 &&
bash install-vpn-stack.sh --help
```

## What it does

- Collects IPv4 and IPv6 probes, incident history, and local 3x-ui and Xray diagnostics.
- Supports a fresh VPNBot or an upgrade of an existing deployment under `/opt/vpnbot`.
- Adds up to 32 panels to one VPNBot. Administrators can manage clients and read or export each node's report.
- Sends reports to one or two VPNBot receivers. A node retains its local history during an upload outage.
- Installs Telegram WEB proxies and checks that Telegram replies through them. VPNBot can issue, rotate and revoke proxy keys.

## Install

Requires Linux with systemd and Python 3.10+. Install `python3 ca-certificates qrencode openssh-client` on a Debian or Ubuntu bot host. On a panel host install `python3 ca-certificates iproute2 iputils-ping mtr-tiny openssh-server`. Install 3x-ui separately.

### 1. Prepare VPNBot

On the bot host, use one of these commands. A new bot prompts for the token from BotFather.

```bash
sudo bash install-vpn-stack.sh bot --admin-id YOUR_TELEGRAM_ID
# Or upgrade an existing VPNBot.
sudo bash install-vpn-stack.sh upgrade-bot
```

For report uploads, add the following to the bot host's HTTPS nginx server block, then check it with `sudo nginx -t` and reload nginx. VPNBot's receiver listens on loopback.

```nginx
location ^~ /netwatch-reports/ {
    client_max_body_size 1m;
    proxy_connect_timeout 3s;
    proxy_read_timeout 10s;
    access_log off;
    proxy_pass http://127.0.0.1:18097;
}
```

### 2. Pair a panel over SSH

Run on the primary VPNBot host. The installer needs existing SSH key access
to the panel and, for HA, the standby. Use root or an administrator who can
run `sudo -n /usr/bin/python3`. Both bot hosts must reach the panel host over
SSH, and the panel must be able to upload reports to their HTTPS receivers.

```bash
sudo --preserve-env=SSH_AUTH_SOCK bash install-vpn-stack.sh pair \
  --node edge-3 --title 'Edge 3' \
  --panel-ssh admin@panel.example.org \
  --primary-report-base https://bot-a.example.org \
  --standby-ssh admin@bot-b.example.org \
  --standby-report-base https://bot-b.example.org \
  --tls-name panel.example.org
```

Omit both standby options for a single bot host. Specify nonstandard SSH
ports with `--panel-ssh-port` and `--standby-ssh-port`. Omit `--tls-name`
for a loopback HTTP panel. For nonstandard panel installations, provide its
loopback URL using `--panel-url`. The usual 3x-ui port and base path are discovered.

Compare each SSH fingerprint against `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`
from a trusted console. Enter the management token and optionally a separate
diagnostic token. The installer configures restricted tunnels, registers
the panel, installs Netwatch, and waits for the first report on each bot host.
The command expects a new panel ID and a host without Netwatch already installed.

### Manual registration over an existing protected channel

On the bot host, run the following. Enter a reachable 3x-ui API URL and its management token. Use verified HTTPS or a loopback address through a protected tunnel. For a loopback HTTPS connection, `--tls-name` can specify the certificate hostname.

```bash
sudo bash install-vpn-stack.sh register --node edge-1 --title 'Edge 1'
```

Save the report token it prints. The panel management token stays on the bot host.

#### Install Netwatch on the panel host

Substitute your VPN peer, its monitored TCP ports and your bot's HTTPS hostname.

```bash
sudo bash install-vpn-stack.sh node --node edge-1 \
  --peer vpn.example.org --ports 443,8443 \
  --report-url https://bot.example.org/netwatch-reports/edge-1
```

The installer prompts for the local panel URL, a diagnostic token and the report token. Open the panel's **Clients** menu and check **Status → Reports from connected servers** after about a minute. Repeat the registration and installation with a unique ID for each panel.

For HA, register the panel on both bot hosts with the same ID and report token. Pass a second `--report-url` on the Netwatch host. Use `revoke --node edge-1` on each bot host to disconnect it.

## Telegram WEB proxy

See the [proxy guide](PROXY.md) for a fresh installation, monitoring and key management.

## TCP header capture between servers

For connection diagnostics, install `tcpdump` and run the command on both nodes. On each node use the other node’s IPv4 address and the same TCP port. The example uses a documentation address.

```bash
sudo bash install-vpn-stack.sh capture --peer 192.0.2.10 --port 443
umask 077
sudo python3 /usr/local/lib/netwatch-packet-capture.py --export-seconds 300 > capture.jsonl
```

A separate service keeps SYN, SYN-ACK and RST metadata locally for up to seven days, capped at 150,000 rows. It does not store traffic payloads. Synchronize the clocks and compare exports from the same observation window.

## Build from source

```bash
python3 deploy/build-netwatch-installer.py install-vpn-stack.sh
```

The builder prints the SHA-256 digest. Use `install` to install standalone Netwatch, or `--help` to list the installer commands.

[Changelog](CHANGELOG.md)
