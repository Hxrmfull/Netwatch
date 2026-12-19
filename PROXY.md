**English** · [Русский](PROXY.ru.md)

# Telegram WEB proxy

## Monitor an existing proxy

The end-to-end check requires the system package `python3-cryptography`.

```bash
sudo bash install-vpn-stack.sh proxy adopt
sudo bash install-vpn-stack.sh proxy status
```

By default, Netwatch reads the existing `default` profile from `/etc/tproxy-server`. Use `--profile NAME` for a dedicated monitoring profile that already exists. The installer stores the profile as a systemd credential and restarts Netwatch alone.

Netwatch runs a full check every two minutes. It opens the HTTPS bridge and relay session, then verifies a Telegram reply. The report shows the stage, latency and consecutive failures. VPNBot shows the result in Netwatch. Proxy incident notifications follow the existing Netwatch alert settings.

`proxy probe` runs the same check once. For a check from another network, give it `--relay-config FILE --profiles FILE` with copies of the public hostname and the dedicated monitoring profile. Keep the profile file private.

## Install with a domain only

Use a Debian or Ubuntu x86-64 server running systemd. Point the domain's DNS at the server and allow inbound TCP ports 80 and 443. Use a hostname that nginx is not already serving.

```bash
sudo bash install-vpn-stack.sh proxy bootstrap --domain proxy.example.org
```

The installer verifies SHA-256 digests of pinned upstream source archives and the Go toolchain, then builds tproxy-server and MTProxy without root privileges. It installs dependencies, creates a separate nginx site, obtains and renews a Let's Encrypt certificate via Certbot, and enables Netwatch after checking that Telegram replies. The shared link is printed in an interactive terminal. Use `sudo bash install-vpn-stack.sh proxy link` to show it again.

## Check, upgrade or remove

```bash
sudo bash install-vpn-stack.sh proxy bootstrap --domain proxy.example.org --check
sudo bash install-vpn-stack.sh proxy upgrade
sudo bash install-vpn-stack.sh proxy remove --domain proxy.example.org
```

`--check` reads DNS, nginx configuration and local listeners without installing or writing files. Public reachability is checked during certificate issuance and the end-to-end probe.

Upgrade and removal require the ownership receipt created by the new `proxy bootstrap` command. Upgrade preserves settings and keys, checks for a Telegram response, and rolls back the binaries on failure. Use `--rebuild` to reinstall the same pinned revisions.

Removal stops the proxy and its Netwatch check, removes its installation files, and saves a private backup under `/var/backups`. Certificate files, Netwatch history and VPNBot are retained.

## Install a proxy with your own binaries

On a Linux host with systemd, install Netwatch first. Prepare the DNS record, an active HTTPS nginx virtual host with a valid certificate, and a loopback web application at `127.0.0.1:3000`. Add this line inside the selected HTTPS `server` block.

```nginx
include /etc/nginx/netwatch-telegram.conf;
```

Create that include as an empty file before reloading nginx. Download and verify the installer from the [release](https://github.com/Hxrmfull/Netwatch/releases/tag/v0.3.0). On Debian or Ubuntu, install `python3-cryptography`, `ca-certificates`, `iproute2`, `iputils-ping`, `mtr-tiny` and `nftables`. Supply trusted Linux builds of [tproxy-server](https://github.com/telegramdesktop/tproxy-server) and [MTProxy](https://github.com/TelegramMessenger/MTProxy). Set `RELAY_SHA256` and `MTPROXY_SHA256` to the corresponding build digests.

On a standalone node, use its own public hostname for the Netwatch TCP check. Replace `proxy.example.com` with that hostname in both commands. Skip the first command if an active Netwatch service is already configured.

```bash
sudo bash install-vpn-stack.sh install --node proxy --peer proxy.example.com --ports 443 --activate
sudo bash install-vpn-stack.sh proxy setup \
  --server proxy.example.com --base-path telegram \
  --nginx-include /etc/nginx/netwatch-telegram.conf \
  --relay-binary ./tproxy-server --relay-sha256 "$RELAY_SHA256" \
  --mtproxy-binary ./mtproto-proxy --mtproxy-sha256 "$MTPROXY_SHA256"
```

The setup command provisions the relay and MTProxy, configures the selected nginx location, and tests both the shared and first personal profiles before enabling monitoring.

For two hosts, run that command on the egress host first. Your existing VPN must forward a loopback TCP port on the entry host to the egress host's MTProxy via its loopback listener. On the entry host, use its own HTTPS hostname and nginx include, and replace the two `--mtproxy-*` options with `--forward-port 2398 --import-keys`. Enter the egress host credentials from `/root/tproxy/slots.key` and `/root/tproxy/legacy.secret` at the hidden prompts. Use the same slot count on both hosts. Netwatch leaves VPN routing to the existing VPN configuration.

## Connect VPNBot

Install or upgrade VPNBot with this installer. On each proxy host, enable the control socket for the group that can access it locally or through SSH.

```bash
sudo bash install-vpn-stack.sh proxy enable-key-control --group vpnbot
```

On the bot host, register the endpoint and socket. If the bot is on another host, add `--import-keys` to enter the same two credentials securely.

```bash
sudo bash install-vpn-stack.sh proxy register \
  --node local --server proxy.example.com --base-path telegram \
  --socket /run/netwatch-proxy/keys.sock
```

For a remote host, give the SSH account permission to connect to the remote control socket. Use a host key you already verified and forward the socket. Run the SSH command as the bot service account using its dedicated SSH configuration, and keep it active under systemd for persistent access.

```bash
ssh -NT -o StrictHostKeyChecking=yes -o ExitOnForwardFailure=yes \
  -L /run/netwatch-proxy-client/entry.sock:/run/netwatch-proxy/keys.sock entry
```

Create the parent `/run/netwatch-proxy-client` for the bot account before starting SSH. Register the forwarded socket with `--node entry --socket /run/netwatch-proxy-client/entry.sock`. Include `--server` and `--base-path` if users should also get a link for that endpoint. Register every host that serves the slot pool so the bot can confirm revocation on each. Both VPNBot instances need their own reachable socket paths in an HA deployment.

If both proxy hosts already run VPNBot HA with signed HTTPS requests between the instances, you can use that connection for key control. On each host, enable the control socket and register its local socket first. Then run the following command on each host. Add the peer's public hostname and base path if VPNBot should issue a link for it.

```bash
sudo bash install-vpn-stack.sh proxy register --node peer --ha-peer
```

The administrator's **Proxy keys** screen can issue, rotate and revoke keys and retry incomplete revocations. Issuing a key uses an existing free slot. Restoring a slot makes the old link usable again. Changing active slots can briefly reconnect users of the affected relay.
