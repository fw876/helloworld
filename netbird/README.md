# NetBird for QWRT

The build uses the [NetBird v0.86.1 sources](https://github.com/netbirdio/netbird/releases/tag/v0.86.1).
The commands below assume this feed is installed as `ssr`.
Select the packages in menuconfig before building.

| Package | Purpose |
| --- | --- |
| `netbird` | WireGuard client and procd service |
| `netbird-firewall` | Shared firewall helper selected by the client and server |
| `luci-app-netbird` | VPN → NetBird, including the client dependency |
| `luci-i18n-netbird-zh-cn` | Simplified Chinese translations |
| `netbird-server` | Optional combined management, signal, relay and STUN server with SQLite |

```sh
make -j24 package/feeds/ssr/netbird/compile
make -j24 package/feeds/ssr/luci-app-netbird/compile
```

## Connect the router

Both services are disabled on a fresh installation. Enable the client in LuCI and
apply the change. Choose one of these ways to join a network.

* **Log in with a NetBird account** opens the device authorization flow. Leave
  the management URL blank for NetBird Cloud. Sign in on the identity provider
  page and verify the device code. Click **Continue login** if the LuCI page
  was reloaded while approval was pending.
* **Setup key / Reconnect** uses the default profile. Supply the server URL and
  a setup key on first registration. An existing registration can reconnect
  without entering the key again.
* **Join local network** is available while the local server is running and
  the client is disconnected. LuCI requests a key from this router automatically.

The account flow uses the separate `luci-account` profile. Only one client profile
is active at a time. Switching the client to NetBird Cloud leaves the local
server running. Each server has its own set of peers.

## Host a network on the LAN

Install `netbird-server`, enable it in LuCI and apply the settings. The server
binds to the IPv4 address of the `lan` interface. The defaults are TCP 33073 for
management, signal and relay, and UDP 3478 for STUN. LAN mode leaves WAN
input closed.

Use the displayed HTTP management URL on clients in a trusted LAN. The root
path returns 404. The package provides administration in LuCI and does not
bundle a separate web dashboard. **Generate setup key** issues a one-time key
valid for one hour. Enter the URL and key on another device. If the LAN
address or management port changes, update the URL on clients.

## Public access and certificates

Enable **Public HTTPS access** in the local server settings. Select the domain
clients will use. The list combines enabled DDNS services and removes duplicate
hostnames. Only the selected hostname is advertised to peers. Point DNS at the
router and forward the configured ports if it sits behind another router.

The server uses [acme.sh 3.1.8](https://github.com/acmesh-official/acme.sh/tree/3.1.8)
and Let's Encrypt DNS-01. Give the DDNS account permission to update TXT records.
The adapter uses the credentials of the matching enabled service. The provider
must support TXT updates with those credentials.

| DDNS service | Credentials in ddns-scripts |
| --- | --- |
| Aliyun, DNSPod, GoDaddy, Porkbun, Amazon Route 53 | Key or token ID and secret |
| Cloudflare v4 | Username `Bearer` and API token, or email and global API key |
| DuckDNS, deSEC, Gandi LiveDNS | Service token or API key in the password field |

The certificate service checks every 12 hours, follows the renewal time
recorded by acme.sh and retries errors after an hour. It validates the chain,
hostname and key before replacing the active PEM. A failed renewal leaves
the existing certificate in place. An invalid certificate prevents public
startup. For other providers, turn off automatic issuance and install a PEM
containing the full chain followed by the unencrypted key at
`/etc/netbird-server/tls/<lowercase-domain>.pem` with mode 0600. Run
`/etc/init.d/netbird-server reload` after replacing it.

Once HTTPS is ready, the package writes `netbird_management` (TCP) and
`netbird_stun` (UDP) WAN input rules to `/etc/config/firewall`. Turning public
access off removes these rules. LuCI and its HTTPS listener are independent.
Enter the HTTPS URL including the port in the NetBird client. To access the
initial administrator account, use HTTPS for LuCI and expand **How do I sign
in to this server?**. Only grant NetBird write access to trusted administrators.
The initial password stays on the router after a password change.

## LAN devices reaching peers

The management server coordinates clients. To send packets from the router,
enable its client and join the network too. On firewall4 systems, **Allow LAN
devices to reach NetBird peers** enables IPv4 forwarding and masquerading
from the `lan` subnet to the connected `wt0` prefix. The option defaults to off.
Peers see the router's NetBird IP. No LAN route is published to remote peers.
The client tracks kernel route changes for `netbird_lan` and `netbird_masq`
in `/etc/config/firewall`. Networks advertised by other peers stay outside
these rules.

## State and maintenance

* Client and server UCI files are `/etc/config/netbird` and `/etc/config/netbird_server`.
* Client profiles are under `/root/.config/netbird/`. Server data is under
  `/etc/netbird-server/`. Keep backups private and preserve both directories
  during upgrades. Avoid cloning a live identity into a firmware image.
* The build generates `/lib/upgrade/keep.d/netbird` and
  `/lib/upgrade/keep.d/netbird-server` from the package conffiles. These
  directories cover profiles, databases, the TLS bundle and ACME account.
  QWRT's base-files keeps `/etc/config/`, including DDNS and firewall settings.
  Verify the paths with `sysupgrade -l`, use a configuration-preserving upgrade
  and include the packages in the new image. Treat the backup as a secret.
* The first start creates an owner on loopback before opening the network listener.
  The owner password and LuCI API authorization header remain in the server
  directory. The initial API token lasts 365 days. Renew it before expiry using
  the local NetBird API and update the root-only `authorization` file.
* The client detects the active `inet fw4` table even when legacy iptables tools
  are present. Inspect `netbird status` and `nft list tables` after connecting.
