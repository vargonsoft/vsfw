# vsfw

A pfSense-style web UI and config manager for a Debian 13 firewall.

vsfw keeps one config file (`/etc/vsfw/config.toml`) and generates the system
files that implement it: nftables (firewall and NAT), systemd-networkd
(interfaces, DHCP client, IPv6 prefix delegation), dnsmasq (DNS, DHCP, DHCPv6,
router advertisements), ddclient (dynamic DNS) and miniupnpd (UPnP/NAT-PMP).
It can import a pfSense `config.xml` and reports anything it can't carry over.

## Status

- Working: importer, generators, web UI, staging of generated files; any
  number of WAN/LAN interfaces, VLANs, and host/network/port aliases.
- Not yet: loading staged files into the running system (with automatic
  rollback), multi-WAN failover, PPPoE, VPNs, URL aliases.

## Commands

```sh
vsfw import config.xml --map vtnet1=ens18 --map vtnet0=ens19 -o /etc/vsfw/config.toml
vsfw generate -c /etc/vsfw/config.toml -o /tmp/out   # write files under /tmp/out, apply nothing
vsfw passwd admin -c /etc/vsfw/config.toml            # set a password, read from stdin
vsfw serve                                            # HTTPS on the configured web UI port
```

## Development

Build and test on the Debian dev VM (`cargo test`, `cargo build`). For local
testing, `vsfw serve --dev-http --listen 127.0.0.1:8443` serves plain HTTP on
loopback only; reach it through an SSH tunnel:

```sh
ssh -N -L 18443:127.0.0.1:8443 fwdev.example.net
```

Tests use `tests/fixtures/pfsense-sample.xml`, a synthetic config. Never commit
a real pfSense backup: it holds password hashes and keys.
