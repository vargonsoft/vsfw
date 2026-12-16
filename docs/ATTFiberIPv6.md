# IPv6 on AT&T Fiber: one /64 per network

AT&T Fiber gives IPv6 to the routers behind its gateway one /64 at a time. With
vsfw's usual setup, only one network gets IPv6: the main LAN. This page explains
why, and how to give IPv6 to your other networks too (a guest network, an IoT
VLAN, a WiFi network with its own subnet).

If you have only one LAN, you do not need any of this: the usual setup already
gives your LAN IPv6.

## What AT&T does

AT&T gives its gateway (the BGW320 and similar models) a /60. That is 16
/64 networks:

- the gateway keeps the first /64 for its own LAN side;
- it delegates the others to the routers behind it (with DHCPv6 prefix
  delegation), **one /64 per request**, up to about eight.

A router that asks for more than a /64 (a /60 or a /56) still gets a /64. So
setting "Delegated prefix length" to 60 does not help: vsfw would still get one
/64, and only the network with Prefix ID 0 would have IPv6.

The way to get more is to ask several times, once per network. Each request
is a separate *IA_PD* (Identity Association for Prefix Delegation) with its own
number, and the gateway answers each with a /64 of its own. That is what "One
/64 per network" does.

## Setting it up

1. **Interfaces > WAN**, IPv6 section:
   - IPv6 configuration: **DHCPv6**;
   - Delegated prefix length: **64**;
   - **One /64 per network**: on.
2. **Each LAN-side network** that should have IPv6 (Interfaces > the network),
   IPv6 section:
   - IPv6 configuration: **Track interface**, tracking the WAN;
   - **Prefix ID**: **0** for your main LAN, then **1, 2, 3...** for the
     others. Each network needs a different Prefix ID.
3. **Apply**.

The network with Prefix ID 0 gets its /64 as before, so its addresses do not
change. Each network with Prefix ID 1 or higher gets a /64 of its own a few
seconds after the apply.

The router advertisements and DHCPv6 on each network (Services > DHCPv6 &
RA) work as they do on the main LAN: devices there get
addresses from their network's /64.

## What to expect

- **The /64s are not in order.** The gateway hands them out from the top of
  its /60, skipping any already given out (for example `2001:db8:0:1f::/64`
  to the main LAN, then `…:1e::/64` and `…:1c::/64` to the next two
  networks). The Prefix ID
  only tells vsfw which request is for which network. Unlike with a larger
  delegated prefix, it does not pick the /64's number.
- **The prefixes stay the same.** The gateway grants each /64 for an hour, and
  vsfw renews it every half hour. vsfw keeps its leases on disk, so a restart
  of the firewall renews the same prefixes instead of asking for new ones.
- **If a prefix changes anyway** (a gateway reset, for example), the old one is
  advertised as deprecated for two hours, so devices move to the new one, as
  on the main LAN.
- **The log:** Status > Logs > Network shows each prefix granted, for
  example `vsfw-pd: got 2001:db8:0:1e::/64 for GUEST (Prefix ID 1, valid 3600 s)`.
  On the console: `journalctl -u vsfw-pd`.
- **Turning it off** (unticking "One /64 per network" and applying) gives the
  extra /64s back to the gateway.

## Troubleshooting

- **A network gets no IPv6, and the log shows "no prefix offered" or
  "status 6 NoPrefixAvail".** The gateway has none left to give. Other
  routers or devices behind it may hold some, or old leases from an earlier
  router may still count. They expire within an hour or so. Restarting the
  gateway clears them all.
- **Nothing in the log for vsfw-pd.** Check that the WAN uses DHCPv6 with a
  delegated prefix length above 0, that "One /64 per network" is on, and that
  the network tracks that WAN with a Prefix ID of 1 or more. Prefix ID 0 is
  served the usual way, not by vsfw-pd.
- **A network with a Prefix ID above 0 had IPv6 before you turned this on, and
  now has a different prefix.** That is expected: before, it shared the
  numbering of the main LAN's delegated prefix, which works only with
  delegated prefixes larger than a /64.

## How it works

The main LAN's /64 comes from systemd-networkd's DHCPv6 client, as before.
That client asks for one prefix only, so the other networks are served by a
separate service, `vsfw-pd`:

- it asks with an identity of its own (a DUID made from the machine's id),
  from a second link-local address on the WAN port (`fe80::7670:…`), so its
  requests and the networkd client's never mix;
- it sends one IA_PD per network (IAID `0x7670000N` for Prefix ID N), and
  renews (T1) and rebinds (T2) them;
- it puts `<prefix>::1/64` on each network's interface, with the lease's
  lifetimes. dnsmasq advertises the prefix from there.

## Tested

Against an AT&T Fiber gateway, with the firewall's own LAN prefix (Prefix ID
0, from systemd-networkd) unchanged throughout:

- one request with two IA_PDs got two different /64s; a request for a /60 got
  a /64;
- vsfw-pd got a /64 for one network, then for two networks at once, and the
  gateway routed traffic for a granted /64 back to the firewall (a ping to the
  internet from the network's address);
- renewing and rebinding kept the same prefix, and releasing gave it back.

Not yet tested: devices on a second network using its /64 end to end.
