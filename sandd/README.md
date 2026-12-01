# sandd: SAND v2 for FRR

SAND (Stateful Asymmetric Network Discovery) is a link-state routing protocol
for networks whose links may work in only one direction. Each router reports
the links it *hears*, every record has exactly one writer, and routes are
computed on the directed graph, so traffic can follow paths made entirely of
one-way links. The protocol is specified in the SAND v2 design document.

## Quick start

```
router sand
 router-id 10.255.0.1
 network 10.255.0.1/32
 network 2001:db8:ff::1/128
exit
!
interface eth1
 sand
exit
interface eth2
 sand
 sand cost 50
exit
```

Enable it in `/etc/frr/daemons` with `sandd=yes`. sandd needs zebra.

## Commands

| Command | Where | Meaning |
| --- | --- | --- |
| `router sand` | config | Start SAND |
| `router-id A.B.C.D` | router | Router ID (default: zebra's) |
| `network PREFIX [metric N]` | router | Advertise an IPv4 or IPv6 prefix |
| `redistribute <ipv4\|ipv6> SOURCE [metric N] [route-map NAME]` | router | Advertise routes from another source: connected, static, kernel, ospf, ospf6, bgp, isis, rip, ripng, eigrp, babel, openfabric and others built into FRR |
| `redistribute-limit (1-1000000)` | router | Most redistributed prefixes to advertise (default 10000); `network` prefixes are not counted |
| `lifetime (300-65535)` | router | Record lifetime in seconds (default 3600) |
| `summary-interval (5-6553)` | router | Seconds between Summaries (default 60) |
| `silent [hold (60-65535)]` | router | Emissions control: stop transmitting; others keep routes to us for `hold` seconds |
| `sand` | interface | Run SAND here (interface needs an IPv4 address) |
| `sand cost (1-65535)` | interface | Cost of links heard on this interface (default 10) |
| `sand hello-interval (1-6553)` | interface | Default 10 s |
| `sand hold-time (3-6553)` | interface | Default 40 s |
| `sand miss-penalty <percent (1-10000)\|add (1-65535)\|exponential (2-16)>` | interface | How much each missed Hello raises a link's metric: a percentage of the clean metric (default 100), a fixed amount, or a factor |
| `sand recovery-time (0-3600)` | interface | Seconds a link heard here must be loss-free before its metric is lowered again (default 30; 0 lowers at once) |
| `show sand [interface\|neighbor\|database [detail]\|topology\|route\|redistribute] [json]` | view | State |
| `debug sand <packet\|flood\|spf\|zebra\|events\|multicast\|all>` | enable/config | Debugging |

## Notes

- Transport is UDP port 1000 to 224.0.0.69 with TTL 1, so every SAND
  interface needs an IPv4 address. IPv4 and IPv6 prefixes are both routed.
- Next hops over one-way links never answer ARP or ND, so sandd installs
  permanent neighbor entries from the Interface records it learns and marks
  next hops `onlink`. Routes appear in the kernel as `proto 199`.
- Dead links are noticed early: every missed Hello raises the link's
  metric (by default x2, x3, ...; see `sand miss-penalty`) and the
  increase is flooded at once, so traffic
  moves off a failing link before its hold time runs out. Metrics come
  back down only after `sand recovery-time` seconds without loss, in one
  update. Lost links, metric increases and withdrawals skip the
  origination and flood delays and trigger route computation within
  0.2 s. An interface leaving SAND sends a goodbye (Hello with hold time
  0) so its listeners drop the link immediately.
- Host routes to every remote SAND interface's IPv4 address are installed
  so that replies take the return path instead of the connected route.
- Redistributed routes carry metric 0 unless `metric` or a route-map
  `set metric` says otherwise. Route-maps can match `ip address`,
  `ip address prefix-list`, `ipv6 address`, `ipv6 address prefix-list`,
  `metric` and `tag`, and can `set metric` (absolute, `+N` or `-N`).
  A route-map that is named but not defined denies everything.
- Every SAND router floods its prefixes to the whole network, so keep
  redistribution small on slow links. `redistribute-limit` protects
  against an accidental full BGP table.
- Other daemons can `redistribute sand`.
- No authentication yet. Run only where every transmitter is trusted.

## Multicast

`multicast` under `router sand` lets pimd run unmodified PIM over SAND
interfaces, including links that only carry traffic one way:

- **RPF.** A reverse SPF gives, for every router, the last hop of its
  path to us. sandd installs it in zebra's multicast RIB for every IPv4
  prefix it knows (`show ip route mrib`), and a blackhole for prefixes
  with no reverse path, so pimd never falls back to the unicast route,
  which points the wrong way. Configure pimd with
  `rpf-lookup-mode lower-distance`: SAND-only prefixes then use the
  multicast route, and at borders OSPF (110) beats SAND (112).
- **Relay.** sandd captures the PIM packets pimd sends out of each SAND
  interface and relays them, unicast over SAND's forward routes, to every
  router heard there that does not hear us. The receiving sandd checks
  the relay against its LSDB and hands the packet to pimd through zebra
  (opaque message), as if it had arrived on that interface. pimd needs
  `pimd/pim_sand.c` for this; zebra and lib need nothing.
- **Unicast PIM** (Graft, BSMs to new neighbors) to a link neighbor leaves
  through a permanent neighbor entry sandd installs for every router it
  hears.
- **Silent routers.** For a downstream router that goes silent, the
  upstream sandd re-injects its last Hello and Join/Prune packets every
  third of their holdtime until its silent hold runs out.

```
router sand
 multicast
exit
!
interface eth1
 sand
 ip pim
exit
!
router pim
 rpf-lookup-mode lower-distance
exit
```

| Command | Where | Meaning |
| --- | --- | --- |
| `multicast` | router | RPF routes and PIM relay |
| `show sand multicast rpf [json]` | view | Multicast RPF routes |
| `show sand multicast relay [json]` | view | Relay counters, targets and silent replay |
| `debug sand multicast` | enable/config | Relay and injection debugging |

Notes:

- IPv4 only. Interfaces need proper subnets: a relayed Join names the
  upstream router's address on the link, and pimd accepts it only on that
  interface.
- Turn reverse-path filtering off on SAND interfaces (`rp_filter=0`);
  multicast arrives on the reverse-SPF interface, not the unicast one.
- Sparse mode is the supported mode. SSM and any-source with a static RP
  are tested; BSR should work (BSMs flood downstream, unicast BSMs are
  relayed) but has no test yet. Dense mode floods correctly, but pimd's dense prunes do not converge on
  one-way links: a router that floods onto a one-way link toward the
  source side never sees the duplicate, never loses the Assert in time,
  and so never prunes upstream.
- `silent` does not silence pimd; for emissions control, shut pimd's
  interfaces too.
- Relays are not authenticated yet, like the rest of SAND; each is checked
  against the LSDB (the sender must hear us on that interface, from its
  address there).
- RPF for addresses inside a directly connected SAND subnet uses the
  connected route (distance 0); put RPs, BSRs and sources on loopbacks or
  LANs.

## Testing

Topotests (run as root from `tests/topotests`):

```
python3 -m pytest -v sand_unidir_ring sand_mixed_mesh sand_redistribute \
    sand_mcast_unidir_ring sand_mcast_dense sand_link_failure
```

- `sand_unidir_ring`: a ring of three one-way links. Convergence, routes
  and permanent neighbor entries, restart without cleanup, graceful leave,
  crash, emissions control and duplicate router IDs.
- `sand_mixed_mesh`: five routers, one-way and two-way links. ECMP over
  one-way paths, failover, and partition and heal.
- `sand_link_failure`: goodbye, missed-Hello metric penalty, recovery
  time, and quiet behaviour on a flapping link.
- `sand_redistribute`: BGP and OSPF neighbors around a one-way SAND ring.
  Redistribution in both directions, metrics, route-maps and prefix-lists,
  the prefix limit, and withdrawal.

- `sand_mcast_unidir_ring`: PIM sparse mode over a one-way ring. RPF
  routes, PIM neighbors over the relay, SSM and any-source trees built
  against the links, unicast PIM relay, silent replay, and turning
  multicast off.
- `sand_mcast_dense`: dense mode over the same ring. Neighbors and
  flooding; prune convergence is an expected failure (see Multicast).

One-way links are made with iptables drop rules on the receiver's egress
(`lib/sand.py`); the multicast tests drop at the sender's ingress instead,
so the deaf side's PIM packets still leave its interface. The `show sand` commands all take `json`.

A standalone script with the same checks plus a 20-node scale test,
for machines without the topotest framework:

`test/netns-test.sh` builds topologies in network namespaces, makes chosen
directions one-way with nftables, and checks convergence, restart, graceful
and ungraceful leave, emissions control, duplicate router IDs, partition and
rejoin, and a 20-node ring with 20% one-way links:

```
sudo sandd/test/netns-test.sh all
```
