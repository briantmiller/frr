#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# test_sand_redistribute.py
#
# Redistribution between SAND and other protocols, over a ring of one-way
# SAND links:
#
#                 eBGP                       OSPF
#     r4 (AS 65004) ---- r2              r3 ---- r5
#     10.77.0.0/24       |  ^             |      10.88.0.1/32
#     10.77.1.0/24       v  |             v
#                        r3 <---- ... ----+
#
#     SAND ring (one-way): r1 -> r2 -> r3 -> r1
#
# - r2 redistributes BGP into SAND with metric 50 and a route-map whose
#   prefix-list denies 10.77.1.0/24, and redistributes SAND into BGP.
# - r3 redistributes OSPF into SAND with a route-map that sets metric 7,
#   and redistributes SAND into OSPF.
# - r1 redistributes a static route with metric 5.
#
# Checks that the routes arrive with the right costs, that traffic flows
# end to end through both protocols, and that route-map, prefix-list,
# limit, "no redistribute" and upstream withdrawal changes all propagate.
#

import os
import sys
from functools import partial

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, TopoRouter, get_topogen
from lib import sand

pytestmark = [pytest.mark.sandd, pytest.mark.bgpd, pytest.mark.ospfd]

SAND_ROUTERS = ["r1", "r2", "r3"]
LOOPBACK = {"r1": "10.255.0.1", "r2": "10.255.0.2", "r3": "10.255.0.3"}
ONE_WAY = [("r1", "r2"), ("r2", "r3"), ("r3", "r1")]

BASE = [(TopoRouter.RD_ZEBRA, None), (TopoRouter.RD_MGMTD, None)]
DAEMONS = {
    "r1": BASE + [(TopoRouter.RD_STATIC, None), (TopoRouter.RD_SAND, None)],
    "r2": BASE + [(TopoRouter.RD_BGP, None), (TopoRouter.RD_SAND, None)],
    "r3": BASE + [(TopoRouter.RD_OSPF, None), (TopoRouter.RD_SAND, None)],
    "r4": BASE + [(TopoRouter.RD_BGP, None)],
    "r5": BASE + [(TopoRouter.RD_OSPF, None)],
}


def build_topo(tgen):
    for r in DAEMONS:
        tgen.add_router(r)
    for a, b in ONE_WAY:
        tgen.add_link(
            tgen.gears[a], tgen.gears[b], "{}-{}".format(a, b), "{}-{}".format(b, a)
        )
    tgen.add_link(tgen.gears["r2"], tgen.gears["r4"], "r2-r4", "r4-r2")
    tgen.add_link(tgen.gears["r3"], tgen.gears["r5"], "r3-r5", "r5-r3")


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for name, router in tgen.routers().items():
        if not os.path.isfile(os.path.join(router.net.daemondir, "sandd")):
            tgen.set_error("sandd not built")
            pytest.skip("sandd is not installed")
        sand.prepare_router(router)
        router.load_frr_config(
            os.path.join(CWD, "{}/frr.conf".format(name)), DAEMONS[name]
        )

    for sender, receiver in ONE_WAY:
        sand.block_tx(tgen.gears[receiver], "{}-{}".format(receiver, sender))

    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


def skip_on_failure():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


def sand_route(router, prefix):
    return sand.sand_json(router, "show sand route json").get(prefix)


def expect_cost(router, prefix, cost, count=60):
    "Wait until `router` has a SAND route to `prefix` with `cost`"

    def check():
        rt = sand_route(router, prefix)
        if rt is None:
            return "{} missing".format(prefix)
        if rt["cost"] != cost:
            return "{} cost {} (want {})".format(prefix, rt["cost"], cost)
        return None

    return sand.wait_for(check, count=count)


def expect_absent(router, prefix, count=40):
    def check():
        return None if sand_route(router, prefix) is None else prefix + " present"

    return sand.wait_for(check, count=count)


def test_protocols_up():
    "SAND ring converged, BGP session and OSPF adjacency up"
    tgen = skip_on_failure()

    result = sand.wait_for(partial(sand.all_pairs_reachable, tgen, LOOPBACK), count=80)
    assert result is None, result

    expected = {"ipv4Unicast": {"peers": {"10.24.0.2": {"state": "Established"}}}}
    test_func = partial(
        topotest.router_json_cmp,
        tgen.gears["r2"],
        "show bgp summary json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "r2: BGP session to r4 not established"

    expected = {"neighbors": {"10.88.0.1": [{"converged": "Full"}]}}
    test_func = partial(
        topotest.router_json_cmp,
        tgen.gears["r3"],
        "show ip ospf neighbor json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
    assert result is None, "r3: OSPF adjacency with r5 not full"


def test_bgp_into_sand():
    "BGP route arrives with metric 50; route-map keeps 10.77.1.0/24 out"
    tgen = skip_on_failure()
    r1 = tgen.gears["r1"]

    # r1 -> r2 is one hop (cost 10), plus the redistribution metric
    assert expect_cost(r1, "10.77.0.0/24", 60) is None, "BGP route not at r1"
    assert (
        sand_route(r1, "10.77.1.0/24") is None
    ), "10.77.1.0/24 should be denied by r2's route-map"

    expected = {"10.77.0.0/24": [{"protocol": "sand", "installed": True, "metric": 60}]}
    test_func = partial(
        topotest.router_json_cmp, r1, "show ip route 10.77.0.0/24 json", expected
    )
    _, result = topotest.run_and_expect(test_func, None, count=30, wait=0.5)
    assert result is None, "r1: BGP-sourced route not installed by zebra"

    expected = {
        "sources": [
            {
                "afi": "ipv4",
                "source": "bgp",
                "metric": 50,
                "routeMap": "BGP2SAND",
                "routeMapDefined": True,
                "prefixes": 1,
            }
        ]
    }
    test_func = partial(
        topotest.router_json_cmp,
        tgen.gears["r2"],
        "show sand redistribute json",
        expected,
    )
    _, result = topotest.run_and_expect(test_func, None, count=20, wait=0.5)
    assert result is None, "r2: unexpected redistribution state"


def test_ospf_into_sand():
    "OSPF route arrives with the metric set by r3's route-map (7)"
    tgen = skip_on_failure()
    # r1 reaches r3 the long way round (r1 -> r2 -> r3, cost 20)
    assert (
        expect_cost(tgen.gears["r1"], "10.88.0.1/32", 27) is None
    ), "OSPF route not at r1 with cost 27"


def test_static_into_sand():
    "Static route arrives with metric 5"
    tgen = skip_on_failure()
    # r2 reaches r1 via r3 (r2 -> r3 -> r1, cost 20)
    assert (
        expect_cost(tgen.gears["r2"], "10.66.0.0/24", 25) is None
    ), "static route not at r2 with cost 25"


def test_end_to_end_traffic():
    "r1 reaches the BGP and OSPF neighbors' loopbacks through SAND"
    tgen = skip_on_failure()
    r1 = tgen.gears["r1"]

    def ping(dst):
        ok = sand.ping_ok(r1, "10.255.0.1", dst)
        return None if ok else "r1 cannot reach " + dst

    # replies come back because r2 and r3 redistribute SAND into BGP/OSPF
    assert sand.wait_for(partial(ping, "10.77.0.1"), count=60) is None
    assert sand.wait_for(partial(ping, "10.88.0.1"), count=60) is None


def test_prefix_list_change():
    "Changing the prefix-list behind the route-map re-evaluates at once"
    tgen = skip_on_failure()
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]

    r2.vtysh_multicmd(
        "configure terminal\nno ip prefix-list BGP2SAND seq 5 deny 10.77.1.0/24\n"
    )
    assert (
        expect_cost(r1, "10.77.1.0/24", 60) is None
    ), "10.77.1.0/24 not advertised after the prefix-list allowed it"

    r2.vtysh_multicmd(
        "configure terminal\nip prefix-list BGP2SAND seq 5 deny 10.77.1.0/24\n"
    )
    assert (
        expect_absent(r1, "10.77.1.0/24") is None
    ), "10.77.1.0/24 not withdrawn after the prefix-list denied it again"


def test_metric_change():
    "Changing the redistribution metric updates the advertised cost"
    tgen = skip_on_failure()
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]

    r2.vtysh_multicmd(
        "configure terminal\nrouter sand\n"
        "redistribute ipv4 bgp metric 90 route-map BGP2SAND\n"
    )
    assert expect_cost(r1, "10.77.0.0/24", 100) is None, "metric 90 not applied"

    r2.vtysh_multicmd(
        "configure terminal\nrouter sand\n"
        "redistribute ipv4 bgp metric 50 route-map BGP2SAND\n"
    )
    assert expect_cost(r1, "10.77.0.0/24", 60) is None, "metric 50 not restored"


def test_redistribute_limit():
    "redistribute-limit caps the number of redistributed prefixes"
    tgen = skip_on_failure()
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]

    # let both BGP prefixes through, then allow only one
    r2.vtysh_multicmd(
        "configure terminal\nno ip prefix-list BGP2SAND seq 5 deny 10.77.1.0/24\n"
    )
    assert expect_cost(r1, "10.77.1.0/24", 60) is None

    r2.vtysh_multicmd("configure terminal\nrouter sand\nredistribute-limit 1\n")

    def one_left():
        have = [p for p in ("10.77.0.0/24", "10.77.1.0/24") if sand_route(r1, p)]
        return None if len(have) == 1 else "r1 has {}".format(have)

    assert sand.wait_for(one_left, count=40) is None, "limit not enforced"
    out = sand.sand_json(r2, "show sand redistribute json")
    assert out.get("suppressed") == 1, "suppressed count {}".format(out)

    r2.vtysh_multicmd("configure terminal\nrouter sand\nno redistribute-limit\n")
    assert expect_cost(r1, "10.77.0.0/24", 60) is None
    assert expect_cost(r1, "10.77.1.0/24", 60) is None

    r2.vtysh_multicmd(
        "configure terminal\nip prefix-list BGP2SAND seq 5 deny 10.77.1.0/24\n"
    )
    assert expect_absent(r1, "10.77.1.0/24") is None


def test_upstream_withdrawal():
    "A route withdrawn in BGP disappears from SAND"
    tgen = skip_on_failure()
    r1, r4 = tgen.gears["r1"], tgen.gears["r4"]

    r4.vtysh_multicmd(
        "configure terminal\nrouter bgp 65004\naddress-family ipv4 unicast\n"
        "no network 10.77.0.0/24\n"
    )
    assert (
        expect_absent(r1, "10.77.0.0/24") is None
    ), "route withdrawn by BGP is still in SAND"

    r4.vtysh_multicmd(
        "configure terminal\nrouter bgp 65004\naddress-family ipv4 unicast\n"
        "network 10.77.0.0/24\n"
    )
    assert expect_cost(r1, "10.77.0.0/24", 60) is None, "route did not come back"


def test_no_redistribute():
    "Removing redistribution withdraws that source's prefixes only"
    tgen = skip_on_failure()
    r1, r2 = tgen.gears["r1"], tgen.gears["r2"]

    r2.vtysh_multicmd("configure terminal\nrouter sand\nno redistribute ipv4 bgp\n")
    assert expect_absent(r1, "10.77.0.0/24") is None, "BGP routes not withdrawn"
    # other sources are untouched
    assert sand_route(r1, "10.88.0.1/32") is not None, "OSPF route lost too"

    r2.vtysh_multicmd(
        "configure terminal\nrouter sand\n"
        "redistribute ipv4 bgp metric 50 route-map BGP2SAND\n"
    )
    assert expect_cost(r1, "10.77.0.0/24", 60) is None, "BGP routes not back"


def test_undefined_route_map_denies():
    "A route-map that is named but not defined denies everything"
    tgen = skip_on_failure()
    r1, r3 = tgen.gears["r1"], tgen.gears["r3"]

    r3.vtysh_multicmd(
        "configure terminal\nrouter sand\nredistribute ipv4 ospf route-map NOPE\n"
    )
    assert expect_absent(r1, "10.88.0.1/32") is None, "undefined route-map should deny"

    r3.vtysh_multicmd(
        "configure terminal\nrouter sand\n"
        "redistribute ipv4 ospf route-map OSPF2SAND\n"
    )
    assert expect_cost(r1, "10.88.0.1/32", 27) is None


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
