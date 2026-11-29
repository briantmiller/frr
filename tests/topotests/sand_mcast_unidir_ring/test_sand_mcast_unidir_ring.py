#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# test_sand_mcast_unidir_ring.py
#
# PIM sparse mode over SAND on a ring of one-way links.  No link works in
# both directions, so every PIM Hello and Join/Prune sent toward a source
# has to be relayed by sandd, and every RPF decision has to come from
# SAND's reverse SPF.
#
#            r1-r2 (10.12.0.0/30)
#     r1 ----------------------> r2 ---- h2 (10.2.0.0/24)
#     |^                          |
#     ||  r3-r1 (10.31.0.0/30)    | r2-r3 (10.23.0.0/30)
#     ||                          v
#     |+----------------------- r3 ---- h3 (10.3.0.0/24, receiver)
#     |
#     h1 (10.1.0.0/24, source)
#
# Data from h1 to h3 flows r1 -> r2 -> r3; r3's joins must reach r2 and
# r2's must reach r1, against the links.  Static RP 10.255.0.2 (r2) for
# 239.0.0.0/8, SSM for 232.0.0.0/8.
#

import os
import sys
import time
from functools import partial

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger
from lib.pim import McastTesterHelper
from lib import sand

pytestmark = [pytest.mark.sandd, pytest.mark.pimd]

ROUTERS = ["r1", "r2", "r3"]
LOOPBACK = {"r1": "10.255.0.1", "r2": "10.255.0.2", "r3": "10.255.0.3"}
HOSTS = {"h1": ("r1", "10.1.0.10"), "h2": ("r2", "10.2.0.10"), "h3": ("r3", "10.3.0.10")}
ONE_WAY = [("r1", "r2"), ("r2", "r3"), ("r3", "r1")]

SOURCE = "10.1.0.10"
SSM_GROUP = "232.1.1.1"
ASM_GROUP = "239.1.1.1"
DATA_PORT = "5000"  # not SAND's port 1000

app_helper = McastTesterHelper()


def build_topo(tgen):
    for r in ROUTERS:
        tgen.add_router(r)
    for a, b in ONE_WAY:
        tgen.add_link(
            tgen.gears[a], tgen.gears[b], "{}-{}".format(a, b), "{}-{}".format(b, a)
        )
    for h, (r, addr) in HOSTS.items():
        gw = addr.rsplit(".", 1)[0] + ".1"
        tgen.add_host(h, "{}/24".format(addr), "via {}".format(gw))
        tgen.add_link(
            tgen.gears[h], tgen.gears[r], "{}-eth0".format(h), "{}-{}".format(r, h)
        )


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for name, router in tgen.routers().items():
        if name not in ROUTERS:
            continue
        if not os.path.isfile(os.path.join(router.net.daemondir, "sandd")):
            tgen.set_error("sandd not built")
            pytest.skip("sandd is not installed")
        sand.prepare_router(router)
        router.load_frr_config(os.path.join(CWD, "{}/frr.conf".format(name)))

    # One-way links: the sender drops what arrives from the receiver, so
    # the receiver's PIM packets still leave its interface (and sandd can
    # relay them) but never arrive.
    for sender, receiver in ONE_WAY:
        sand.block_rx(tgen.gears[sender], "{}-{}".format(sender, receiver))

    tgen.start_router()
    app_helper.init(tgen)


def teardown_module(_mod):
    app_helper.cleanup()
    get_topogen().stop_topology()


def skip_on_failure():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


def expect_json(router, cmd, expected, count=60, wait=1, msg=""):
    test_func = partial(topotest.router_json_cmp, router, cmd, expected)
    _, result = topotest.run_and_expect(test_func, None, count=count, wait=wait)
    assert result is None, "{}: {} {}".format(router.name, msg or cmd, result)


def expect_traffic(router, source, group, count=30):
    "The (source, group) packet counter on router keeps increasing"

    def growing():
        a = sand.mroute_packets(router, source, group)
        time.sleep(1.5)
        b = sand.mroute_packets(router, source, group)
        if b > a > 0:
            return None
        return "({}, {}) packets {} -> {}".format(source, group, a, b)

    result = sand.wait_for(growing, count=count, wait=0.5)
    assert result is None, "{}: {}".format(router.name, result)


#
# SAND and RPF
#


def test_sand_converged():
    "Every router reaches every other one over the one-way ring"
    tgen = skip_on_failure()
    result = sand.wait_for(
        partial(sand.all_pairs_reachable, tgen, LOOPBACK), count=60
    )
    assert result is None, result


def test_multicast_rpf_routes():
    "The RPF toward a source is the last hop of the source's path to us"
    tgen = skip_on_failure()

    # r3 reaches r1 directly (r3->r1), but r1's traffic reaches r3 via r2
    expect_json(
        tgen.gears["r3"],
        "show sand multicast rpf json",
        {
            "10.1.0.0/24": {"interface": "r3-r2", "neighbor": "10.23.0.1"},
            "10.255.0.2/32": {"interface": "r3-r2", "neighbor": "10.23.0.1"},
        },
    )
    expect_json(
        tgen.gears["r2"],
        "show sand multicast rpf json",
        {"10.1.0.0/24": {"interface": "r2-r1", "neighbor": "10.12.0.1"}},
    )

    # and zebra has them in the multicast RIB
    expect_json(
        tgen.gears["r3"],
        "show ip route mrib 10.1.0.0/24 json",
        {
            "10.1.0.0/24": [
                {
                    "protocol": "sand",
                    "nexthops": [{"ip": "10.23.0.1", "interfaceName": "r3-r2"}],
                }
            ]
        },
        msg="multicast RIB",
    )


def test_pim_neighbors_over_relay():
    "PIM neighbors form in both directions over every one-way link"
    tgen = skip_on_failure()

    # Each router hears its predecessor directly and gets its successor's
    # Hellos through the relay
    expected = {
        "r1": {"r1-r2": {"10.12.0.2": {}}, "r1-r3": {"10.31.0.1": {}}},
        "r2": {"r2-r1": {"10.12.0.1": {}}, "r2-r3": {"10.23.0.2": {}}},
        "r3": {"r3-r2": {"10.23.0.1": {}}, "r3-r1": {"10.31.0.2": {}}},
    }
    for name, exp in expected.items():
        expect_json(tgen.gears[name], "show ip pim neighbor json", exp)


#
# Sparse mode
#


def test_ssm_join_against_links():
    "An SSM join from r3 travels r3 -> r2 -> r1 against the links; data flows"
    tgen = skip_on_failure()

    app_helper.run(
        "h3", ["--port={}".format(DATA_PORT), "--source={}".format(SOURCE), SSM_GROUP, "h3-eth0"]
    )
    app_helper.run(
        "h1", ["--port={}".format(DATA_PORT), "--send=0.2", SSM_GROUP, "h1-eth0"]
    )

    # The tree follows the data path, not the routers' unicast routes
    for name, iif, oif in (
        ("r3", "r3-r2", "r3-h3"),
        ("r2", "r2-r1", "r2-r3"),
        ("r1", "r1-h1", "r1-r2"),
    ):
        expect_json(
            tgen.gears[name],
            "show ip mroute json",
            {SSM_GROUP: {SOURCE: {"iif": iif, "oil": {oif: {}}}}},
            msg="(S,G) tree",
        )
    expect_traffic(tgen.gears["r3"], SOURCE, SSM_GROUP)


def test_asm_join_static_rp():
    "Any-source join toward the RP on r2, register from r1, data to r3"
    tgen = skip_on_failure()

    app_helper.run("h3", ["--port={}".format(DATA_PORT), ASM_GROUP, "h3-eth0"])
    app_helper.run(
        "h1", ["--port={}".format(DATA_PORT), "--send=0.2", ASM_GROUP, "h1-eth0"]
    )

    # (*,G) at r3 points at the RP through r2
    expect_json(
        tgen.gears["r3"],
        "show ip mroute json",
        {ASM_GROUP: {"*": {"iif": "r3-r2", "oil": {"r3-h3": {}}}}},
        msg="(*,G) toward the RP",
    )
    expect_traffic(tgen.gears["r3"], SOURCE, ASM_GROUP)


def test_relay_counters():
    "The joins really went through the relay"
    tgen = skip_on_failure()
    out = sand.sand_json(tgen.gears["r3"], "show sand multicast relay json")
    assert out["interfaces"]["r3-r2"]["relayed"] > 0, out
    out = sand.sand_json(tgen.gears["r2"], "show sand multicast relay json")
    assert out["packetsInjected"] > 0, out


def test_unicast_pim_relayed():
    """
    Unicast PIM to a link neighbor (Graft, BSM) leaves through the
    permanent neighbor entry sandd installs for every router it hears,
    and is relayed to that router only.
    """
    tgen = skip_on_failure()
    r3 = tgen.gears["r3"]

    # r3 hears r2 on r3-r2 but has no route out of it: the entry is there
    # only so unicast PIM can leave
    out = r3.cmd("ip neigh show 10.23.0.1 dev r3-r2")
    assert "PERMANENT" in out, "no neighbor entry for r2 on r3-r2: {}".format(out)

    before = sand.sand_json(r3, "show sand multicast relay json")["interfaces"][
        "r3-r2"
    ]["relayedUnicast"]
    r3.cmd(
        "python3 {} r3-r2 10.23.0.2 10.23.0.1 {} {}".format(
            os.path.join(CWD, "send_unicast_pim.py"), SSM_GROUP, SOURCE
        )
    )

    def relayed():
        now = sand.sand_json(r3, "show sand multicast relay json")["interfaces"][
            "r3-r2"
        ]["relayedUnicast"]
        return None if now > before else "relayedUnicast still {}".format(now)

    result = sand.wait_for(relayed, count=20, wait=0.5)
    assert result is None, "r3: {}".format(result)


#
# Emissions control
#


def test_silent_receiver_keeps_branch():
    """
    r3 goes silent: r2 keeps r3's branch of the tree beyond the join
    holdtime by replaying r3's last PIM packets.

    In this ring r3 is also r2's only path back to r1, so while r3 is
    silent r2's own joins cannot reach r1 and the tree above r2 times
    out.  That is the network's real state, not a relay failure; traffic
    must resume once r3 transmits again.
    """
    tgen = skip_on_failure()
    r2, r3 = tgen.gears["r2"], tgen.gears["r3"]

    r3.vtysh_cmd("conf t\nrouter sand\nsilent hold 300\n")

    expect_json(
        r2,
        "show sand multicast relay json",
        {"silentReplay": [{"router": LOOPBACK["r3"], "replaying": True}]},
        count=30,
        msg="replay for silent r3",
    )
    # Join/Prune holdtime is 3.5 x 10 s = 35 s; without replay r2 would
    # drop r2-r3 after that.  Wait past it twice.
    time.sleep(75)
    expect_json(
        r2,
        "show ip mroute json",
        {SSM_GROUP: {SOURCE: {"oil": {"r2-r3": {}}}}},
        count=5,
        msg="branch kept for silent r3",
    )
    out = sand.sand_json(r2, "show sand multicast relay json")
    assert out["packetsReplayed"] > 0, out

    r3.vtysh_cmd("conf t\nrouter sand\nno silent\n")
    expect_json(
        r2,
        "show sand multicast relay json",
        {"silentReplay": [{"router": LOOPBACK["r3"], "replaying": False}]},
        count=30,
        msg="replay stopped",
    )
    expect_traffic(r3, SOURCE, SSM_GROUP, count=60)


def test_multicast_off_withdraws_rpf():
    "Turning multicast off withdraws the RPF routes"
    tgen = skip_on_failure()
    r3 = tgen.gears["r3"]
    r3.vtysh_cmd("conf t\nrouter sand\nno multicast\n")
    expect_json(r3, "show sand multicast rpf json", {"10.1.0.0/24": None}, count=20)
    r3.vtysh_cmd("conf t\nrouter sand\nmulticast\n")
    expect_json(
        r3,
        "show sand multicast rpf json",
        {"10.1.0.0/24": {"interface": "r3-r2"}},
        count=20,
    )


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
