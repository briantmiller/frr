#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# test_sand_mcast_dense.py
#
# PIM dense mode over SAND on a ring of one-way links.  Neighbors form
# over the relay and flooding follows the reverse-SPF RPF.  Prune
# convergence is a known pimd dense-mode limitation on one-way links
# (expected failure below).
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
from lib.pim import McastTesterHelper
from lib import sand

pytestmark = [pytest.mark.sandd, pytest.mark.pimd]

ROUTERS = ["r1", "r2", "r3"]
LOOPBACK = {"r1": "10.255.0.1", "r2": "10.255.0.2", "r3": "10.255.0.3"}
HOSTS = {"h1": ("r1", "10.1.0.10"), "h2": ("r2", "10.2.0.10"), "h3": ("r3", "10.3.0.10")}
ONE_WAY = [("r1", "r2"), ("r2", "r3"), ("r3", "r1")]

SOURCE = "10.1.0.10"
GROUP = "230.1.1.1"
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

    for sender, receiver in ONE_WAY if not os.environ.get("TWOWAY") else []:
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


def oil(router):
    "Outgoing interfaces of (SOURCE, GROUP) on router, None if no entry"
    out = router.vtysh_cmd("show ip mroute {} json".format(GROUP), isjson=True)
    entry = out.get(GROUP, {}).get(SOURCE)
    if entry is None:
        return None
    return sorted(o for o in entry.get("oil", {}) if o != "pimreg")


def expect_oil(router, has=None, lacks=None, count=60, wait=1):
    def check():
        o = oil(router)
        if o is None:
            return "no ({}, {}) entry".format(SOURCE, GROUP)
        if has and has not in o:
            return "{} not in oil {}".format(has, o)
        if lacks and lacks in o:
            return "{} still in oil {}".format(lacks, o)
        return None

    result = sand.wait_for(check, count=count, wait=wait)
    assert result is None, "{}: {}".format(router.name, result)


def packets_growing(router):
    a = sand.mroute_packets(router, SOURCE, GROUP)
    time.sleep(1.5)
    b = sand.mroute_packets(router, SOURCE, GROUP)
    if b > a:
        return None
    return "packets {} -> {}".format(a, b)


def test_sand_converged():
    "Every router reaches every other one over the one-way ring"
    tgen = skip_on_failure()
    result = sand.wait_for(
        partial(sand.all_pairs_reachable, tgen, LOOPBACK), count=60
    )
    assert result is None, result

    # PIM neighbors on both ends of every link
    expected = {
        "r2": {"r2-r1": {"10.12.0.1": {}}, "r2-r3": {"10.23.0.2": {}}},
        "r3": {"r3-r2": {"10.23.0.1": {}}, "r3-r1": {"10.31.0.2": {}}},
    }
    for name, exp in expected.items():
        test_func = partial(
            topotest.router_json_cmp, tgen.gears[name], "show ip pim neighbor json", exp
        )
        _, result = topotest.run_and_expect(test_func, None, count=60, wait=1)
        assert result is None, "{}: PIM neighbors {}".format(name, result)


def test_dense_flood_reaches_receiver():
    "Dense flooding follows the reverse-SPF RPF: data reaches h3 via r2"
    tgen = skip_on_failure()

    app_helper.run("h3", ["--port={}".format(DATA_PORT), GROUP, "h3-eth0"])
    app_helper.run(
        "h1", ["--port={}".format(DATA_PORT), "--send=0.2", GROUP, "h1-eth0"]
    )

    expect_oil(tgen.gears["r1"], has="r1-r2")
    expect_oil(tgen.gears["r2"], has="r2-r3")
    expect_oil(tgen.gears["r3"], has="r3-h3")
    out = tgen.gears["r3"].vtysh_cmd(
        "show ip mroute {} json".format(GROUP), isjson=True
    )
    assert out[GROUP][SOURCE]["iif"] == "r3-r2", out
    result = sand.wait_for(partial(packets_growing, tgen.gears["r3"]), count=20)
    assert result is None, "r3: {}".format(result)


@pytest.mark.xfail(
    reason="pimd dense mode: a router that floods onto a one-way link toward "
    "the source side never sees the duplicate, so it never prunes upstream "
    "(see the SAND multicast design doc, known limitations)",
    strict=False,
)
def test_dense_prune_after_leave():
    "When the receiver leaves, r2 drops r3's branch"
    tgen = skip_on_failure()
    app_helper.stop_host("h3")
    expect_oil(tgen.gears["r2"], lacks="r2-r3", count=60)


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
