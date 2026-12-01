#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# test_sand_link_failure.py
#
# How quickly SAND reacts to failing links, and how quietly it recovers.
# Same topology as sand_mixed_mesh: r1 reaches r4 over two equal-cost
# one-way paths (via r2 and via r3), and hears back through r5.
#
#          +---> r2 ---+
#          |           v
#     +-- r1           r4 <---> r5
#     |    |           ^         |
#     |    +---> r3 ---+         |
#     +--------------------------+
#
# Hello 1 s, hold 4 s.  r2 uses "sand recovery-time 6" on r2-r1.
#
# Covers:
# - goodbye: an interface leaving SAND closes its links at once
# - missed hellos raise a link's metric before the hold time expires, and
#   the raise is flooded without delay, so traffic moves off a dying link
#   early
# - recovery time: the metric comes back down only after the link has been
#   loss-free for that long, and never while losses continue
# - miss penalty: percent, add and exponential modes each raise the metric
#   by the configured amount on a missed hello
#

import os
import sys
import time
from functools import partial

import pytest

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger
from lib import sand

pytestmark = [pytest.mark.sandd]

ROUTERS = ["r1", "r2", "r3", "r4", "r5"]
LOOPBACK = {r: "10.255.0.{}".format(r[1:]) for r in ROUTERS}
HOLD = 4
RECOVERY = 6
LINKS = [
    ("r1", "r2"),
    ("r1", "r3"),
    ("r2", "r4"),
    ("r3", "r4"),
    ("r4", "r5"),
    ("r5", "r1"),
]
ONE_WAY = [("r1", "r2"), ("r1", "r3"), ("r2", "r4"), ("r3", "r4")]
BOTH = ["r1-r2", "r1-r3"]


def ifname(a, b):
    return "{}-{}".format(a, b)


def build_topo(tgen):
    for r in ROUTERS:
        tgen.add_router(r)
    for a, b in LINKS:
        tgen.add_link(tgen.gears[a], tgen.gears[b], ifname(a, b), ifname(b, a))


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    for name, router in tgen.routers().items():
        if not os.path.isfile(os.path.join(router.net.daemondir, "sandd")):
            tgen.set_error("sandd not built")
            pytest.skip("sandd is not installed")
        sand.prepare_router(router)
        router.load_frr_config(os.path.join(CWD, "{}/frr.conf".format(name)))

    for sender, receiver in ONE_WAY:
        sand.block_tx(tgen.gears[receiver], ifname(receiver, sender))

    tgen.start_router()


def teardown_module(_mod):
    get_topogen().stop_topology()


def skip_on_failure():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)
    return tgen


def nexthops(router, prefix="10.255.0.4/32"):
    rt = sand.sand_json(router, "show sand route json").get(prefix, {})
    return sorted(nh["interface"] for nh in rt.get("nexthops", []))


def wait_nexthops(router, want, secs):
    """
    Wait until `router`'s SAND next hops to r4 are `want`.  Returns the
    seconds it took, or None on timeout.
    """
    t0 = time.time()
    while time.time() - t0 < secs:
        if nexthops(router) == want:
            return time.time() - t0
        time.sleep(0.1)
    return None


def r2_link_from_r1(tgen):
    "r2's state for the link r1 -> r2, from r2's own neighbor table"
    links = sand.sand_json(tgen.gears["r2"], "show sand neighbor json")
    for l in links.get("links", []):
        if l["sender"] == "10.255.0.1":
            return l
    return None


def r2_flooded_metric(tgen):
    "Metric of r1 -> r2 in r2's Router record, as r1 holds it"
    db = sand.sand_json(tgen.gears["r1"], "show sand database detail json")
    for r in db.get("records", []):
        if r["originator"] == "10.255.0.2" and r["type"] == "router":
            for e in r.get("hears", []):
                if e["sender"] == "10.255.0.1":
                    return e["metric"]
    return None


def r2_router_seq(tgen):
    recs = sand.records_of(tgen.gears["r1"], "10.255.0.2")
    return recs.get(("router", 0), (0, None))[0]


def test_converged():
    "Full reachability, and ECMP from r1 to r4"
    tgen = skip_on_failure()
    result = sand.wait_for(partial(sand.all_pairs_reachable, tgen, LOOPBACK), count=80)
    assert result is None, result
    assert wait_nexthops(tgen.gears["r1"], BOTH, 30) is not None, "no ECMP: {}".format(
        nexthops(tgen.gears["r1"])
    )


def r3_hears_r1(tgen):
    links = sand.sand_json(tgen.gears["r3"], "show sand neighbor json")
    return any(l["sender"] == "10.255.0.1" for l in links.get("links", []))


def r3_record_lists_r1(tgen):
    "Does r3's Router record, as r4 holds it, still list the link from r1?"
    db = sand.sand_json(tgen.gears["r4"], "show sand database detail json")
    for r in db.get("records", []):
        if r["originator"] == "10.255.0.3" and r["type"] == "router":
            return any(e["sender"] == "10.255.0.1" for e in r.get("hears", []))
    return False


def test_goodbye():
    "An interface leaving SAND closes its link at once, not after hold time"
    tgen = skip_on_failure()
    r1 = tgen.gears["r1"]
    assert r3_hears_r1(tgen) and r3_record_lists_r1(tgen)

    t0 = time.time()
    r1.vtysh_multicmd("configure terminal\ninterface r1-r3\nno sand\n")

    # the receiver drops the link on the goodbye...
    while r3_hears_r1(tgen) and time.time() - t0 < HOLD + 2:
        time.sleep(0.05)
    t_r3 = time.time() - t0
    # ...and the rest of the network learns it from r3's new Router record
    while r3_record_lists_r1(tgen) and time.time() - t0 < HOLD + 2:
        time.sleep(0.05)
    t_r4 = time.time() - t0
    logger.info(
        "goodbye: r3 dropped the link in %.2fs, r4 knew in %.2fs (hold %ds)",
        t_r3,
        t_r4,
        HOLD,
    )
    assert t_r3 < HOLD / 2, "r3 took {:.2f}s, hold is {}s".format(t_r3, HOLD)
    assert t_r4 < HOLD / 2, "r4 took {:.2f}s, hold is {}s".format(t_r4, HOLD)
    assert nexthops(r1) == ["r1-r2"]

    r1.vtysh_multicmd("configure terminal\ninterface r1-r3\nsand\n")
    assert wait_nexthops(r1, BOTH, 30) is not None, "ECMP not restored"


def test_missed_hellos_move_traffic_early():
    "A silent link is avoided before its hold time runs out"
    tgen = skip_on_failure()
    r1 = tgen.gears["r1"]

    # r1 -> r2 goes silent: r2 misses hellos and raises the link's metric,
    # which breaks the tie and moves r1's traffic to r3
    sand.block_tx(r1, "r1-r2")
    took = wait_nexthops(r1, ["r1-r3"], HOLD + 3)
    assert took is not None, "r1 still uses r1-r2"
    logger.info("missed hellos: r1 moved off r1-r2 in %.2fs (hold %ds)", took, HOLD)
    assert took < HOLD, "took {:.2f}s: no earlier than the hold time".format(took)


def test_recovery_time():
    "The metric stays raised until the link has been clean for recovery-time"
    tgen = skip_on_failure()
    r1 = tgen.gears["r1"]

    # by now the link has expired (blocked for longer than the hold time);
    # bring it back
    time.sleep(HOLD)
    sand.unblock_tx(r1, "r1-r2")

    def link_back():
        return None if r2_link_from_r1(tgen) else "r2 does not hear r1 yet"

    assert sand.wait_for(link_back, count=20) is None

    # a brand-new link starts clean and is used at once; break it briefly
    # (two missed hellos), then let it heal
    assert wait_nexthops(r1, BOTH, 10) is not None, "new link not used"
    sand.block_tx(r1, "r1-r2")
    assert wait_nexthops(r1, ["r1-r3"], HOLD) is not None, "metric not raised"
    time.sleep(1.0)
    sand.unblock_tx(r1, "r1-r2")
    t_heal = time.time()

    # still raised for most of the recovery time...
    time.sleep(RECOVERY / 2)
    link = r2_link_from_r1(tgen)
    assert link is not None, "link lost"
    assert link["state"] == "recovering", "state {}".format(link["state"])
    assert nexthops(r1) == ["r1-r3"], "metric dropped before recovery time"

    # ...and back to normal soon after it
    took = wait_nexthops(r1, BOTH, RECOVERY + 6)
    assert took is not None, "metric never came back down"
    total = time.time() - t_heal
    logger.info("recovered %.1fs after healing (recovery-time %ds)", total, RECOVERY)
    assert total >= RECOVERY - 0.5, "recovered too early ({:.1f}s)".format(total)
    assert r2_link_from_r1(tgen)["state"] == "stable"


def test_flapping_is_quiet():
    "While losses continue the metric never drops, and few updates go out"
    tgen = skip_on_failure()
    r1 = tgen.gears["r1"]

    seq0 = r2_router_seq(tgen)
    metrics = []
    for _ in range(4):
        sand.block_tx(r1, "r1-r2")
        for _ in range(8):
            time.sleep(0.2)
            metrics.append(r2_flooded_metric(tgen))
        sand.unblock_tx(r1, "r1-r2")
        for _ in range(7):
            time.sleep(0.2)
            metrics.append(r2_flooded_metric(tgen))
    updates = r2_router_seq(tgen) - seq0
    seen = [m for m in metrics if m is not None]
    logger.info("flapping: %d Router record updates, metrics %s", updates, seen)

    # the advertised metric only goes up while the link keeps losing
    assert all(
        b >= a for a, b in zip(seen, seen[1:])
    ), "metric dropped during flapping: {}".format(seen)
    assert seen and max(seen) > 10, "metric never raised"
    assert updates <= 6, "{} updates in 12s of flapping".format(updates)

    # after it settles, one more update brings it back to normal
    assert wait_nexthops(r1, BOTH, RECOVERY + 10) is not None, "never settled"


def wait_clean(tgen):
    "Wait until r1 -> r2 is stable again and advertised at its clean metric"

    def check():
        link = r2_link_from_r1(tgen)
        m = r2_flooded_metric(tgen)
        if link and link["state"] == "stable" and m == 10:
            return None
        return "state {}, metric {}".format(link and link["state"], m)

    return sand.wait_for(check, count=(RECOVERY + 15) * 2)


def metric_after_one_miss(tgen):
    "Silence r1 -> r2 until r2 misses a hello; return the metric it floods"
    r1 = tgen.gears["r1"]
    sand.block_tx(r1, "r1-r2")
    got = None
    t0 = time.time()
    while time.time() - t0 < 3:
        m = r2_flooded_metric(tgen)
        if m is not None and m > 10:
            got = m
            break
        time.sleep(0.05)
    sand.unblock_tx(r1, "r1-r2")
    return got


def test_miss_penalty_modes():
    "The miss penalty decides how far one missed hello raises the metric"
    tgen = skip_on_failure()
    r2 = tgen.gears["r2"]

    # clean metric 10; one missed hello under each setting
    cases = [
        ("no sand miss-penalty", 20),  # default: +100% per miss
        ("sand miss-penalty percent 50", 15),
        ("sand miss-penalty add 25", 35),
        ("sand miss-penalty exponential 4", 40),
    ]
    try:
        for cmd, want in cases:
            r2.vtysh_multicmd("configure terminal\ninterface r2-r1\n{}\n".format(cmd))
            assert wait_clean(tgen) is None, "link not clean before: " + cmd
            got = metric_after_one_miss(tgen)
            logger.info("%s: one missed hello -> metric %s", cmd, got)
            assert got == want, "{}: metric {} after one miss, want {}".format(
                cmd, got, want
            )
    finally:
        r2.vtysh_multicmd("configure terminal\ninterface r2-r1\nno sand miss-penalty\n")
    assert wait_clean(tgen) is None


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")
    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
