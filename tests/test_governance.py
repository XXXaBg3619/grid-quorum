"""Governance on the chain (gridq/governance.py, experiment 8): which rotations and critical-list
changes the rules accept, the epoch schedule and a substation's own copy of it, seats handed to
hot spares after two sites are lost, stolen keys before and after a rotation, an administrator
key (C) or a validator key (D) used to capture every seat, and the faults that combine them."""
import math
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from gridq import audit  # noqa: E402
from gridq.config import GridConfig  # noqa: E402
from gridq.consensus.messages import PRECOMMIT, block_id, make_proof, verify_commit, vote_digest  # noqa: E402
from gridq.events import EventKind  # noqa: E402
from gridq.faults import (Combined, CompromisedValidators, Fault, GovernanceCapture, ListTamper, Offline,  # noqa: E402
                          Outages, build)
from gridq.governance import (ADMIN, AUTHORITY, GovernanceRules, Membership, changed_seats,  # noqa: E402
                              critical_overrides, critical_tx, rotate_tx, rotations, tx_digest)
from gridq.loads import Loads, default_island  # noqa: E402
from gridq.metrics import after_event, feeder_timelines, on_intervals  # noqa: E402
from gridq.power import supply_scenario  # noqa: E402
from gridq.sim import Simulator  # noqa: E402

H = 3600.0
V = [f"v{i}" for i in range(7)]
X = [f"x{i}" for i in range(7)]
SPECS = default_island()
ROTATION = {"v5": "v7", "v6": "v8"}
THIRD = 6 * H                       # the third validator site is lost (the strike is near hour 3)
CFG = GridConfig(arch="D", horizon_h=8.0)


def island(arch, seed=0, run=0):
    cfg = GridConfig(arch=arch, seed=seed, horizon_h=8.0)
    supply = supply_scenario(cfg, Loads(cfg, SPECS, run).peak_kw(), run)
    return cfg, supply, supply.strike()


def approved_rotation(cfg, at):
    gov = GovernanceRules(cfg, SPECS, mode="quorum")
    tx = gov.submit(rotate_tx(cfg.epoch + 1, ROTATION), at)
    gov.approve([v for v in V if v not in ROTATION], tx, at)
    return gov


def forged_executed(log):
    return sum(1 for e in log.of_kind(EventKind.COMMAND_ACCEPTED) if str(e.data.get("delivery", "")).startswith("forge:"))


def decisions(log):
    return [(e.data["expires"], e.data["substation"], e.data["feeder"], e.data["target"])
            for e in log.of_kind(EventKind.COMMAND_ISSUED)]


def on_share(sim, feeder, t0):
    initial = {}
    for sp in SPECS:
        initial.setdefault(sp.substation, {})[sp.name] = "on"
    sp = next(s for s in SPECS if s.name == feeder)
    end = sim.cfg.horizon_s
    tl = feeder_timelines(sim.log, initial)[(sp.substation, sp.name)]
    return sum(max(0.0, b - max(a, t0)) for a, b in on_intervals(tl, end)) / (end - t0)


def ledger_governance(sim):
    return {n: [(e["height"], tx) for e in node.chain for tx in e["payload"]["governance"]]
            for n, node in sim.link.com.nodes.items()}


class TestRules(unittest.TestCase):
    def setUp(self):
        self.gov = GovernanceRules(CFG, SPECS, mode="quorum")
        self.state = self.gov.start_state()

    def test_quorum_rotations_move_seats_to_registered_spares_in_the_next_epoch(self):
        tx = rotate_tx(2, ROTATION)
        self.assertTrue(self.gov.valid_tx(tx, self.state))
        for bad in (rotate_tx(3, ROTATION),                   # skips an epoch
                    rotate_tx(2, {"v5": "x0"}),               # not a registered spare
                    rotate_tx(2, {"v5": "v4"}),               # already holds a seat
                    rotate_tx(2, {"v5": "v7", "v6": "v7"}),   # one host, two seats
                    rotate_tx(2, {"v9": "v7"}),               # no such seat
                    rotate_tx(2, {})):
            self.assertFalse(self.gov.valid_tx(bad, self.state), bad)
        after = self.gov.advance(self.state, [tx])
        self.assertEqual((after["epoch"], after["hosts"]["v5"], after["hosts"]["v6"]), (2, "v7", "v8"))
        self.assertFalse(self.gov.valid_tx(tx, after))       # applied once
        self.assertFalse(self.gov.valid_list([tx, rotate_tx(2, {"v4": "v7"})], self.state))   # one rotation a block
        self.assertFalse(self.gov.valid_list("not a list", self.state))
        self.assertEqual(changed_seats(self.state["hosts"], after["hosts"]), set(ROTATION))

    def test_admin_rules_take_any_provisioned_host_but_only_with_the_admin_signature(self):
        gov = GovernanceRules(CFG, SPECS, mode="admin", extra_hosts=X)
        st = gov.start_state()
        tx = rotate_tx(2, dict(zip(V, X)))
        self.assertFalse(gov.valid_tx(tx, st))
        self.assertFalse(gov.valid_tx(gov.sign(tx, "v0"), st))
        self.assertTrue(gov.valid_tx(gov.sign(tx, ADMIN), st))
        self.assertFalse(gov.valid_tx(gov.sign(rotate_tx(2, {"v0": "y0"}), ADMIN), st))   # key never provisioned
        self.assertTrue(gov.approves("v3", tx, 0.0))         # no organisation's approval needed
        self.assertFalse(self.gov.valid_tx(gov.sign(tx, ADMIN), self.state))   # D has no administrator rule

    def test_a_critical_list_change_needs_the_authority_signature(self):
        tx = critical_tx("S2-F2", True)
        good = self.gov.sign(tx, AUTHORITY)
        self.assertFalse(self.gov.valid_tx(tx, self.state))
        self.assertTrue(self.gov.valid_tx(good, self.state))
        forged = dict(critical_tx("S1-F1", False, nonce=1), signer=AUTHORITY)
        forged["sig"] = self.gov.keys.sign("v6", tx_digest(CFG, forged))   # a validator's key, not the authority's
        self.assertFalse(self.gov.valid_tx(forged, self.state))
        self.assertFalse(self.gov.valid_tx(dict(good, critical=False), self.state))   # edited after signing
        self.assertFalse(self.gov.valid_tx(self.gov.sign(critical_tx("no-such-feeder", True), AUTHORITY), self.state))
        after = self.gov.advance(self.state, [good])
        self.assertEqual(critical_overrides(after), {"S2-F2": True})
        self.assertIsNone(critical_overrides(self.state))
        self.assertFalse(self.gov.valid_tx(good, after))     # a replay is refused

    def test_a_rotation_is_proposed_only_once_the_proposer_organisation_approved_it(self):
        crit = self.gov.submit(self.gov.sign(critical_tx("S2-F2", True), AUTHORITY), 50.0)
        tx = self.gov.submit(rotate_tx(2, ROTATION), 100.0)
        self.gov.approve(["v0"], tx, 200.0)
        self.assertEqual(self.gov.pending("v0", 40.0, self.state), [])
        self.assertEqual(self.gov.pending("v0", 150.0, self.state), [crit])
        self.assertEqual(self.gov.pending("v0", 200.0, self.state), [crit, tx])
        self.assertEqual(self.gov.pending("v1", 300.0, self.state), [crit])   # v1's operator never approved
        done = self.gov.advance(self.state, [crit, tx])
        self.assertEqual(self.gov.pending("v0", 300.0, done), [])

    def test_bad_settings_are_refused(self):
        with self.assertRaises(ValueError):
            GovernanceRules(CFG, SPECS, mode="vote")
        with self.assertRaises(ValueError):
            GovernanceRules(CFG, SPECS, spares=("v6", "v7"))


class TestMembership(unittest.TestCase):
    def setUp(self):
        self.gov = GovernanceRules(CFG, SPECS)
        self.m = Membership(CFG, V, self.gov.keys, self.gov.spares)
        self.block = {"height": 10, "payload": {"governance": [rotate_tx(2, ROTATION)]}}
        self.digest = "ab" * 32

    def test_a_rotation_takes_effect_from_the_next_height_and_is_recorded_once(self):
        self.assertEqual(rotations(self.block), [rotate_tx(2, ROTATION)])
        self.assertEqual(self.m.committed(9, {"height": 9, "payload": {"governance": []}}), {})
        self.assertEqual(self.m.committed(10, self.block), ROTATION)
        self.assertEqual(self.m.committed(10, self.block), {})
        self.assertEqual([self.m.epoch_at(h) for h in (1, 10, 11, 50)], [1, 1, 2, 2])
        self.assertEqual((self.m.host_now("v5"), self.m.host_now("v0")), ("v7", "v0"))

    def test_signatures_name_the_seat_and_count_only_with_the_host_of_that_height(self):
        self.m.committed(10, self.block)
        old = self.gov.keys.sign("v5", self.digest)
        self.assertTrue(self.m.verify("v5", 10, self.digest, old))
        self.assertFalse(self.m.verify("v5", 11, self.digest, old))
        self.assertEqual(self.m.sign("v5", 11, self.digest), self.gov.keys.sign("v7", self.digest))
        self.assertFalse(self.m.verify("v7", 11, self.digest, self.gov.keys.sign("v7", self.digest)))   # not a seat
        sigs = {s: self.gov.keys.sign(s, self.digest) for s in V[2:]}
        self.assertEqual((self.m.count_valid(10, self.digest, sigs), self.m.count_valid(11, self.digest, sigs)), (5, 3))

    def test_a_light_node_switches_only_by_applying_the_rotation_block(self):
        view = self.m.view()
        keys = self.gov.keys
        sigs = {s: keys.sign({**{v: v for v in V}, **ROTATION}[s], self.digest) for s in V[2:]}   # epoch 2's hosts
        self.assertEqual((view.epoch, view.count_valid(11, self.digest, sigs)), (1, 3))
        self.m.committed(10, self.block)
        self.assertEqual(view.epoch, 1)                      # the committee's schedule is not the substation's
        view.apply(self.block)
        self.assertEqual((view.epoch, view.changes, view.hosts), (2, [(10, 2)], self.m.epochs[-1][2]))
        self.assertEqual((view.count_valid(11, self.digest, sigs), view.epoch_at(10)), (5, 1))


class TestCombinedFaults(unittest.TestCase):
    class Rewrite(Fault):
        def __init__(self, tag):
            super().__init__(1.0)
            self.tag = tag

        def proposal(self, sim, node, height, rnd, block, recipients):
            return {r: self.tag for r in recipients}

        def central_commands(self, sim, centre, slot, commands):
            return commands + [self.tag]

        def compromised(self, sim):
            return {self.tag}

    def begin(self, fault):
        import random
        fault.begin_run(None, random.Random(0))
        return fault

    def test_outages_take_each_site_down_in_its_own_window(self):
        f = self.begin(Outages({"v5": (10.0, math.inf), "v4": (20.0, 30.0)}))
        self.assertEqual([f.node_up(None, "v5", t) for t in (9.0, 10.0, 1e9)], [True, False, False])
        self.assertEqual([f.node_up(None, "v4", t) for t in (19.0, 25.0, 30.0)], [True, False, True])
        self.assertTrue(f.node_up(None, "v0", 25.0))
        self.assertTrue(self.begin(Outages({"v5": (0.0, math.inf)}, p_run=0.0)).node_up(None, "v5", 1.0))
        self.assertEqual(f.describe()["windows"], {"v4": [20.0, 30.0], "v5": [10.0, None]})
        self.assertIsInstance(build("outages", windows={"v5": (0, 1)}), Outages)

    def test_combined_needs_every_fault_up_and_lets_the_first_changer_decide(self):
        f = self.begin(Combined(Outages({"v5": (10.0, math.inf)}), Offline(["v4"], start=0.0, end=5.0),
                                self.Rewrite("a"), self.Rewrite("b")))
        self.assertEqual([f.node_up(None, "v5", 11.0), f.node_up(None, "v4", 1.0), f.node_up(None, "v4", 6.0)],
                         [False, False, True])
        self.assertEqual(f.proposal(None, "v0", 1, 0, "blk", ["v1", "v2"]), {"v1": "a", "v2": "a"})
        self.assertEqual(f.vote(None, "v0", PRECOMMIT, 1, 0, "bid", ["v1"]), {"v1": "bid"})
        self.assertEqual(f.central_commands(None, "centre", 0, []), ["a", "b"])
        self.assertEqual(f.compromised(None), {"a", "b"})
        self.assertEqual([d["label"] for d in f.describe()["faults"]], ["outages", "offline", "honest", "honest"])

    def test_the_governance_faults_build_by_name(self):
        self.assertIsInstance(build("governance_capture", stolen=["admin"]), GovernanceCapture)
        self.assertIsInstance(build("list_tamper", feeder="S1-F1"), ListTamper)
        with self.assertRaises(ValueError):
            GovernanceCapture(["admin"], mode="no-such-mode")


class TestRotationOnD(unittest.TestCase):
    """v5 and v6 bombed at the strike, v4 lost at hour 6: the other operators approve moving seats
    v5, v6 to the spares v7, v8 half an hour after the strike, or never."""

    @classmethod
    def setUpClass(cls):
        cls.cfg, supply, strike = island("D")
        lose = Outages({"v5": (strike, math.inf), "v6": (strike, math.inf), "v4": (THIRD, math.inf)})
        cls.gov = approved_rotation(cls.cfg, strike + 0.5 * H)
        cls.sim = Simulator(cls.cfg, lose, 0, specs=SPECS, supply=supply, governance=cls.gov).run()
        cls.stuck = Simulator(cls.cfg, lose, 0, specs=SPECS, supply=supply,
                              governance=GovernanceRules(cls.cfg, SPECS)).run()
        cls.com = cls.sim.link.com
        cls.m = cls.com.membership
        cls.h = cls.m.epochs[-1][0] - 1                     # height of the block carrying the rotation

    def test_the_rotation_commits_before_the_third_loss_and_the_spares_take_the_seats(self):
        self.assertEqual(len(self.m.epochs), 2)
        self.assertEqual(self.m.epochs[1], (self.h + 1, 2, {**{v: v for v in V}, **ROTATION}))
        self.assertLess(min(c["t"] for c in self.com.decisions[self.h].values()), THIRD)
        self.assertEqual(self.com.stats["handovers"], 2)
        self.assertEqual([self.com.host(s) for s in ("v4", "v5", "v6")], ["v4", "v7", "v8"])
        main = [e["hash"] for e in self.com.nodes["v0"].chain]
        for seat in ROTATION:
            spare = [e["hash"] for e in self.com.nodes[seat].chain]
            self.assertGreater(len(spare), self.h + 1)       # the spare kept deciding after the handover
            self.assertEqual(spare[:len(main)], main[:len(spare)])
            self.assertLessEqual(abs(len(spare) - len(main)), 1)

    def test_every_substation_switches_its_key_list_from_the_chain(self):
        for s in self.sim.link.subs.values():
            self.assertEqual(s.v.members.changes, [(self.h, 2)])
            self.assertEqual(s.v.members.hosts, self.m.epochs[-1][2])
            self.assertEqual((s.v.epoch, s.v.refused), (2, []))
            self.assertEqual([a["height"] for a in s.v.accepted], list(range(1, len(s.v.accepted) + 1)))

    def test_with_the_rotation_the_island_is_still_dispatched_after_the_third_loss(self):
        n = len(self.sim.link.subs)
        self.assertGreaterEqual(after_event(self.sim.log, self.cfg, THIRD, n)["fresh_after"], 0.99)
        self.assertEqual(len(self.stuck.link.com.membership.epochs), 1)
        self.assertEqual(after_event(self.stuck.log, self.cfg, THIRD, n)["fresh_after"], 0.0)

    def test_every_stored_proof_checks_against_the_schedule_and_old_keys_stop_counting(self):
        chain, proofs = self.com.nodes["v0"].chain, self.com.nodes["v0"].proofs
        for e, p in zip(chain, proofs):
            self.assertEqual(verify_commit(self.gov.keys, self.cfg, audit.body(e), p, self.m), "")
        block = audit.body(chain[self.h])                    # the first block of epoch 2
        self.assertEqual((block["height"], block["epoch"]), (self.h + 1, 2))
        bid = block_id(block)
        digest = vote_digest(self.cfg, PRECOMMIT, self.h + 1, 0, bid, 2)
        old = make_proof(self.h + 1, 0, bid, {s: self.gov.keys.sign(s, digest) for s in V[2:]})
        new = make_proof(self.h + 1, 0, bid, {s: self.m.sign(s, self.h + 1, digest) for s in V[2:]})
        self.assertEqual(verify_commit(self.gov.keys, self.cfg, block, old, self.m), "insufficient_quorum")
        self.assertEqual(verify_commit(self.gov.keys, self.cfg, block, new, self.m), "")
        self.assertEqual(verify_commit(self.gov.keys, self.cfg, block, new), "wrong_epoch")   # never applied it
        view = self.sim.link.subs[sorted(self.sim.link.subs)[0]].v.members
        self.assertEqual((view.count_valid(self.h + 1, digest, old["sigs"]),
                          view.count_valid(self.h + 1, digest, new["sigs"])), (3, 5))


class TestStolenKeys(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cfg, supply, strike = island("D", seed=1)
        cls.revoke = {}
        for rotate in (True, False):
            gov = approved_rotation(cfg, strike + H) if rotate else GovernanceRules(cfg, SPECS)
            cv = CompromisedValidators(V[2:], "restore_all", start=THIRD)
            fault = Combined(Outages({"v5": (strike, math.inf), "v6": (strike, math.inf)}), cv)
            cls.revoke[rotate] = (Simulator(cfg, fault, 0, specs=SPECS, supply=supply, governance=gov).run(), cv)
        cls.capture = {}
        for arch, mode, stolen in (("C", "admin", ("admin",)), ("D", "quorum", ("v6",))):
            cfg, supply, _ = island(arch)
            fault = GovernanceCapture(stolen, "restore_all", start=4 * H, hosts=X)
            gov = GovernanceRules(cfg, SPECS, mode=mode, extra_hosts=X)
            cls.capture[arch] = (Simulator(cfg, fault, 0, specs=SPECS, supply=supply, governance=gov).run(), fault)
        cls.honest_d = Simulator(cfg, None, 0, specs=SPECS, supply=supply,
                                 governance=GovernanceRules(cfg, SPECS, mode="quorum", extra_hosts=X)).run()

    def test_after_the_rotation_the_bombed_sites_keys_no_longer_make_a_quorum(self):
        sim, cv = self.revoke[True]
        self.assertEqual(len(sim.link.com.membership.epochs), 2)
        self.assertTrue(cv.forged)
        self.assertEqual(forged_executed(sim.log), 0)
        refused = [e for e in sim.log.of_kind(EventKind.COMMAND_REJECTED)
                   if e.t >= THIRD and e.data.get("reason") == "insufficient_quorum"]
        self.assertTrue(refused)

    def test_without_the_rotation_the_same_five_keys_still_command_the_substations(self):
        sim, cv = self.revoke[False]
        self.assertEqual(len(sim.link.com.membership.epochs), 1)
        self.assertGreater(forged_executed(sim.log), 0)

    def test_c_admin_key_moves_every_seat_to_the_attacker_and_the_substations_follow(self):
        sim, fault = self.capture["C"]
        hosts = dict(zip(V, X))
        self.assertEqual(sim.link.com.membership.epochs[-1][2], hosts)
        self.assertIsNotNone(fault.captured_at)
        self.assertGreaterEqual(fault.captured_at, 4 * H)
        for s in sim.link.subs.values():
            self.assertEqual(s.v.members.hosts, hosts)
        self.assertGreater(forged_executed(sim.log), 0)

    def test_one_validator_key_in_d_cannot_move_the_seats(self):
        sim, fault = self.capture["D"]
        self.assertGreater(fault.proposed, 0)
        self.assertEqual(len(sim.link.com.membership.epochs), 1)
        self.assertIsNone(fault.captured_at)
        self.assertEqual(forged_executed(sim.log), 0)
        self.assertTrue(all(not g for g in ledger_governance(sim).values()))
        self.assertEqual(decisions(sim.log), decisions(self.honest_d.log))


class TestCriticalList(unittest.TestCase):
    """The authority adds S2-F2 (a shelter) at hour 6; an attacker removes S1-F1 (the hospital) at hour 4."""

    @classmethod
    def setUpClass(cls):
        cfg, supply, _ = island("D")
        cls.d = {}
        for case in ("none", "add", "both"):
            gov = GovernanceRules(cfg, SPECS, mode="quorum")
            if case != "none":
                gov.submit(gov.sign(critical_tx("S2-F2", True), AUTHORITY), 6 * H)
            fault = ListTamper("S1-F1", bad=("v6",), start=4 * H) if case == "both" else None
            cls.d[case] = (Simulator(cfg, fault, 0, specs=SPECS, supply=supply, governance=gov).run(), fault)
        cls.central = {}
        for arch in ("A", "B"):
            cfg, supply, _ = island(arch)
            sim = Simulator(cfg, ListTamper("S1-F1", start=4 * H), 0, specs=SPECS, supply=supply)
            sim.link.change_list("S2-F2", True, 6 * H)
            cls.central[arch] = sim.run()

    def test_the_signed_addition_sits_on_every_ledger_and_takes_effect(self):
        sim = self.d["add"][0]
        found = ledger_governance(sim)
        self.assertEqual(set(found), set(V))
        heights = {h for txs in found.values() for h, _ in txs}
        self.assertEqual(len(heights), 1)
        for txs in found.values():
            self.assertEqual([(t["feeder"], t["critical"], t["signer"]) for _, t in txs], [("S2-F2", True, AUTHORITY)])
        self.assertEqual(sim.link.dispatch.gov_state(sim.link.com.nodes["v0"])["critical"], {"S2-F2": True})
        self.assertGreater(on_share(sim, "S2-F2", 6 * H), on_share(self.d["none"][0], "S2-F2", 6 * H) + 0.5)

    def test_the_unsigned_removal_never_reaches_a_ledger_nor_a_decision(self):
        sim, fault = self.d["both"]
        self.assertGreater(fault.proposed, 0)
        for txs in ledger_governance(sim).values():
            self.assertEqual([t["feeder"] for _, t in txs], ["S2-F2"])
        self.assertEqual(decisions(sim.log), decisions(self.d["add"][0].log))
        self.assertEqual(on_share(sim, "S1-F1", 4 * H), on_share(self.d["add"][0], "S1-F1", 4 * H))

    def test_a_centre_database_takes_both_changes_and_only_b_substations_hold_the_hospital(self):
        a, b = self.central["A"], self.central["B"]
        self.assertEqual(a.link.critical, {"S1-F1": False, "S2-F2": True})
        self.assertTrue(any(e.data.get("action") == "list_edit" for e in a.log.of_kind(EventKind.FAULT_ACTION)))
        self.assertGreater(on_share(a, "S2-F2", 6 * H), 0.999)
        self.assertLess(on_share(a, "S1-F1", 4 * H), 1.0)    # the hospital was cut
        self.assertEqual(on_share(b, "S1-F1", 4 * H), 1.0)
        self.assertTrue(any(e.data.get("reason") == "policy_violation" and e.data.get("feeder") == "S1-F1"
                            for e in b.log.of_kind(EventKind.COMMAND_REJECTED)))


if __name__ == "__main__":
    unittest.main()
