"""The after-the-fact audit (gridq/audit.py, experiment 7): what the substations and centres keep,
the five checks on untouched and rewritten records, and naming double signers."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from gridq import audit  # noqa: E402
from gridq.chain import verify_chain  # noqa: E402
from gridq.config import GridConfig  # noqa: E402
from gridq.consensus.messages import PRECOMMIT, make_proof, verify_commit, vote_digest  # noqa: E402
from gridq.faults import CompromisedValidators  # noqa: E402
from gridq.sim import simulate  # noqa: E402
from gridq.substation import valid_report  # noqa: E402

CFG = GridConfig(horizon_h=6.0)
V = [f"v{i}" for i in range(7)]


class TestOnD(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sim = simulate(CFG.with_(arch="D"))
        cls.hop = cls.sim.link
        cls.cfg, cls.keys, cls.d = cls.sim.cfg, cls.hop.com.keys, cls.hop.dispatch
        cls.chain, cls.proofs = cls.hop.com.nodes["v0"].chain, cls.hop.com.nodes["v0"].proofs
        cls.light = audit.checkpoints(s.v.accepted for s in cls.hop.subs.values())
        cls.others = [cls.hop.com.nodes[v].chain for v in V[1:]]
        cls.k = next(i for i, e in enumerate(cls.chain) if e["payload"]["commands"])

    def test_substations_keep_every_block_they_applied(self):
        for s in self.hop.subs.values():
            self.assertEqual([a["height"] for a in s.v.accepted], list(range(1, len(self.chain) + 1)))
            self.assertEqual([a["hash"] for a in s.v.accepted], [e["hash"] for e in self.chain])
            self.assertEqual(s.v.refused, [])

    def test_untouched_copies_pass_every_check(self):
        flags = audit.audit_chain(self.cfg, self.keys, self.d, self.chain, self.proofs, self.others, self.light)
        self.assertEqual(flags, {c: False for c in audit.CHECKS})
        index = audit.SigIndex(self.cfg, self.keys)
        for n in self.hop.com.nodes.values():
            index.add(n.proofs)
        self.assertEqual(index.double_signers(), {})

    def test_relink_keeps_the_chain_whole_but_changes_every_later_hash(self):
        payload = audit.edit_payload(self.chain[self.k]["payload"], "command")
        new = audit.relink(self.chain, self.k, dict(audit.body(self.chain[self.k]), payload=payload))
        self.assertTrue(verify_chain(new)["ok"])
        self.assertEqual([e["hash"] for e in new[:self.k]], [e["hash"] for e in self.chain[:self.k]])
        self.assertTrue(all(a["hash"] != b["hash"] for a, b in zip(new[self.k:], self.chain[self.k:])))

    def test_a_flipped_command_below_quorum(self):
        payload = audit.edit_payload(self.chain[self.k]["payload"], "command")
        chain, proofs = audit.tamper_chain(self.cfg, self.keys, self.chain, self.proofs, self.k, payload, V[3:])
        flags = audit.audit_chain(self.cfg, self.keys, self.d, chain, proofs, self.others, self.light)
        self.assertEqual(flags, {"chain": False, "signed": True, "replicas": True, "light": True, "rule": True})
        self.assertEqual(audit.rule_violations(self.d, chain), [self.chain[self.k]["height"]])

    def test_quorum_resigns_and_is_named_but_the_substations_still_catch_it(self):
        payload = audit.edit_payload(self.chain[self.k]["payload"], "command")
        chain, proofs = audit.tamper_chain(self.cfg, self.keys, self.chain, self.proofs, self.k, payload, V)
        self.assertEqual(verify_commit(self.keys, self.cfg, audit.body(chain[self.k]), proofs[self.k]), "")
        flags = audit.audit_chain(self.cfg, self.keys, self.d, chain, proofs, [chain] * 6, self.light)
        self.assertEqual(flags, {"chain": False, "signed": False, "replicas": False, "light": True, "rule": True})
        index = audit.SigIndex(self.cfg, self.keys)
        for s in self.hop.subs.values():
            index.add(a["proof"] for a in s.v.accepted)
        named = index.named_by(proofs[self.k:])
        self.assertTrue(named and set(named) <= set(V))
        self.assertGreaterEqual(len(named), self.cfg.f + 1)

    def test_a_quiet_input_change_keeps_the_rule_happy(self):
        quiet = []
        for i, (e, view, counts, _) in enumerate(audit.replay_chain(self.d, self.chain)):
            new = audit.silent_supply(e["payload"]["measurements"], lambda m: audit.chain_commands(
                self.d, e, view, counts, dict(e["payload"], measurements=m)) == e["payload"]["commands"])
            if new is not None and e["payload"]["commands"]:
                quiet.append((i, e, new))
        self.assertTrue(quiet)
        k, e, new = quiet[0]
        self.assertNotEqual(new["supply_kw"], e["payload"]["measurements"]["supply_kw"])
        payload = audit.edit_payload(e["payload"], "input", measurements=new)
        chain, proofs = audit.tamper_chain(self.cfg, self.keys, self.chain, self.proofs, k, payload, V)
        self.assertEqual(audit.rule_violations(self.d, chain), [])
        self.assertTrue(audit.audit_chain(self.cfg, self.keys, self.d, chain, proofs, [], self.light)["light"])

    def test_double_signing_is_named_from_two_proofs(self):
        e, p = self.chain[self.k], self.proofs[self.k]
        other = "f" * 64
        digest = vote_digest(self.cfg, PRECOMMIT, e["height"], p["round"], other)
        fake = make_proof(e["height"], p["round"], other, {v: self.keys.sign(v, digest) for v in V[2:]})
        index = audit.SigIndex(self.cfg, self.keys).add([p, fake])
        self.assertEqual(set(index.double_signers()), set(p["sigs"]) & set(V[2:]))


class TestOnA(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sim = simulate(CFG.with_(arch="A"))
        cls.link = cls.sim.link
        cls.cfg, cls.keys, cls.specs = cls.sim.cfg, cls.link.keys, cls.sim.specs
        c = cls.link.centres["centre"]
        cls.ledger, cls.sigs = c.ledger, c.ledger_sigs
        cls.receipts = [r for s in cls.link.subs.values() for r in s.v.receipts]
        cls.authentic = staticmethod(lambda r: valid_report(cls.cfg, cls.link.sub_keys, cls.link.feeders, r))
        cls.k = next(i for i, e in enumerate(cls.ledger) if e["commands"])

    def audit(self, ledger, sigs):
        return audit.audit_centre(self.cfg, self.keys, self.specs, ledger, sigs, "centre", [ledger], self.receipts,
                                  self.authentic)

    def test_the_centre_keeps_a_signed_entry_per_decision(self):
        self.assertEqual(len(self.ledger), self.cfg.n_dispatches)
        self.assertEqual([e["slot"] for e in self.ledger], list(range(self.cfg.n_dispatches)))
        self.assertEqual(self.link.centres["backup"].ledger, [])
        self.assertEqual(self.audit(self.ledger, self.sigs), {c: False for c in audit.CHECKS})
        self.assertEqual(len(self.receipts), sum(len(e["commands"]) for e in self.ledger))

    def test_a_flipped_command_shows_in_the_receipts_and_the_rule(self):
        entry = audit.edit_payload(self.ledger[self.k], "command")
        ledger, sigs = audit.tamper_centre(self.keys, self.ledger, self.k, audit.body(entry), "centre")
        self.assertEqual(self.audit(ledger, sigs),
                         {"chain": False, "signed": False, "replicas": False, "light": True, "rule": True})
        self.assertEqual(audit.receipt_conflicts(self.keys, ledger, self.receipts, "centre"), 1)

    def test_a_quiet_input_change_is_caught_by_nothing(self):
        quiet = []
        for i, (e, view, base) in enumerate(audit.replay_centre(self.specs, self.ledger)):
            new = audit.silent_supply(e["measurements"], lambda m: audit.centre_commands(
                self.cfg, self.specs, e, view, base, m) == e["commands"])
            if new is not None and e["commands"]:
                quiet.append((i, e, new))
        self.assertTrue(quiet)
        k, e, new = quiet[0]
        ledger, sigs = audit.tamper_centre(self.keys, self.ledger, k,
                                           audit.body(audit.edit_payload(e, "input", measurements=new)), "centre")
        self.assertEqual(self.audit(ledger, sigs), {c: False for c in audit.CHECKS})


class TestForgedChain(unittest.TestCase):
    def test_q_keys_forge_and_the_audit_finds_and_names_them(self):
        cfg = CFG.with_(arch="C")
        fault = CompromisedValidators(V[2:], "restore_all", start=4 * 3600.0)
        sim = simulate(cfg, fault)
        hop = sim.link
        ledgers = [n.chain for n in hop.com.nodes.values()]
        records = [s.v.accepted for s in hop.subs.values()]
        foreign = audit.foreign_blocks(ledgers, records)
        self.assertTrue(foreign)
        self.assertTrue(foreign <= {(h, bid) for h, bid, _ in fault.forged})
        index = audit.SigIndex(cfg, hop.com.keys)
        for n in hop.com.nodes.values():
            index.add(n.proofs)
        for rec in records:
            index.add(a["proof"] for a in rec)
        named = set(index.double_signers())
        self.assertTrue(named and named <= set(V[2:]))
        self.assertTrue(audit.rule_violations(hop.dispatch, audit.record_chain(records[0])))


if __name__ == "__main__":
    unittest.main()
