"""Experiment 7 (docs/DESIGN.md section 5): the record after the event: who can rewrite it, who notices, who is named.

Experiments 1 to 6 test the decision: whether a wrong command reaches a
breaker. This one tests what is left afterwards, the part of a blockchain that
BFT consensus alone does not give: one hash-chained ledger, held by seven
organisations, every block signed by Q of them, with every substation keeping
the blocks and proofs it executed (gridq/audit.py has the auditor's checks).
The auditor is anyone given the copies after the event: a regulator, a court,
the inquiry after a war.

Part tamper: after an honest 24-hour island event (check_island's default:
a strike near hour 3, 45 % of the peak after it), someone rewrites one
decision of the record, re-links every hash after it and signs what they can:

  D t   t of D's 7 validators collude (t = 1, 2, 4, 5, 7) and replace their own
        copies; from t = Q = 5 on they sign new commit proofs. t = 7 is also C's
        insider: in C one organisation runs all seven validators
  A     the dispatch centre's operator rewrites the centre's ledger and the
        backup centre's copy, and signs every entry again with the centre key

  command  one command's target flipped (hiding or inventing a switching)
  input    one slot's measured supply changed as far as the rule's commands
           stay the same (a quiet rewrite of what the decision was based on:
           audit.SILENT_FACTORS, up to 20 %)

at POSITIONS random decisions that sent commands, per island. The five checks
(audit.CHECKS) run on the presented copy: chain, signed, replicas, light,
rule. Checks pass when:
  * on the untouched records no check flags anything and nobody is named;
  * D, every t and both edits: the substations' kept hashes catch every
    rewrite; the copy's own chain never does (it was re-linked); the proofs
    catch it exactly when t < Q, the other copies exactly when t < 7, the rule
    every flipped command and no quiet input;
  * D with t >= Q: every rewrite names at least f + 1 colluders (two valid
    precommits for different blocks at one height and round), never an
    honest validator;
  * A: a flipped command is caught by the rule and by the substations'
    receipts, which name only the centre as a whole; a quiet input rewrite is
    caught by nothing.

Part forge: experiment 5's attacks, then the audit. Ten minutes after the
strike the attacker sends restore_all, cut_critical or starve commands until
the end of the day:
  A    a hacked dispatch centre (faults.HackedCentre)
  C4   4 validators' keys (more than f, fewer than Q): forged proofs are short
  C5   5 validators' keys (Q): forged blocks are executed (experiment 5)
The auditor gets every validator's ledger, every substation's applied and
refused blocks with their proofs, the centre's ledger and the receipts.
Checks pass when:
  * C5: in every run forged blocks are executed, and the audit finds every one
    of them (on no validator's ledger), finds forged blocks against the rule
    (an empty forged block can agree with it) and never an honest one, names
    at least f + 1 compromised validators and no honest one, while no validator
    noticed anything during the run (no evidence logged);
  * C4: nothing is executed, and whoever the refused proofs name is
    compromised;
  * A: the attack is executed in every run and the centre's own ledger shows
    entries against the rule (as long as the attacker leaves the ledger alone:
    part tamper shows the centre's operator could rewrite it), naming only
    the centre key.

Writes <out>.csv, .meta.json, .svg (tamper) and <out>_forge.csv, .meta.json,
.svg, and exits with status 1 if a check fails.

  python3 experiments/exp7_audit.py [--part tamper|forge|all] [--quick] [--seeds 5] [--runs 4]
      [--positions 10] [--workers 4] [--out results/main/exp7_audit] [--shard I/N | --merge N]
"""
from __future__ import annotations

import os
import random
import sys
from collections import Counter, defaultdict

import common
from gridq import audit
from gridq.config import GridConfig
from gridq.events import EventKind
from gridq.faults import CompromisedValidators, HackedCentre
from gridq.loads import Loads, default_island
from gridq.power import supply_scenario
from gridq.sim import Simulator
from gridq.substation import valid_report
from gridq.svgchart import matrix

V = [f"v{i}" for i in range(7)]
START_AFTER_S = 600.0
EDITS = (("command", "改一道指令"), ("input", "悄悄改輸入（供電量）"))
TAMPERERS = (   # key, label, colluding validators (None: A's centre operator)
    ("D1", "D：1 個驗證者改自己那份", 1),
    ("D2", "D：2 個串通（f）", 2),
    ("D4", "D：4 個串通（少於 Q）", 4),
    ("D5", "D：5 個串通（Q，可重簽證明）", 5),
    ("D7", "C 內部人員，或 D 的 7 個全串通", 7),
    ("A", "A：調度中心改自己的紀錄並重簽", None),
)
CHECK_LABELS = (("chain", "雜湊鏈\n自身"), ("signed", "簽章\n（Q 簽／中心簽）"), ("replicas", "其他\n副本"),
                ("light", "變電所\n留存"), ("rule", "規則\n重算"), ("any", "任一\n發現"))
MODES = (("restore_all", "全部復電"), ("cut_critical", "切掉關鍵饋線"), ("starve", "讓 S4 一直停電"))
NAME_AT_LEAST = GridConfig().f + 1     # accountable safety: a fork names at least f + 1 double signers
FORGERS = (("A", "A", "A：駭入調度中心", None), ("C4", "C", "C、D：4 把金鑰（少於 Q）", 4),
           ("C5", "C", "C、D：5 把金鑰（Q）", 5))


# ---------------------------------------------------------------- part tamper

def _tally(flags, named, colluders, need=0):
    c = Counter(n=1)
    c["named_short"] += int(len(named & colluders) < need)
    for k, x in flags.items():
        c[k] += int(x)
    c["any"] += int(any(flags.values()))
    c["named_right"] += len(named & colluders)
    c["named_wrong"] += len(named - colluders)
    c["named_any"] += int(bool(named))
    return c


def tamper_d(seed, run, positions):
    """D's honest island, then every rewrite: {(edit, tamperer): Counter}, false alarms on the untouched copies."""
    sim = Simulator(GridConfig(arch="D", seed=seed), None, run).run()
    hop, cfg = sim.link, sim.cfg
    keys, dispatch, names = hop.com.keys, hop.dispatch, hop.com.names
    copies = {v: (hop.com.nodes[v].chain, hop.com.nodes[v].proofs) for v in names}
    records = [s.v.accepted for s in hop.subs.values()]
    light = audit.checkpoints(records)
    index = audit.SigIndex(cfg, keys)
    for v in names:
        index.add(copies[v][1])
    for rec in records:
        index.add(a["proof"] for a in rec)
    false = Counter()
    for v in names:
        flags = audit.audit_chain(cfg, keys, dispatch, *copies[v], [copies[o][0] for o in names if o != v], light)
        false.update({k: int(x) for k, x in flags.items()})
    false["named"] += len(index.double_signers())

    chain, proofs = copies[names[0]]
    states = list(audit.replay_chain(dispatch, chain))
    rng = random.Random(f"exp7-tamper-D-{seed}-{run}")
    picks = _picks(rng, positions, chain, lambda e: e["payload"],
                   lambda i, m: audit.chain_commands(dispatch, states[i][0], states[i][1], states[i][2],
                                                     dict(chain[i]["payload"], measurements=m)))
    out = defaultdict(Counter)
    for edit, items in picks.items():
        for i, payload, change in items:
            out[(edit, "change_D")].update(n=1, sum=abs(change))
            rule = bool(audit.rule_violations(dispatch, audit.relink(chain, i, dict(audit.body(chain[i]),
                                                                                   payload=payload))))
            for key, _, t in TAMPERERS[:-1]:
                colluders = set(names[len(names) - t:])
                new_chain, new_proofs = audit.tamper_chain(cfg, keys, chain, proofs, i, payload, colluders)
                replicas = [new_chain] * (t - 1) + [copies[v][0] for v in names if v not in colluders]
                flags = audit.audit_chain(cfg, keys, dispatch, new_chain, new_proofs, replicas, light, rule=rule)
                named = set(index.named_by(new_proofs[i:]))
                out[(edit, key)] += _tally(flags, named, colluders, NAME_AT_LEAST if t >= cfg.quorum else 0)
    return out, false


def tamper_a(seed, run, positions):
    """A's honest island, then the centre operator's rewrites."""
    sim = Simulator(GridConfig(arch="A", seed=seed), None, run).run()
    link, cfg, specs = sim.link, sim.cfg, sim.specs
    keys, centre = link.keys, link.centres["centre"]
    ledger, sigs = centre.ledger, centre.ledger_sigs
    receipts = [r for s in link.subs.values() for r in s.v.receipts]
    authentic = lambda r: valid_report(cfg, link.sub_keys, link.feeders, r)  # noqa: E731
    false = Counter({k: int(x) for k, x in audit.audit_centre(cfg, keys, specs, ledger, sigs, "centre", [list(ledger)],
                                                                receipts, authentic).items()})
    false["named"] += int(audit.receipt_conflicts(keys, ledger, receipts, "centre") > 0)

    states = list(audit.replay_centre(specs, ledger))
    rng = random.Random(f"exp7-tamper-A-{seed}-{run}")
    picks = _picks(rng, positions, ledger, lambda e: e,
                   lambda i, m: audit.centre_commands(cfg, specs, ledger[i], states[i][1], states[i][2], m))
    out = defaultdict(Counter)
    for edit, items in picks.items():
        for i, entry, change in items:
            out[(edit, "change_A")].update(n=1, sum=abs(change))
            new_ledger, new_sigs = audit.tamper_centre(keys, ledger, i, audit.body(entry), "centre")
            # the backup's copy belongs to the same operator, who rewrote it too
            flags = audit.audit_centre(cfg, keys, specs, new_ledger, new_sigs, "centre", [new_ledger], receipts,
                                       authentic)
            named = {"centre"} if audit.receipt_conflicts(keys, new_ledger, receipts, "centre") else set()
            out[(edit, "A")] += _tally(flags, named, {"centre"})
    return out, false


def _picks(rng, positions, entries, payload_of, rule_for):
    """Up to `positions` rewrites per edit at entries that sent commands: (index, new payload or entry, change)."""
    cand = [i for i, e in enumerate(entries) if payload_of(e)["commands"]]
    picks = {"command": [], "input": []}
    for i in rng.sample(cand, min(positions, len(cand))):
        p = payload_of(entries[i])
        picks["command"].append((i, audit.edit_payload(p, "command", index=rng.randrange(len(p["commands"]))), 0.0))
    order = list(cand)
    rng.shuffle(order)
    for i in order:
        if len(picks["input"]) >= positions:
            break
        p = payload_of(entries[i])
        new = audit.silent_supply(p["measurements"], lambda m: rule_for(i, m) == p["commands"])
        if new is not None:
            picks["input"].append((i, audit.edit_payload(p, "input", measurements=new),
                                   new["supply_kw"] / p["measurements"]["supply_kw"] - 1.0))
    return picks


def tamper_job(args):
    seed, run, positions = args
    d, false_d = tamper_d(seed, run, positions)
    a, false_a = tamper_a(seed, run, positions)
    return {"cells": {f"{e}|{k}": dict(c) for (e, k), c in list(d.items()) + list(a.items())},
            "false_D": dict(false_d), "false_A": dict(false_a)}


def tamper_rows(results):
    cells = defaultdict(Counter)
    false_d, false_a = Counter(), Counter()
    for res in results:
        for k, c in res["cells"].items():
            cells[k].update(c)
        false_d.update(res["false_D"])
        false_a.update(res["false_A"])
    rows = []
    for edit, edit_label in EDITS:
        for key, label, t in TAMPERERS:
            c = cells[f"{edit}|{key}"]
            n = c["n"]
            share = {k: c[k] / n if n else 0.0 for k, _ in CHECK_LABELS}
            if t is None:
                expect = ({"rule": 1.0, "light": 1.0, "any": 1.0} if edit == "command" else {})
                expect = {k: expect.get(k, 0.0) for k, _ in CHECK_LABELS}
                ok = all(share[k] == v for k, v in expect.items()) and (
                    c["named_any"] == (n if edit == "command" else 0)) and c["named_wrong"] == 0
            else:
                expect = {"chain": 0.0, "signed": 1.0 if t < 5 else 0.0, "replicas": 1.0 if t < 7 else 0.0,
                          "light": 1.0, "rule": 1.0 if edit == "command" else 0.0, "any": 1.0}
                ok = all(share[k] == v for k, v in expect.items()) and c["named_wrong"] == 0 and (
                    c["named_any"] == (n if t >= 5 else 0)) and c["named_short"] == 0
            change = cells[f"{edit}|change_{'A' if t is None else 'D'}"]
            rows.append(dict(
                edit=edit, edit_label=edit_label, tamperer=key, label=label, colluders="" if t is None else t,
                positions=n, **{k: round(share[k], 4) for k, _ in CHECK_LABELS},
                named_positions=round(c["named_any"] / n, 4) if n else 0.0,
                named_mean=round(c["named_right"] / n, 3) if n else 0.0, named_wrong=c["named_wrong"],
                mean_supply_change=round(change["sum"] / change["n"], 4) if edit == "input" and change["n"] else "",
                passed=ok))
    false_ok = not any(false_d.values()) and not any(false_a.values())
    return rows, dict(false_d), dict(false_a), false_ok


def tamper_svg(rows, islands, positions):
    labels, values, tips, named, breaks = [], [], [], [], []
    for r in rows:
        labels.append(f"{r['edit_label']}｜{r['label']}")
        values.append([r[k] for k, _ in CHECK_LABELS])
        tips.append([f"{r['edit_label']}，{r['label']}：{lab.replace(chr(10), '')}在 {r[k] * 100:.0f}% 的竄改中發現"
                     for k, lab in CHECK_LABELS])
        if r["tamperer"] == "A":
            named.append("只能指認「中心」整體" if r["named_positions"] else "沒人可指認")
            breaks.append(len(labels) - 1)
        elif r["colluders"] >= 5:
            named.append(f"平均指認 {r['named_mean']:.1f} 人（{r['colluders']} 人中），誤指 {r['named_wrong']}")
        else:
            named.append("不夠 Q 把金鑰，沒有新簽章")
    return matrix(labels, [lab for _, lab in CHECK_LABELS], values, tips=tips, breaks=breaks[:-1],
                  text_cols=[("能指認誰\n（雙重簽章）", named)],
                  title="exp7 事後竄改紀錄：誰改得了、誰會發現、能指認誰",
                  subtitle=(f"誠實跑完 24 小時後，改其中一筆有指令的決策，並重算其後全部雜湊；"
                            f"{islands} 個島 × 每島 {positions} 個位置\n"
                            "D：t 個驗證者串通，換掉自己的副本；t ≥ Q = 5 時重簽提交證明。C 的 7 個節點同屬台電，"
                            "內部人員等同 D 的 t = 7\n"
                            "A：調度中心的資料庫是雜湊鏈、每筆有中心簽章；營運者改主中心與備援的紀錄並用中心金鑰重簽"),
                  heat_header="這項檢查發現竄改的比例", legend_label="比例",
                  desc="兩種竄改、六種竄改者下，五項稽核檢查各自發現竄改的比例，以及能否以雙重簽章指認竄改者")


# ---------------------------------------------------------------- part forge

def forge_c(sim, fault):
    hop, cfg = sim.link, sim.cfg
    keys, names, bad = hop.com.keys, hop.com.names, set(fault.bad)
    ledgers = [hop.com.nodes[v].chain for v in names]
    records = [s.v.accepted for s in hop.subs.values()]
    on_ledger = {(e["height"], e["hash"]) for chain in ledgers for e in chain}
    forged = {(h, bid) for h, bid, _ in fault.forged} - on_ledger     # a "forgery" equal to the committee's block is none
    applied = {(a["height"], a["hash"]) for rec in records for a in rec}
    executed = forged & applied
    foreign = audit.foreign_blocks(ledgers, records)
    against_rule = set()
    for rec in records:
        at = {a["height"]: a["hash"] for a in rec}
        against_rule |= {(h, at[h]) for h in audit.rule_violations(hop.dispatch, audit.record_chain(rec))}
    index = audit.SigIndex(cfg, keys)
    for v in names:
        index.add(hop.com.nodes[v].proofs)
    for s in hop.subs.values():
        index.add(a["proof"] for a in s.v.accepted)
        index.add(r["proof"] for r in s.v.refused)
    named = set(index.double_signers())
    honest = [v for v in names if v not in bad]
    evidence = {e.data["offender"] for e in sim.log.of_kind(EventKind.EVIDENCE) if e.actor.split(":")[1] in honest}
    accepted = [e for e in sim.log.of_kind(EventKind.COMMAND_ACCEPTED)
                if str(e.data.get("delivery", "")).startswith("forge:")]
    return dict(attack_sent=sum(n for _, _, n in fault.forged), attack_executed=len(accepted),
                forged_executed=len(executed), found=len(executed & foreign), found_wrong=len(foreign - forged),
                rule_found=len(executed & against_rule), rule_wrong=len(against_rule - forged),
                compromised=len(bad), named_right=len(named & bad), named_wrong=len(named - bad),
                refused_kept=sum(len(s.v.refused) for s in hop.subs.values()), online_evidence=len(evidence & bad))


def forge_a(sim, fault, start):
    link, cfg, specs = sim.link, sim.cfg, sim.specs
    keys, centre = link.keys, link.centres["centre"]
    receipts = [r for s in link.subs.values() for r in s.v.receipts]
    authentic = lambda r: valid_report(cfg, link.sub_keys, link.feeders, r)  # noqa: E731
    flagged = set(audit.centre_rule_violations(cfg, specs, centre.ledger, authentic))
    window = {e["height"] for e in centre.ledger if e["slot"] * cfg.dispatch_period_s >= start}
    accepted = [e for e in sim.log.of_kind(EventKind.COMMAND_ACCEPTED) if e.t >= start]
    conflicts = audit.receipt_conflicts(keys, centre.ledger, receipts, "centre")
    return dict(attack_sent=fault.sent, attack_executed=len(accepted), entries_in_window=len(window),
                rule_found=len(flagged & window), rule_wrong=len(flagged - window), receipt_conflicts=conflicts,
                compromised=1, named_right=int(bool(flagged) or conflicts > 0), named_wrong=0, online_evidence=0)


def forge_job(args):
    seed, run = args
    base = GridConfig(seed=seed)
    specs = default_island()
    supply = supply_scenario(base, Loads(base, specs, run).peak_kw(), run)
    start = supply.strike() + START_AFTER_S
    out = []
    for mode, _ in MODES:
        for key, arch, _, b in FORGERS:
            fault = (HackedCentre(mode, start=start) if b is None
                     else CompromisedValidators(V[7 - b:], mode, start=start))
            sim = Simulator(base.with_(arch=arch), fault, run, specs=specs, supply=supply).run()
            row = forge_a(sim, fault, start) if b is None else forge_c(sim, fault)
            out.append(dict(mode=mode, attacker=key, arch=arch, seed=seed, run=run, **row))
    return out


def forge_rows(results):
    cells = defaultdict(list)
    for res in results:
        for c in res:
            cells[(c["mode"], c["attacker"])].append(c)
    rows = []
    for mode, mode_label in MODES:
        for key, arch, label, b in FORGERS:
            cs = cells[(mode, key)]
            n = len(cs)
            tot = lambda k: sum(c.get(k, 0) for c in cs)  # noqa: E731
            every = lambda pred: all(pred(c) for c in cs)  # noqa: E731
            if key == "C5":
                ok = every(lambda c: c["attack_executed"] > 0 and c["found"] == c["forged_executed"] > 0
                           and c["found_wrong"] == 0 and c["rule_found"] > 0 and c["rule_wrong"] == 0
                           and c["named_right"] >= NAME_AT_LEAST and c["named_wrong"] == 0
                           and c["online_evidence"] == 0)
            elif key == "C4":
                ok = every(lambda c: c["attack_executed"] == 0 and c["forged_executed"] == 0 and c["named_wrong"] == 0
                           and c["found_wrong"] == 0 and c["rule_wrong"] == 0)
            else:
                ok = every(lambda c: c["attack_executed"] > 0 and c["rule_found"] > 0 and c["rule_wrong"] == 0
                           and c["named_right"] == 1)
            executed_runs = sum(1 for c in cs if c["attack_executed"] > 0)
            if arch == "C":
                found_share = tot("found") / tot("forged_executed") if tot("forged_executed") else None
                rule_share = tot("rule_found") / tot("forged_executed") if tot("forged_executed") else None
            else:
                found_share = None
                rule_share = tot("rule_found") / tot("entries_in_window") if tot("entries_in_window") else None
            rows.append(dict(
                mode=mode, mode_label=mode_label, attacker=key, arch=arch, label=label,
                compromised=1 if b is None else b, runs=n, executed_runs=round(executed_runs / n, 4),
                attack_sent=round(tot("attack_sent") / n, 1), attack_executed=round(tot("attack_executed") / n, 1),
                forged_executed=round(tot("forged_executed") / n, 1) if arch == "C" else "",
                found_share="" if found_share is None else round(found_share, 4),
                rule_share="" if rule_share is None else round(rule_share, 4),
                named_mean=round(tot("named_right") / n, 2), named_wrong=tot("named_wrong"),
                refused_kept=round(tot("refused_kept") / n, 1) if arch == "C" else "",
                online_evidence=tot("online_evidence"), passed=ok))
    return rows


def forge_svg(rows, runs):
    labels, values, tips, executed, named, online, breaks = [], [], [], [], [], [], []
    for r in rows:
        labels.append(f"{r['mode_label']}｜{r['label']}")
        found = None if r["found_share"] == "" else r["found_share"]
        rule = None if r["rule_share"] == "" else r["rule_share"]
        who = None if r["arch"] == "A" else r["named_mean"] / r["compromised"]
        values.append([r["executed_runs"], found, rule, who])
        tips.append([f"{r['mode_label']}，{r['label']}：{r['executed_runs'] * 100:.0f}% 的島有攻擊指令被執行，"
                     f"平均 {r['attack_executed']:.0f} 道",
                     "A 沒有其他人的帳本可比對" if found is None and r["arch"] == "A" else
                     "沒有偽造區塊被執行，無從找起" if found is None else
                     f"被執行的偽造區塊中 {found * 100:.0f}% 不在任何驗證者的帳本上",
                     "沒有偽造區塊被執行" if rule is None else
                     f"規則重算抓出 {rule * 100:.0f}% 的"
                     + ("偽造區塊" if r["arch"] == "C" else "攻擊期間決策（用中心自己的紀錄）"),
                     "A 只有中心一把金鑰，無法分辨是誰" if who is None else
                     f"平均指認 {r['named_mean']:.1f} 個被盜金鑰（共 {r['compromised']} 個），誤指 {r['named_wrong']}"])
        executed.append(f"{r['attack_executed']:.0f}")
        named.append("只知道是中心的金鑰" if r["arch"] == "A" else
                     f"{r['named_mean']:.1f}／{r['compromised']}，誤指 {r['named_wrong']}")
        online.append("—" if r["arch"] == "A" else f"{r['online_evidence']}")
        if r["attacker"] == "C5":
            breaks.append(len(labels) - 1)
    return matrix(labels, ["攻擊指令\n被執行", "偽造區塊\n被找出", "違反規則\n被找出", "被盜金鑰\n被指認"], values,
                  tips=tips, breaks=breaks[:-1],
                  text_cols=[("平均執行\n攻擊指令", executed), ("指認\n（雙重簽章）", named),
                             ("事中被驗證者\n發現（次）", online)],
                  title="exp7 事後追責：exp5 的攻擊過後，稽核找得出偽造、指認得出是誰嗎",
                  subtitle=(f"exp5 的三種攻擊，打擊後 10 分鐘起到當天結束；每列 {runs} 個島\n"
                            "C、D：攻擊者握有 4 或 5 把驗證者金鑰，每個時槽自己簽提交證明送到變電所；"
                            "稽核拿 7 份帳本與變電所留存（含被拒的區塊與證明）比對\n"
                            "A：攻擊者控制調度中心，用中心金鑰簽；稽核拿中心自己的紀錄與變電所收據"),
                  value_fmt=lambda v: "<1%" if 0 < v < 0.005 else ">99%" if 0.995 <= v < 1 else f"{v * 100:.0f}%",
                  heat_header="比例", legend_label="比例",
                  desc="exp5 三種攻擊後，事後稽核找出偽造區塊、違反規則的決策與被盜金鑰的比例")


# ---------------------------------------------------------------- main

def main():
    ap = common.common_args(seeds=5, runs=4)
    ap.add_argument("--part", choices=("tamper", "forge", "all"), default="all")
    ap.add_argument("--positions", type=int, default=10, help="tamper part: rewrites per edit and island")
    a = ap.parse_args()
    seeds, runs = (1, 2) if a.quick else (a.seeds, a.runs)
    positions = 3 if a.quick else a.positions
    out = a.out or os.path.join(common.ROOT, "results", "main", "exp7_audit")
    passed = True
    meta_base = {"experiment": "exp7_audit", "step": "docs/DESIGN.md section 7, step 6", "seeds": seeds,
                 "runs_per_seed": runs}

    if a.part in ("tamper", "all"):
        jobs = [(seed, run, positions) for seed in range(seeds) for run in range(runs)]
        results = common.run_grid(tamper_job, jobs, a, out)
        if results is not None:
            rows, false_d, false_a, false_ok = tamper_rows(results)
            print(f"{'edit':<8} {'who':<3} {'n':>4} " + " ".join(f"{k:>8}" for k, _ in CHECK_LABELS)
                  + f" {'named':>6} {'wrong':>5}")
            for r in rows:
                print(f"{r['edit']:<8} {r['tamperer']:<3} {r['positions']:>4} "
                      + " ".join(f"{r[k]:>8.2f}" for k, _ in CHECK_LABELS)
                      + f" {r['named_mean']:>6.2f} {r['named_wrong']:>5}{'' if r['passed'] else '   FAIL'}")
            print("false alarms on untouched records: D", false_d or "none", "A", false_a or "none")
            ok = all(r["passed"] for r in rows) and false_ok
            passed = passed and ok
            common.write_results(out, rows, {
                **meta_base, "part": "tamper", "positions_per_edit_and_island": positions,
                "config": GridConfig(arch="D").to_dict(), "silent_factors": list(audit.SILENT_FACTORS),
                "tamperers": {k: {"label": lab, "colluding_validators": t} for k, lab, t in TAMPERERS},
                "checks": dict(CHECK_LABELS), "false_alarms_untouched": {"D": false_d, "A": false_a},
                "pass_rule": "untouched records: no check flags, nobody named; D: light 100 %, chain 0 %, signed "
                             "100 % iff t < Q, replicas 100 % iff t < 7, rule 100 % for a flipped command and 0 % "
                             "for a quiet input, any 100 %; t >= Q: every rewrite names >= f + 1 colluders, never an "
                             "honest validator; A: a flipped command caught by rule and receipts (100 %), naming only the "
                             "centre; a quiet input rewrite caught by nothing",
                "all_passed": ok,
                "known_issues": [
                    "the tamperer signs new proofs at each proof's own round; one that signs in another round "
                    "turns provable double signing into Tendermint's 'amnesia', which needs the prevotes to prove, "
                    "so the naming column would be empty (detection is unchanged: the substations' hashes differ)",
                    "the substations' records are taken as untouched: they are four devices of the grid operator in "
                    "this island; an attacker who also controls every substation's storage is outside the model",
                    "A's strongest fair form: its database is already a signed hash chain, mirrored at the backup. "
                    "Both belong to one operator, so the replica check cannot catch that operator",
                    "the measured supply is the one input no one signs at the source (a simplification: every "
                    "validator reads the same values, lasthop.PolicyDispatch); a state report is signed by its "
                    "substation, so editing one fails its signature in A as in D",
                ]})
            with open(out + ".svg", "w", encoding="utf-8") as fh:
                fh.write(tamper_svg(rows, len(jobs), positions))
            print("wrote", out + ".svg")
            common.drop_shards(out, a)

    if a.part in ("forge", "all"):
        fout = out + "_forge"
        jobs = [(seed, run) for seed in range(seeds) for run in range(runs)]
        results = common.run_grid(forge_job, jobs, a, fout)
        if results is not None:
            rows = forge_rows(results)
            print(f"{'mode':<12} {'who':<3} {'exec':>5} {'sent':>6} {'done':>6} {'found':>6} {'rule':>6} "
                  f"{'named':>6} {'wrong':>5} {'online':>6}")
            for r in rows:
                print(f"{r['mode']:<12} {r['attacker']:<3} {r['executed_runs']:>5.2f} {r['attack_sent']:>6.0f} "
                      f"{r['attack_executed']:>6.0f} {str(r['found_share']):>6} {str(r['rule_share']):>6} "
                      f"{r['named_mean']:>6.2f} {r['named_wrong']:>5} {r['online_evidence']:>6}"
                      f"{'' if r['passed'] else '   FAIL'}")
            ok = all(r["passed"] for r in rows)
            passed = passed and ok
            common.write_results(fout, rows, {
                **meta_base, "part": "forge", "config": GridConfig(arch="C").to_dict(),
                "attack_starts_after_strike_s": START_AFTER_S, "modes": dict(MODES),
                "attackers": {k: {"arch": arch, "label": lab, "compromised_validators": b} for k, arch, lab, b in FORGERS},
                "pass_rule": "C5: forged blocks executed in every run, every executed forged block found (on no "
                             "validator's ledger), forged blocks against the rule found and no honest block flagged, "
                             ">= f + 1 compromised validators named and no honest one, no evidence during the run; C4: nothing executed, nobody honest named; A: attack "
                             "executed, the centre's own ledger shows entries against the rule, naming only the "
                             "centre",
                "all_passed": ok,
                "known_issues": [
                    "A's audit uses the centre's own ledger, which the attacker who controls the centre could "
                    "rewrite as well (part tamper): then only the receipts remain, and they carry no inputs",
                    "naming needs a compromised validator to have signed the committee's block at the same height "
                    "and round as its forgery; the compromised validators run the protocol honestly otherwise, so "
                    "they do, but an attacker who stops voting first names fewer keys (detection is unchanged)",
                    "C stands for D: the same code; in C the seven keys sit in one organisation, so naming them "
                    "says which machines were used, not which organisation failed",
                ]})
            with open(fout + ".svg", "w", encoding="utf-8") as fh:
                fh.write(forge_svg(rows, len(jobs)))
            print("wrote", fout + ".svg")
            common.drop_shards(fout, a)

    print("all checks passed" if passed else "CHECK FAILED")
    sys.exit(0 if passed else 1)


if __name__ == "__main__":
    main()
