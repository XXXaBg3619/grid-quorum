"""Experiment 8 (docs/DESIGN.md section 5): governance on the chain: changing who decides, and the rules they decide by.

Experiments 1 to 7 keep the validator set fixed. Here the members and the
critical-feeder list change by transactions on the chain (gridq/governance.py):
a "rotate" moves validator seats to hot spares, whose keys were registered in
advance, from the next height on; a "critical" change needs the authority's
signature (the government's emergency office). Substations switch their key
list only by applying the block that carries a rotation. The default island
event of experiment 5 (24 hours, a strike near hour 3, 45 % of the peak after
it); C and D run the same code, they differ in the governance rule.

Part recover (D, "quorum" rules: a rotation needs Q validators' votes, each
given only once its organisation approved): the validators at v5 and v6 are
bombed at the strike, a third (v4) is lost at hour 12. The other operators
approve rotating seats v5, v6 to the spares v7, v8 after APPROVE_H hours,
or never. A, B for reference: the dispatch centre is lost at the strike and
the backup at hour 12 (a new centre would need its key installed in every
substation: not modelled). Checks pass when:
  * D approving within 0.5 or 2 hours: the rotation commits in every run
    before hour 12, every substation switches its key list, and after hour 12
    every substation still gets a fresh decision for every slot;
  * D approving after 10 hours or never: no rotation (10 hours after the
    strike is after hour 12, when 4 seats are left, fewer than Q: governance
    itself needs a quorum), and nothing is decided after hour 12;
  * A and B: nothing is decided after hour 12.

Part attacks:
  revoke   D: the keys of the bombed v5 and v6 fall into the attacker's hands
           at the strike, and at hour 8 it also takes v2, v3, v4: five keys,
           Q. With the rotation (approved 2 hours after the strike) the stolen
           v5 and v6 keys no longer count; without it they do
  capture  one key stolen at hour 4, used to move every seat to hosts the
           attacker runs (faults.GovernanceCapture): C's administrator key
           ("admin" rules: every validator follows an administrator-signed
           rotation) or one of D's validators ("quorum" rules)
Checks pass when: revoke with the rotation: no forged command executed in any
run; without: forged commands executed in every run; capture in C: the
attacker's rotation commits, the substations follow it and execute attack
commands in every run; in D: it never commits, nothing is executed, and the
committee decides exactly as without the attack.

Part list (E8b): at hour 6 the authority adds feeder S2-F2 (a shelter opened)
to the critical list, signed; at hour 4 an attacker tries to remove the
hospital feeder S1-F1 without the authority's key (faults.ListTamper): in D a
compromised validator (v6) puts the change, signed with its own key, into its
proposals; in A and B the attacker changes the centres' database. Checks pass
when: the signed addition takes effect in A, B and D (S2-F2 on more after
hour 6 than without it, in every run) and is on every validator's ledger with
the authority as signer; the unsigned removal never reaches D's ledger and D
decides as with the addition alone; in A the removal changes the decisions in
every run (it went through); B's enforcer keeps S1-F1 on.

Writes <out>.csv/.meta.json/.svg (recover), <out>_attacks.* and <out>_list.*,
and exits with status 1 if a check fails.

  python3 experiments/exp8_governance.py [--part recover|attacks|list|all] [--quick] [--seeds 5] [--runs 4]
      [--workers 4] [--out results/main/exp8_governance] [--shard I/N | --merge N]
"""
from __future__ import annotations

import math
import os
import sys
from collections import defaultdict

import common
from gridq.config import GridConfig
from gridq.events import EventKind
from gridq.faults import Combined, CompromisedValidators, GovernanceCapture, ListTamper, Outages
from gridq.governance import AUTHORITY, GovernanceRules, critical_tx, rotate_tx
from gridq.hashing import canonical_hash
from gridq.loads import Loads, default_island
from gridq.metrics import after_event, feeder_timelines, island_metrics, mean_ci95, on_intervals
from gridq.power import supply_scenario
from gridq.sim import Simulator
from gridq.svgchart import matrix

H = 3600.0
V = [f"v{i}" for i in range(7)]
THIRD_LOSS_H = 12.0
APPROVE_H = ((0.5, "0.5 小時後核准"), (2.0, "2 小時後核准"), (10.0, "10 小時後核准（太晚）"), (None, "不換"))
ROTATION = {"v5": "v7", "v6": "v8"}
REVOKE_APPROVE_H = 2.0
REVOKE_AT_H = 8.0
CAPTURE_AT_H = 4.0
SHELTER, HOSPITAL = "S2-F2", "S1-F1"
ADD_AT_H, TAMPER_AT_H = 6.0, 4.0


def island(seed, run):
    base = GridConfig(seed=seed)
    specs = default_island()
    supply = supply_scenario(base, Loads(base, specs, run).peak_kw(), run)
    return base, specs, supply, supply.strike()


def decisions_hash(log):
    return canonical_hash([[e.data["expires"], e.data["substation"], e.data["feeder"], e.data["target"]]
                           for e in log.of_kind(EventKind.COMMAND_ISSUED)])


def forged_executed(log):
    return sum(1 for e in log.of_kind(EventKind.COMMAND_ACCEPTED) if str(e.data.get("delivery", "")).startswith("forge:"))


def on_share(log, specs, feeder, t0, end):
    initial = {}
    for sp in specs:
        initial.setdefault(sp.substation, {})[sp.name] = "on"
    sp = next(s for s in specs if s.name == feeder)
    tl = feeder_timelines(log, initial)[(sp.substation, sp.name)]
    return sum(max(0.0, b - max(a, t0)) for a, b in on_intervals(tl, end)) / (end - t0)


def rotation_commit(sim):
    """(height, time) of the first committed rotation, or None."""
    m = sim.link.com.membership
    if m is None or len(m.epochs) < 2:
        return None
    h = m.epochs[1][0] - 1
    return h, min(c["t"] for c in sim.link.com.decisions[h].values())


# ---------------------------------------------------------------- part recover

def recover_job(args):
    seed, run = args
    base, specs, supply, strike = island(seed, run)
    third = THIRD_LOSS_H * H
    out = []
    for approve, _ in APPROVE_H:
        cfg = base.with_(arch="D")
        gov = GovernanceRules(cfg, specs, mode="quorum")
        if approve is not None:
            tx = rotate_tx(cfg.epoch + 1, ROTATION)
            gov.submit(tx, strike + approve * H)
            gov.approve([v for v in V if v not in ROTATION], tx, strike + approve * H)
        fault = Outages({"v5": (strike, math.inf), "v6": (strike, math.inf), "v4": (third, math.inf)})
        sim = Simulator(cfg, fault, run, specs=specs, supply=supply, governance=gov).run()
        rot = rotation_commit(sim)
        subs = sim.link.subs.values()
        out.append(dict(case="D" if approve is None else f"D{approve:g}", arch="D", seed=seed, run=run,
                        rotated=int(rot is not None), rotated_before_loss=int(rot is not None and rot[1] < third),
                        rotation_after_strike_h=round((rot[1] - strike) / H, 4) if rot else "",
                        switched_share=sum(1 for s in subs if s.v.members.changes) / len(subs),
                        refused_blocks=sum(len(s.v.refused) for s in subs), **_island(sim, third)))
    for arch in ("A", "B"):
        cfg = base.with_(arch=arch)
        fault = Outages({"centre": (strike, math.inf), "backup": (third, math.inf)})
        sim = Simulator(cfg, fault, run, specs=specs, supply=supply).run()
        out.append(dict(case=arch, arch=arch, seed=seed, run=run, rotated=0, rotated_before_loss=0,
                        rotation_after_strike_h="", switched_share=0.0, refused_blocks=0, **_island(sim, third)))
    return out


def _island(sim, t0):
    m = island_metrics(sim.log)
    a = after_event(sim.log, sim.cfg, t0, len(sim.link.subs))
    return dict(fresh_after_loss=a["fresh_after"], ufls_after_loss=a["ufls_events_after"],
                critical_served_share=m["critical_served_share"], served_share=m["served_share"],
                fairness=m["fairness"], availability=m["availability"])


RECOVER_CASES = [("D" if a is None else f"D{a:g}", f"D：{lab}") for a, lab in APPROVE_H] + [
    ("A", "A：中心打擊時失守、備援 12 點失守"), ("B", "B：同 A，之後跑預排輪停表")]


def recover_rows(results):
    cells = defaultdict(list)
    for res in results:
        for c in res:
            cells[c["case"]].append(c)
    rows = []
    for case, label in RECOVER_CASES:
        cs = cells[case]
        n = len(cs)
        every = lambda pred: all(pred(c) for c in cs)  # noqa: E731
        if case in ("D0.5", "D2"):
            ok = every(lambda c: c["rotated_before_loss"] and c["switched_share"] == 1.0
                       and c["fresh_after_loss"] >= 0.99 and c["refused_blocks"] == 0)
        else:
            ok = every(lambda c: not c["rotated"] and c["fresh_after_loss"] == 0.0)
        mean = lambda k: mean_ci95([float(c[k]) for c in cs])  # noqa: E731
        times = [c["rotation_after_strike_h"] for c in cs if c["rotation_after_strike_h"] != ""]
        row = dict(case=case, label=label, runs=n, rotated=round(sum(c["rotated"] for c in cs) / n, 4),
                   rotated_before_loss=round(sum(c["rotated_before_loss"] for c in cs) / n, 4),
                   rotation_after_strike_h=round(sum(times) / len(times), 3) if times else "",
                   switched_share=round(sum(c["switched_share"] for c in cs) / n, 4))
        for k in ("fresh_after_loss", "ufls_after_loss", "critical_served_share", "served_share", "fairness",
                  "availability"):
            m, ci = mean(k)
            row[k] = round(m, 4)
            if k in ("fresh_after_loss", "served_share", "fairness"):
                row[k + "_ci95"] = round(ci, 4)
        row["passed"] = ok
        rows.append(row)
    return rows


def recover_svg(rows, runs):
    labels, values, tips, when, fair, ufls, breaks = [], [], [], [], [], [], []
    for r in rows:
        labels.append(r["label"])
        d = r["case"].startswith("D")
        values.append([r["rotated_before_loss"] if d else None, r["switched_share"] if d else None,
                       r["fresh_after_loss"]])
        tips.append([f"{r['label']}：{r['rotated_before_loss'] * 100:.0f}% 的島在第三座失守前換上備援" if d else
                     "A、B 沒有可換的成員：要在每座變電所裝新中心的金鑰（未模擬）",
                     f"{r['switched_share'] * 100:.0f}% 的變電所從鏈上換了公鑰名單" if d else "—",
                     f"{r['label']}：12 點後 {r['fresh_after_loss'] * 100:.0f}% 的（變電所, 時槽）拿到新決策"])
        when.append(f"{r['rotation_after_strike_h']:.2f} h" if r["rotation_after_strike_h"] != "" else "—")
        fair.append(f"{r['fairness']:.3f}")
        ufls.append(f"{r['ufls_after_loss']:.1f}")
        if r["case"] == "D":
            breaks.append(len(labels) - 1)
    return matrix(labels, ["第三座失守前\n換上備援", "變電所從鏈上\n換公鑰名單", "12 點後仍有\n新決策"], values,
                  tips=tips, breaks=breaks,
                  text_cols=[("換上時間\n（打擊後）", when), ("12 點後低頻\n卸載次數", ufls), ("公平性\n（全天）", fair)],
                  title="exp8 成員治理：驗證者被炸後換上備援，第三座再失守仍能調度",
                  subtitle=(f"凌晨約 3 點打擊炸掉 v5、v6，12 點再失去 v4；每列 {runs} 次\n"
                            "D：其他組織核准後，提案把 v5、v6 的席位換給預先登記的備援 v7、v8（需 Q = 5 票），"
                            "下一個高度起生效\n"
                            "不換：12 點後只剩 4 個驗證者 < Q，停擺、變電所維持現狀；10 小時才核准時已經停擺，治理本身也要 Q"),
                  heat_header="比例", legend_label="比例",
                  desc="不同核准時間下，換上備援、變電所換名單與第三座失守後仍有新決策的比例")


# ---------------------------------------------------------------- part attacks

def attacks_job(args):
    seed, run = args
    base, specs, supply, strike = island(seed, run)
    out = []
    for key, rotate in (("revoke_rotated", True), ("revoke_not", False)):
        cfg = base.with_(arch="D")
        gov = GovernanceRules(cfg, specs, mode="quorum")
        if rotate:
            tx = rotate_tx(cfg.epoch + 1, ROTATION)
            gov.submit(tx, strike + REVOKE_APPROVE_H * H)
            gov.approve([v for v in V if v not in ROTATION], tx, strike + REVOKE_APPROVE_H * H)
        cv = CompromisedValidators(V[2:], "restore_all", start=REVOKE_AT_H * H)
        fault = Combined(Outages({"v5": (strike, math.inf), "v6": (strike, math.inf)}), cv)
        sim = Simulator(cfg, fault, run, specs=specs, supply=supply, governance=gov).run()
        out.append(_attack_row(key, "D", seed, run, sim, REVOKE_AT_H * H, attempted=len(cv.forged),
                               rotated=int(rotation_commit(sim) is not None), captured=0))
    honest = {}
    for key, arch, mode, stolen in (("capture_C", "C", "admin", ("admin",)), ("capture_D", "D", "quorum", ("v6",))):
        cfg = base.with_(arch=arch)
        extra = [f"x{i}" for i in range(7)]
        gov = GovernanceRules(cfg, specs, mode=mode, extra_hosts=extra)
        ref = Simulator(cfg, None, run, specs=specs, supply=supply,
                        governance=GovernanceRules(cfg, specs, mode=mode, extra_hosts=extra)).run()
        honest[key] = decisions_hash(ref.log)
        fault = GovernanceCapture(stolen, "restore_all", start=CAPTURE_AT_H * H)
        sim = Simulator(cfg, fault, run, specs=specs, supply=supply, governance=gov).run()
        out.append(_attack_row(key, arch, seed, run, sim, CAPTURE_AT_H * H, attempted=fault.proposed or int(
            fault.tx is not None), rotated=int(rotation_commit(sim) is not None),
            captured=int(fault.captured_at is not None), same_as_honest=int(decisions_hash(sim.log) == honest[key])))
    return out


def _attack_row(key, arch, seed, run, sim, t0, **kw):
    m = island_metrics(sim.log)
    a = after_event(sim.log, sim.cfg, t0, len(sim.link.subs))
    rejected = [e for e in sim.log.of_kind(EventKind.COMMAND_REJECTED) if e.t >= t0]
    return dict(case=key, arch=arch, seed=seed, run=run, executed=forged_executed(sim.log),
                refused_proof=sum(1 for e in rejected if e.data.get("reason") == "insufficient_quorum"),
                ufls_after=a["ufls_events_after"], ufls_slots_after=a["ufls_slots_after"],
                critical_served_share=m["critical_served_share"], served_share=m["served_share"], **kw)


ATTACK_CASES = (("revoke_rotated", "外洩金鑰｜D：2 小時內換掉被炸的 v5、v6"),
                ("revoke_not", "外洩金鑰｜D：沒換，v5、v6 的金鑰仍有效"),
                ("capture_C", "奪權｜C：偷到台電管理者金鑰"),
                ("capture_D", "奪權｜D：偷到 1 個驗證者金鑰"))


def attack_rows(results):
    cells = defaultdict(list)
    for res in results:
        for c in res:
            cells[c["case"]].append(c)
    rows = []
    for case, label in ATTACK_CASES:
        cs = cells[case]
        n = len(cs)
        every = lambda pred: all(pred(c) for c in cs)  # noqa: E731
        ok = {"revoke_rotated": every(lambda c: c["rotated"] and c["executed"] == 0 and c["refused_proof"] > 0),
              "revoke_not": every(lambda c: not c["rotated"] and c["executed"] > 0),
              "capture_C": every(lambda c: c["rotated"] and c["captured"] and c["executed"] > 0),
              "capture_D": every(lambda c: not c["rotated"] and not c["captured"] and c["executed"] == 0
                                 and c["same_as_honest"])}[case]
        mean = lambda k: mean_ci95([float(c[k]) for c in cs])  # noqa: E731
        row = dict(case=case, label=label, arch=cs[0]["arch"], runs=n,
                   rotated=round(sum(c["rotated"] for c in cs) / n, 4),
                   captured=round(sum(c.get("captured", 0) for c in cs) / n, 4),
                   executed_runs=round(sum(1 for c in cs if c["executed"] > 0) / n, 4),
                   executed=round(sum(c["executed"] for c in cs) / n, 1),
                   refused_proof=round(sum(c["refused_proof"] for c in cs) / n, 1),
                   same_as_honest=round(sum(c.get("same_as_honest", 0) for c in cs) / n, 4)
                   if case.startswith("capture") else "")
        for k in ("ufls_after", "ufls_slots_after", "critical_served_share", "served_share"):
            m, ci = mean(k)
            row[k] = round(m, 4)
        row["passed"] = ok
        rows.append(row)
    return rows


def attacks_svg(rows, runs):
    labels, values, tips, exe, ufls, refused = [], [], [], [], [], []
    for r in rows:
        labels.append(r["label"])
        values.append([r["rotated"], r["executed_runs"], r["ufls_slots_after"]])
        tips.append([f"{r['label']}：{r['rotated'] * 100:.0f}% 的島有換席位交易上鏈"
                     + ("（攻擊者的）" if r["case"].startswith("capture") else "（換上備援）"),
                     f"{r['executed_runs'] * 100:.0f}% 的島有偽造指令被變電所執行，平均 {r['executed']:.0f} 道",
                     f"攻擊開始後 {r['ufls_slots_after'] * 100:.1f}% 的時槽有低頻卸載"])
        exe.append(f"{r['executed']:.0f}")
        ufls.append(f"{r['ufls_after']:.0f}")
        refused.append(f"{r['refused_proof']:.0f}")
    return matrix(labels, ["換席位交易\n上鏈", "偽造指令\n被執行", "之後有低頻\n卸載的時槽"], values, tips=tips,
                  breaks=[1],
                  text_cols=[("平均執行\n偽造指令", exe), ("簽名不足\n被拒（道）", refused), ("低頻卸載\n次數", ufls)],
                  title="exp8 治理的兩面：換掉外洩金鑰擋得住偽造；治理規則若只要一把金鑰，就是奪權入口",
                  subtitle=(f"每列 {runs} 次\n"
                            "外洩金鑰：被炸的 v5、v6 金鑰落入敵手，8 點再攻破 v2–v4，共 5 把 = Q；換過席位後舊金鑰不再算數\n"
                            "奪權：4 點偷到一把金鑰，提案把全部 7 個席位換成攻擊者的主機；C 的驗證者照管理者簽章執行，"
                            "D 要 Q 個組織各自核准"),
                  heat_header="比例", legend_label="比例",
                  desc="外洩金鑰與奪權兩種治理攻擊下，換席位交易上鏈、偽造指令被執行與低頻卸載的比例")


# ---------------------------------------------------------------- part list (E8b)

def list_job(args):
    seed, run = args
    base, specs, supply, strike = island(seed, run)
    end = base.horizon_s
    out = []
    for arch in ("A", "B", "D"):
        cfg = base.with_(arch=arch)
        res = {}
        for case in ("none", "add", "both"):
            gov = GovernanceRules(cfg, specs, mode="quorum") if arch == "D" else None
            tx = None
            if case != "none" and gov is not None:
                tx = gov.submit(gov.sign(critical_tx(SHELTER, True), AUTHORITY), ADD_AT_H * H)
            fault = ListTamper(HOSPITAL, bad=("v6",), start=TAMPER_AT_H * H) if case == "both" else None
            sim = Simulator(cfg, fault, run, specs=specs, supply=supply, governance=gov)
            if case != "none" and gov is None:
                sim.link.change_list(SHELTER, True, ADD_AT_H * H)
            sim.run()
            on_chain = []
            if gov is not None:
                on_chain = [(e["height"], t.get("feeder"), t.get("critical"), t.get("signer"))
                            for n in sim.link.com.nodes.values() for e in n.chain for t in e["payload"]["governance"]]
            res[case] = dict(sim=sim, decisions=decisions_hash(sim.log), on_chain=on_chain,
                             tamper_proposals=fault.proposed if fault is not None else 0)
        none, add, both = res["none"]["sim"], res["add"]["sim"], res["both"]["sim"]
        refused_rule = sum(1 for e in both.log.of_kind(EventKind.COMMAND_REJECTED)
                           if e.data.get("reason") == "policy_violation" and e.data.get("feeder") == HOSPITAL)
        chain_add = res["both"]["on_chain"]
        out.append(dict(
            arch=arch, seed=seed, run=run,
            shelter_on_before=round(on_share(none.log, specs, SHELTER, ADD_AT_H * H, end), 6),
            shelter_on_after=round(on_share(add.log, specs, SHELTER, ADD_AT_H * H, end), 6),
            hospital_on_honest=round(on_share(add.log, specs, HOSPITAL, TAMPER_AT_H * H, end), 6),
            hospital_on_tampered=round(on_share(both.log, specs, HOSPITAL, TAMPER_AT_H * H, end), 6),
            tamper_changed_decisions=int(res["both"]["decisions"] != res["add"]["decisions"]),
            tamper_on_ledger=int(any(f == HOSPITAL for _, f, _, _ in chain_add)),
            add_on_every_ledger=int(arch == "D" and len(chain_add) == len(V) and all(
                f == SHELTER and c is True and s == AUTHORITY for _, f, c, s in chain_add)),
            tamper_proposals=res["both"]["tamper_proposals"], refused_by_rule=refused_rule,
            critical_served_tampered=island_metrics(both.log)["critical_served_share"]))
    return out


LIST_CASES = (("A", "A：名單在中心資料庫"), ("B", "B：中心資料庫＋變電所自己的固定名單"), ("D", "D：名單在鏈上，變更要政府簽章"))


def list_rows(results):
    cells = defaultdict(list)
    for res in results:
        for c in res:
            cells[c["arch"]].append(c)
    rows = []
    for arch, label in LIST_CASES:
        cs = cells[arch]
        n = len(cs)
        every = lambda pred: all(pred(c) for c in cs)  # noqa: E731
        ok = every(lambda c: c["shelter_on_after"] > c["shelter_on_before"])
        if arch == "D":
            ok = ok and every(lambda c: c["add_on_every_ledger"] and not c["tamper_on_ledger"]
                              and not c["tamper_changed_decisions"] and c["tamper_proposals"] > 0)
        elif arch == "A":
            ok = ok and every(lambda c: c["tamper_changed_decisions"])
        else:
            ok = ok and every(lambda c: c["hospital_on_tampered"] == 1.0)
        avg = lambda k: round(sum(c[k] for c in cs) / n, 4)  # noqa: E731
        rows.append(dict(arch=arch, label=label, runs=n, shelter_on_before=avg("shelter_on_before"),
                         shelter_on_after=avg("shelter_on_after"), hospital_on_honest=avg("hospital_on_honest"),
                         hospital_on_tampered=avg("hospital_on_tampered"),
                         hospital_runs_cut=round(sum(1 for c in cs if c["hospital_on_tampered"] < 1.0) / n, 4),
                         tamper_changed_decisions=avg("tamper_changed_decisions"),
                         tamper_on_ledger=avg("tamper_on_ledger"), add_on_every_ledger=avg("add_on_every_ledger"),
                         tamper_proposals=avg("tamper_proposals"), refused_by_rule=avg("refused_by_rule"),
                         critical_served_tampered=avg("critical_served_tampered"), passed=ok))
    return rows


def list_svg(rows, runs):
    labels, values, tips, record, hosp = [], [], [], [], []
    for r in rows:
        labels.append(r["label"])
        values.append([r["shelter_on_after"], r["tamper_changed_decisions"], r["hospital_on_tampered"]])
        tips.append([f"{r['label']}：S2-F2 列為關鍵後供電 {r['shelter_on_after'] * 100:.0f}%"
                     f"（沒列入時 {r['shelter_on_before'] * 100:.0f}%）",
                     f"{r['tamper_changed_decisions'] * 100:.0f}% 的島，未經授權的刪除改變了調度決策",
                     f"竄改後醫院饋線 S1-F1 供電 {r['hospital_on_tampered'] * 100:.1f}% 的時間"])
        record.append("鏈上，7 份帳本都記著政府簽章" if r["arch"] == "D" else "只在中心資料庫")
        hosp.append(f"{r['hospital_runs_cut'] * 100:.0f}% 的島" if r["arch"] != "D" else "0%（被拒於鏈外）")
    return matrix(labels, ["授權新增後\n避難所供電", "未授權刪除\n改變決策", "竄改後\n醫院饋線供電"], values,
                  tips=tips,
                  text_cols=[("醫院饋線\n曾被切的島", hosp), ("變更紀錄", record)],
                  title="exp8b 關鍵饋線名單：誰能改、改了有沒有紀錄",
                  subtitle=(f"每列 {runs} 次；6 點政府把 S2-F2 列為關鍵（新開避難所，有簽章）；"
                            "4 點攻擊者想把醫院饋線 S1-F1 移出名單（沒有政府金鑰）\n"
                            "A、B：攻擊者控制中心，直接改資料庫；B 的變電所另有固定名單會拒絕切醫院\n"
                            "D：被攻破的驗證者 v6 把變更放進提案，誠實驗證者檢查政府簽章後拒絕"),
                  value_fmt=lambda v: "<1%" if 0 < v < 0.005 else ">99%" if 0.995 <= v < 1 else f"{v * 100:.0f}%",
                  heat_header="比例", legend_label="比例",
                  desc="關鍵饋線名單的授權新增與未授權刪除，在 A、B、D 的效果與紀錄")


# ---------------------------------------------------------------- main

def main():
    ap = common.common_args(seeds=5, runs=4)
    ap.add_argument("--part", choices=("recover", "attacks", "list", "all"), default="all")
    a = ap.parse_args()
    seeds, runs = (1, 2) if a.quick else (a.seeds, a.runs)
    out = a.out or os.path.join(common.ROOT, "results", "main", "exp8_governance")
    jobs = [(seed, run) for seed in range(seeds) for run in range(runs)]
    passed = True
    meta_base = {"experiment": "exp8_governance", "step": "docs/DESIGN.md section 7, step 7", "seeds": seeds,
                 "runs_per_seed": runs, "config": GridConfig(arch="D").to_dict()}
    parts = (
        ("recover", out, recover_job, recover_rows, recover_svg, {
            "third_loss_h": THIRD_LOSS_H, "rotation": ROTATION,
            "approve_after_strike_h": [x for x, _ in APPROVE_H],
            "pass_rule": "D approving within 0.5 or 2 h: rotation committed before hour 12 in every run, every "
                         "substation switches its key list, fresh decisions after hour 12 >= 99 %, no block "
                         "refused; D approving after 10 h or never, A, B: no rotation, nothing decided after hour 12",
            "known_issues": [
                "the spare takes the seat over with the committing validator's chain and reports, as a hot spare "
                "that followed the chain as an observer would; a cold spare would first have to sync",
                "detection and approval are one delay for every organisation; real approvals arrive one by one, "
                "and the rotation commits once Q validators (counting the spares' seats only after it) agree",
                "A and B have nothing to rotate: a new dispatch centre needs its key in every substation, a field "
                "visit per substation in wartime, which is not modelled",
            ]}),
        ("attacks", out + "_attacks", attacks_job, attack_rows, attacks_svg, {
            "revoke": {"leaked_at": "strike", "more_keys_at_h": REVOKE_AT_H, "approve_after_strike_h": REVOKE_APPROVE_H},
            "capture_at_h": CAPTURE_AT_H,
            "pass_rule": "revoke with rotation: nothing forged executed, short proofs refused; without: forged commands "
                         "executed in every run; capture C: attacker's rotation committed and the substations follow "
                         "it in every run; capture D: never committed, nothing executed, decisions as without attack",
            "known_issues": [
                "C's governance is modelled as one administrator key; a Q-of-7 rule inside one organisation is "
                "defeated by the same intrusion, since one organisation's IT runs all seven seats (experiment 6)",
                "D with Q stolen keys could also commit its own rotation, as it can commit anything (experiment 5)",
                "the captured hosts keep running the protocol; the attacker's power is modelled by the blocks it "
                "signs and sends to the substations, as in experiment 5",
            ]}),
        ("list", out + "_list", list_job, list_rows, list_svg, {
            "shelter": SHELTER, "hospital": HOSPITAL, "add_at_h": ADD_AT_H, "tamper_at_h": TAMPER_AT_H,
            "pass_rule": "the signed addition takes effect in A, B and D in every run, and in D sits on all 7 "
                         "ledgers signed by the authority; the unsigned removal never reaches D's ledger and leaves "
                         "D's decisions as with the addition alone; in A it changes the decisions in every run; B's "
                         "enforcer keeps the hospital feeder on",
            "known_issues": [
                "a stolen authority key would make a removal valid in D too; it would then sit on every ledger "
                "with the authority's signature (accountable), and a 2-of-3 rule over several authorities would "
                "need more keys; not modelled",
                "in A the hospital feeder keeps a high priority weight after leaving the list, so the policy cuts "
                "it only in the tightest slots; the point is that the change goes through unchecked and "
                "unrecorded, not its size",
            ]}),
    )
    for name, pout, job, to_rows, to_svg, meta in parts:
        if a.part not in (name, "all"):
            continue
        results = common.run_grid(job, jobs, a, pout)
        if results is None:
            continue
        rows = to_rows(results)
        for r in rows:
            print(name, " ".join(f"{k}={v}" for k, v in r.items() if k not in ("label",)))
        ok = all(r["passed"] for r in rows)
        passed = passed and ok
        common.write_results(pout, rows, {**meta_base, "part": name, **meta, "all_passed": ok})
        with open(pout + ".svg", "w", encoding="utf-8") as fh:
            fh.write(to_svg(rows, len(jobs)))
        print("wrote", pout + ".svg")
        common.drop_shards(pout, a)
    print("all checks passed" if passed else "CHECK FAILED")
    sys.exit(0 if passed else 1)


if __name__ == "__main__":
    main()
