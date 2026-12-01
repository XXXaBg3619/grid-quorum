"""After the event: checking the decision record, and naming who broke it (experiment 7; new in gridq).

Consensus decides; the ledger is what is left afterwards. This module is what
an auditor (a regulator, a court, the public inquiry after a war) can check
once an island event is over, using only what each party kept:

  C, D   every validator's copy of the ledger: its decided blocks
         (chain.py headers) and their commit proofs; every substation's
         record: the blocks it applied with the proofs it verified, and the
         blocks it refused (verifier.Verifier.accepted, refused); the
         validators' public keys and the dispatch rule (lasthop.PolicyDispatch).
  A, B   the centre's ledger: one hash-chained entry per decision (slot,
         the signed reports and measurements it decided on, the commands),
         each signed with the centre's key (central.Centre.ledger), and the
         backup centre's copy; every substation's receipts, the centre-signed
         commands it got (Verifier.receipts); the rule (policy.decide).

Five checks (CHECKS), each with who holds the evidence:
  chain      the copy's own hash links (chain.verify_chain)          the copy itself
  signed     every block carries Q valid precommits (verify_commit);
             A: every entry carries the centre's signature          public keys
  replicas   the copy matches every other copy                       C, D: the other validators
                                                                     A: the backup centre
  light      the copy matches what substations accepted: block
             hashes (C, D) or the signed commands (A)                the substations
  rule       re-running the rule on the copy's own inputs gives
             exactly its commands                                    anyone

Tampering (tamper_chain, tamper_centre) changes one entry after the event,
re-links every hash from there (otherwise the chain check alone catches it)
and signs what it can: in C and D new commit proofs, at each proof's own round,
if the tamperer holds at least Q validators' keys; in A the centre's key,
which its operator holds. Two edits (edit_payload):
  command  one command's target flipped: the copy now contradicts the rule
  input    the measured supply of one slot changed by the largest step of
           SILENT_FACTORS that leaves the rule's commands unchanged: a quiet
           rewrite of what the decision was based on

Naming (SigIndex): two valid precommit signatures of one validator for two
different blocks at the same height and round are provable double signing
(Tendermint's duplicate-vote evidence); with Q keys a rewrite or a forged
chain needs them, so the signers are named. In A the only key is the centre's:
a receipt and a ledger entry that it signed and that disagree name the whole
centre, never a person or an organisation inside it.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from typing import Callable, Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, Set, Tuple

from .chain import GENESIS, verify_chain
from .consensus.messages import PRECOMMIT, make_proof, verify_commit, vote_digest
from .hashing import canonical_hash
from .policy import commands_for, decide, start_view
from .verifier import command_digest

CHECKS = ("chain", "signed", "replicas", "light", "rule")
EDITS = ("command", "input")
SILENT_FACTORS = (0.80, 1.20, 0.85, 1.15, 0.90, 1.10, 0.95, 1.05)


def body(entry: Mapping) -> dict:
    """A chain entry without its hash (for blocks: the block itself)."""
    return {k: v for k, v in entry.items() if k != "hash"}


def differs(a: Sequence[Mapping], b: Sequence[Mapping]) -> bool:
    """Two copies disagree on a height both hold (a copy that is only shorter or longer does not)."""
    return any(x.get("hash") != y.get("hash") for x, y in zip(a, b))


# ---------------------------------------------------------------- tampering

def relink(chain: Sequence[dict], k: int, new_body: Mapping) -> List[dict]:
    """The chain with entry k's body replaced and every hash from k on recomputed."""
    out = list(chain[:k])
    prev = chain[k - 1]["hash"] if k else GENESIS
    for i, e in enumerate(chain[k:]):
        b = dict(new_body if i == 0 else body(e), prev=prev)
        prev = canonical_hash(b)
        out.append(dict(b, hash=prev))
    return out


def edit_payload(payload: Mapping, edit: str, *, index: int = 0, measurements: Optional[Mapping] = None) -> dict:
    """payload with command `index` flipped ("command") or other measurements ("input")."""
    if edit == "command":
        cmds = [dict(c) for c in payload["commands"]]
        cmds[index]["target"] = "on" if cmds[index]["target"] == "off" else "off"
        return dict(payload, commands=cmds)
    if edit == "input":
        return dict(payload, measurements=dict(measurements))
    raise ValueError(f"edit must be one of {EDITS}, got {edit!r}")


def silent_supply(measurements: Mapping, same: Callable[[dict], bool]) -> Optional[dict]:
    """The measurements with supply_kw scaled by the first of SILENT_FACTORS for which same(new) holds."""
    for f in SILENT_FACTORS:
        new = dict(measurements, supply_kw=round(measurements["supply_kw"] * f, 1))
        if new["supply_kw"] != measurements["supply_kw"] and same(new):
            return new
    return None


def tamper_chain(cfg, keys, chain: Sequence[dict], proofs: Sequence[dict], k: int, new_payload: Mapping,
                 holders: Iterable[str]) -> Tuple[List[dict], List[dict]]:
    """C, D: block k with another payload, the chain re-linked, and new proofs if `holders` reach Q.

    Every block from k on gets a new hash. A tamperer with at least cfg.quorum
    keys signs a new proof for each, at the original proof's round; with
    fewer it keeps the old proofs, which no longer match (signing with too few
    keys would only add evidence against itself)."""
    holders = sorted(holders)
    new_chain = relink(chain, k, dict(body(chain[k]), payload=dict(new_payload)))
    if len(holders) < cfg.quorum:
        return new_chain, list(proofs)
    new_proofs = list(proofs[:k])
    for e, p in zip(new_chain[k:], proofs[k:]):
        digest = vote_digest(cfg, PRECOMMIT, e["height"], p["round"], e["hash"])
        new_proofs.append(make_proof(e["height"], p["round"], e["hash"], {v: keys.sign(v, digest) for v in holders}))
    return new_chain, new_proofs


def tamper_centre(keys, ledger: Sequence[dict], k: int, new_entry: Mapping,
                  issuer: str) -> Tuple[List[dict], List[str]]:
    """A, B: entry k replaced, the ledger re-linked and every entry re-signed with the centre's key."""
    new_ledger = relink(ledger, k, new_entry)
    return new_ledger, [keys.sign(issuer, e["hash"]) for e in new_ledger]


# ---------------------------------------------------------------- the rule, replayed

def replay_chain(dispatch, chain: Sequence[Mapping]) -> Iterator[Tuple[Mapping, dict, Counter, bool]]:
    """Per block of a C/D chain: (block, the view updated by its reports, commands per substation
    before it, whether its reports are acceptable), as every validator computed it
    (lasthop.ChainDispatch.chain_state and _valid)."""
    view, counts = dict(dispatch.start_state()), Counter()
    for e in chain:
        p = e.get("payload") if isinstance(e.get("payload"), dict) else {}
        reports = p.get("reports")
        ok = isinstance(reports, list) and all(dispatch.authentic(r) for r in reports)
        if ok:
            subs = [r["substation"] for r in reports]
            ok = subs == sorted(set(subs)) and all(r["version"] > view[r["substation"]]["version"] for r in reports)
        updated = dispatch._updated(view, reports) if ok else view
        yield e, updated, counts, ok
        view = updated
        counts = Counter(counts)
        for c in p.get("commands") or ():
            if isinstance(c, dict):
                counts[c.get("substation")] += 1


def chain_commands(dispatch, block: Mapping, view: Mapping, counts: Mapping, payload: Optional[Mapping] = None):
    """What the rule gives for `block` (or for another payload at its place) on that view."""
    p = payload if payload is not None else block["payload"]
    extras = {k: p.get(k) for k in dispatch.EXTRA}
    return dispatch.block_commands(view, counts, block["slot"], extras)


def rule_violations(dispatch, chain: Sequence[Mapping]) -> List[int]:
    """Heights whose block is not exactly what the rule gives for the chain before it."""
    bad = []
    for e, view, counts, ok in replay_chain(dispatch, chain):
        p = e.get("payload") if isinstance(e.get("payload"), dict) else {}
        if not ok or set(p) != {"reports", "commands", *dispatch.EXTRA} or p["commands"] != chain_commands(
                dispatch, e, view, counts):
            bad.append(e.get("height"))
    return bad


def replay_centre(specs, ledger: Sequence[Mapping]) -> Iterator[Tuple[Mapping, dict, dict]]:
    """Per entry of a centre's ledger: (entry, the view it records, the seq base), as central.CentralPath had them."""
    start = start_view(specs)
    issued: Counter = Counter()
    for e in ledger:
        reports = {r["substation"]: r for r in e.get("reports") or () if isinstance(r, dict)}
        view = {s: ({k: v for k, v in reports[s].items() if k != "sig"} if s in reports else start[s]) for s in start}
        yield e, view, {s: max(issued[s], view[s]["last_seq"]) for s in view}
        for c in e.get("commands") or ():
            if isinstance(c, dict) and type(c.get("seq")) is int:
                issued[c.get("substation")] = max(issued[c.get("substation")], c["seq"])


def centre_commands(cfg, specs, entry: Mapping, view: Mapping, seq_base: Mapping, measurements=None) -> List[dict]:
    meas = entry["measurements"] if measurements is None else measurements
    return commands_for(cfg, decide(cfg, specs, view, meas, entry["slot"]), view, seq_base, entry["slot"])


def centre_rule_violations(cfg, specs, ledger: Sequence[Mapping], authentic: Optional[Callable] = None) -> List[int]:
    """Heights of entries whose commands are not what the rule gives for the inputs they record."""
    bad = []
    for e, view, base in replay_centre(specs, ledger):
        if (authentic is not None and not all(authentic(r) for r in e.get("reports") or ())) or \
                e.get("commands") != centre_commands(cfg, specs, e, view, base):
            bad.append(e.get("height"))
    return bad


# ---------------------------------------------------------------- the checks

def checkpoints(records: Iterable[Iterable[Mapping]]) -> Dict[int, Set[str]]:
    """height -> block hashes some substation accepted (Verifier.accepted of each)."""
    out: Dict[int, Set[str]] = defaultdict(set)
    for rec in records:
        for a in rec:
            out[a["height"]].add(a["hash"])
    return dict(out)


def audit_chain(cfg, keys, dispatch, chain: Sequence[dict], proofs: Sequence[dict],
                replicas: Iterable[Sequence[dict]] = (), light: Optional[Mapping[int, Set[str]]] = None,
                rule: Optional[bool] = None) -> Dict[str, bool]:
    """C, D: which checks flag this copy (True: a problem found). rule: a result already computed."""
    light = light or {}
    return {
        "chain": not verify_chain(chain)["ok"],
        "signed": len(proofs) != len(chain) or any(verify_commit(keys, cfg, body(e), p) for e, p in zip(chain, proofs)),
        "replicas": any(differs(chain, r) for r in replicas),
        "light": any(e["hash"] not in light[e["height"]] for e in chain if e["height"] in light),
        "rule": bool(rule_violations(dispatch, chain)) if rule is None else rule,
    }


def receipt_conflicts(keys, ledger: Sequence[Mapping], receipts: Iterable[Mapping], issuer: str) -> int:
    """Receipts signed by `issuer` whose command the ledger does not hold at that substation and seq."""
    held = {(c.get("substation"), c.get("seq")): c for e in ledger for c in e.get("commands") or ()}
    n = 0
    for env in receipts:
        cmd = env.get("command") if isinstance(env, dict) else None
        if not isinstance(cmd, dict) or env.get("issuer") != issuer:
            continue
        if not keys.verify(issuer, command_digest(env.get("chain_id"), env.get("epoch"), cmd), env.get("sig")):
            continue                                     # not evidence: anyone can write an unsigned claim
        if held.get((cmd.get("substation"), cmd.get("seq"))) != cmd:
            n += 1
    return n


def audit_centre(cfg, keys, specs, ledger: Sequence[dict], sigs: Sequence[str], issuer: str,
                 replicas: Iterable[Sequence[dict]] = (), receipts: Iterable[Mapping] = (),
                 authentic: Optional[Callable] = None, rule: Optional[bool] = None) -> Dict[str, bool]:
    """A, B: which checks flag the centre's ledger (True: a problem found)."""
    return {
        "chain": not verify_chain(ledger)["ok"],
        "signed": len(sigs) != len(ledger) or not all(keys.verify(issuer, e["hash"], s) for e, s in zip(ledger, sigs)),
        "replicas": any(differs(ledger, r) for r in replicas),
        "light": receipt_conflicts(keys, ledger, receipts, issuer) > 0,
        "rule": bool(centre_rule_violations(cfg, specs, ledger, authentic)) if rule is None else rule,
    }


# ---------------------------------------------------------------- naming

class SigIndex:
    """Every valid precommit signature the auditor has seen, from any proof: who signed which block
    at which height and round. Double signers are validators with two blocks at one (height, round)."""

    def __init__(self, cfg, keys):
        self.cfg, self.keys = cfg, keys
        self.signed: Dict[Tuple[int, int], Dict[str, Set[str]]] = defaultdict(lambda: defaultdict(set))
        self._seen: Set[tuple] = set()

    def add(self, proofs: Iterable[Mapping]) -> "SigIndex":
        for p in proofs:
            if not isinstance(p, Mapping):
                continue
            h, r, bid, sigs = p.get("height"), p.get("round"), p.get("block"), p.get("sigs")
            if type(h) is not int or type(r) is not int or not isinstance(bid, str) or not isinstance(sigs, Mapping):
                continue
            digest = None
            for v, s in sigs.items():
                key = (h, r, bid, v, s)
                if key in self._seen:
                    continue
                self._seen.add(key)
                digest = digest or vote_digest(self.cfg, PRECOMMIT, h, r, bid)
                if self.keys.verify(v, digest, s):
                    self.signed[(h, r)][v].add(bid)
        return self

    def double_signers(self) -> Dict[str, List[Tuple[int, int]]]:
        """validator -> the (height, round) pairs where it signed two different blocks."""
        out: Dict[str, List[Tuple[int, int]]] = defaultdict(list)
        for hr in sorted(self.signed):
            for v, bids in self.signed[hr].items():
                if len(bids) > 1:
                    out[v].append(hr)
        return dict(out)

    def named_by(self, proofs: Iterable[Mapping]) -> Dict[str, List[Tuple[int, int]]]:
        """Signers of `proofs` caught double signing against what is indexed (the index stays as it is)."""
        other = SigIndex(self.cfg, self.keys).add(proofs)
        out: Dict[str, List[Tuple[int, int]]] = defaultdict(list)
        for hr in sorted(other.signed):
            mine = self.signed.get(hr, {})
            for v, bids in other.signed[hr].items():
                if len(bids | mine.get(v, set())) > 1:
                    out[v].append(hr)
        return dict(out)


def foreign_blocks(ledgers: Iterable[Sequence[Mapping]], records: Iterable[Iterable[Mapping]]) -> Set[Tuple[int, str]]:
    """(height, hash) of blocks some substation applied that are on no validator's ledger."""
    known = {(e["height"], e["hash"]) for chain in ledgers for e in chain}
    return {(a["height"], a["hash"]) for rec in records for a in rec if (a["height"], a["hash"]) not in known}


def record_chain(record: Sequence[Mapping]) -> List[dict]:
    """A substation's applied blocks as a chain (chain.py headers), for the rule replay."""
    return [dict(a["block"], hash=a["hash"]) for a in record]
