"""Governance on the chain: who holds a validator seat, and which feeders count as critical (experiment 8).

Experiments 1 to 7 keep the validator set fixed (epoch 1). In a running
blockchain the members and their keys change by transactions that the current
members commit, and every light node follows the change from the chain alone.

  seats     the committee has n seats v0 .. v{n-1}; proposer rotation, f and Q
            count seats. Each seat is held by a host with its own key. In epoch 1
            seat vi is held by host vi: exactly the fixed committee of
            experiments 1 to 7. A "rotate" transaction committed at height h
            moves seats to other hosts from height h + 1 on (epoch e + 1): every
            signature for a later height must come from the new hosts' keys, and
            a removed host's key no longer counts anywhere (Membership).
  spares    hosts whose keys were registered in advance (hot spares: they follow
            the chain and take a seat over at once, consensus.Committee hands
            the seat's state to them).
  rules     who may move seats (GovernanceRules.mode):
              "quorum"  D: a rotation is a block like any other, so it commits
                        only if Q validators vote for it, and an honest
                        validator prevotes it only once its own organisation
                        approved that change (approve()); new hosts must be
                        registered spares
              "admin"   C: every validator accepts a rotation signed by the
                        operator's administrator key, as the machines of one
                        organisation follow their administrator; the
                        administrator may name any host whose key it provisions
            "critical" transactions (E8b) set whether a feeder counts as
            critical for the dispatch rule (policy.decide never plans a critical
            feeder off before others); valid only with the authority's signature
            (the government's emergency office), which every validator checks
            alike. Both take effect from the block after the one carrying them.
  light     a substation starts with epoch 1's hosts and switches its key list
            only by applying a block with a rotation, whose commit proof it
            checked against the old list (LocalView, verifier.Verifier).

Transactions reach the validators through submit(): what an operator, the
administrator, the authority or an attacker sends; a proposer puts every
submitted transaction that is valid and approved into its block's
"governance" list (lasthop.ChainDispatch).
"""
from __future__ import annotations

from collections import defaultdict
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from .crypto import KeyRing
from .hashing import canonical_hash

ROTATE, CRITICAL = "rotate", "critical"
MODES = ("quorum", "admin")
ADMIN, AUTHORITY = "admin", "authority"


def tx_digest(cfg, tx: Mapping) -> str:
    """What the signer of a governance transaction signs: every field but the signature."""
    body = {k: v for k, v in tx.items() if k != "sig"}
    return canonical_hash({"type": "governance", "chain_id": cfg.chain_id, **body})


def tx_id(tx: Mapping) -> str:
    return canonical_hash(dict(tx))


def signed(cfg, keys, tx: Mapping, signer: str) -> dict:
    """tx signed by `signer` (who must be in `keys`)."""
    out = dict(tx, signer=signer)
    out["sig"] = keys.sign(signer, tx_digest(cfg, out))
    return out


def rotate_tx(epoch: int, seats: Mapping[str, str]) -> dict:
    """Move each seat to a new host from the next height on, as epoch `epoch`."""
    return {"type": ROTATE, "epoch": epoch, "seats": dict(sorted(seats.items()))}


def critical_tx(feeder: str, critical: bool, nonce: int = 0) -> dict:
    """Set whether `feeder` counts as critical (nonce tells repeated changes apart)."""
    return {"type": CRITICAL, "feeder": feeder, "critical": bool(critical), "nonce": nonce}


def rotations(block) -> List[dict]:
    payload = block.get("payload") if isinstance(block, dict) else None
    txs = payload.get("governance") if isinstance(payload, dict) else None
    return [tx for tx in txs or () if isinstance(tx, dict) and tx.get("type") == ROTATE]


class Membership:
    """Which host holds each seat from which height: epoch 1 from height 1, one more per committed rotation.

    The consensus keeps one schedule for the whole committee: every honest
    validator commits the same blocks, so the schedule a block implies is the
    same at every node. Signatures name the seat; the host's key signs."""

    def __init__(self, cfg, seats: Sequence[str], keys: KeyRing, spares: Iterable[str] = ()):
        self.cfg, self.seats, self.keys = cfg, list(seats), keys
        self.spares = tuple(spares)
        self.epochs: List[Tuple[int, int, Dict[str, str]]] = [(1, cfg.epoch, {s: s for s in self.seats})]

    def at(self, height) -> Tuple[int, Dict[str, str]]:
        """(epoch, seat -> host) for blocks at `height`."""
        if type(height) is int:
            for first, epoch, hosts in reversed(self.epochs):
                if height >= first:
                    return epoch, hosts
        return self.epochs[0][1], self.epochs[0][2]

    def epoch_at(self, height) -> int:
        return self.at(height)[0]

    def host_now(self, seat: str) -> str:
        """The host holding `seat` in the newest epoch (who runs the seat's validator now)."""
        return self.epochs[-1][2].get(seat, seat)

    def sign(self, seat: str, height, digest: str) -> str:
        return self.keys.sign(self.at(height)[1][seat], digest)

    def verify(self, seat: str, height, digest: str, sig) -> bool:
        host = self.at(height)[1].get(seat)
        return host is not None and self.keys.verify(host, digest, sig)

    def count_valid(self, height, digest: str, sigs: Mapping[str, str]) -> int:
        return sum(1 for s, sig in sigs.items() if self.verify(s, height, digest, sig))

    def committed(self, height: int, block) -> Dict[str, str]:
        """Record the rotation in block `height` (once): the seats that move, seat -> new host."""
        if any(first == height + 1 for first, _, _ in self.epochs[1:]):
            return {}
        moved: Dict[str, str] = {}
        epoch, hosts = self.at(height)
        for tx in rotations(block):
            moved.update(tx["seats"])
            epoch = tx["epoch"]
        if moved:
            self.epochs.append((height + 1, epoch, {**hosts, **moved}))
        return moved

    def view(self) -> "LocalView":
        """A light node's starting point: epoch 1's hosts."""
        first = self.epochs[0]
        return LocalView(self.keys, first[1], first[2])


class LocalView:
    """A substation's own view of the validator set: the epoch and hosts for each height up to its next block.

    It changes only when the substation applies a block with a rotation
    (apply()), after checking that block's proof with the old hosts' keys.
    Heights beyond the next one get the newest epoch it knows."""

    def __init__(self, keys: KeyRing, epoch: int, hosts: Mapping[str, str]):
        self.keys = keys
        self.history: List[Tuple[int, int, Dict[str, str]]] = [(1, epoch, dict(hosts))]
        self.changes: List[Tuple[int, int]] = []      # (height of the rotation block, new epoch)

    @property
    def epoch(self) -> int:
        return self.history[-1][1]

    @property
    def hosts(self) -> Dict[str, str]:
        return self.history[-1][2]

    def _at(self, height) -> Tuple[int, Dict[str, str]]:
        if type(height) is int:
            for first, epoch, hosts in reversed(self.history):
                if height >= first:
                    return epoch, hosts
        return self.history[-1][1], self.history[-1][2]

    def epoch_at(self, height) -> int:
        return self._at(height)[0]

    def count_valid(self, height, digest: str, sigs: Mapping[str, str]) -> int:
        hosts = self._at(height)[1]
        return sum(1 for s, sig in sigs.items() if s in hosts and self.keys.verify(hosts[s], digest, sig))

    def apply(self, block) -> None:
        moved, epoch = {}, self.epoch
        for tx in rotations(block):
            moved.update(tx["seats"])
            epoch = tx["epoch"]
        if moved:
            self.history.append((block["height"] + 1, epoch, {**self.hosts, **moved}))
            self.changes.append((block["height"], epoch))


class GovernanceRules:
    """What validators accept as governance, and what was submitted and approved when.

    keys holds every key the governance can name: the seats' first hosts, the
    spares, any other host the administrator might provision (extra_hosts), the
    administrator and the authority."""

    def __init__(self, cfg, specs, *, mode: str = "quorum", spares: Sequence[str] = ("v7", "v8"),
                 extra_hosts: Sequence[str] = (), seats: Optional[Sequence[str]] = None):
        if mode not in MODES:
            raise ValueError(f"mode must be one of {MODES}, got {mode!r}")
        self.cfg, self.mode = cfg, mode
        self.seats = list(seats) if seats is not None else [f"v{i}" for i in range(cfg.n_validators)]
        self.spares = tuple(spares)
        if set(self.spares) & set(self.seats):
            raise ValueError("spares must not be seats' first hosts")
        hosts = self.seats + list(self.spares) + [h for h in extra_hosts if h not in self.spares]
        self.keys = KeyRing(hosts + [ADMIN, AUTHORITY], cfg.seed)
        self.hosts = frozenset(hosts)
        self.feeders = frozenset(sp.name for sp in specs)
        self.submitted: List[Tuple[float, dict]] = []                 # (time, tx) every validator has
        self.approvals: Dict[str, Dict[str, float]] = defaultdict(dict)   # node -> tx id -> time its operator approved

    # ---------- what reaches the validators ----------
    def submit(self, tx: dict, t: float) -> dict:
        self.submitted.append((t, tx))
        return tx

    def approve(self, nodes: Iterable[str], tx: Mapping, t: float) -> None:
        for n in nodes:
            self.approvals[n][tx_id(tx)] = t

    def sign(self, tx: Mapping, signer: str) -> dict:
        return signed(self.cfg, self.keys, tx, signer)

    # ---------- the chain's governance state ----------
    def start_state(self) -> dict:
        return {"hosts": {s: s for s in self.seats}, "critical": {}, "applied": frozenset(), "epoch": self.cfg.epoch}

    def advance(self, state: Mapping, txs: Iterable[Mapping]) -> dict:
        hosts, critical = dict(state["hosts"]), dict(state["critical"])
        applied, epoch = set(state["applied"]), state["epoch"]
        for tx in txs:
            applied.add(tx_id(tx))
            if tx.get("type") == ROTATE:
                hosts.update(tx["seats"])
                epoch = tx["epoch"]
            elif tx.get("type") == CRITICAL:
                critical[tx["feeder"]] = tx["critical"]
        return {"hosts": hosts, "critical": critical, "applied": frozenset(applied), "epoch": epoch}

    # ---------- checks ----------
    def _signed_by(self, tx: Mapping, who: str) -> bool:
        return tx.get("signer") == who and self.keys.verify(who, tx_digest(self.cfg, tx), tx.get("sig"))

    def valid_tx(self, tx, state: Mapping) -> bool:
        """The same answer at every validator: form, not applied before, and the signature the rules need."""
        if not isinstance(tx, dict) or tx_id(tx) in state["applied"]:
            return False
        if tx.get("type") == CRITICAL:
            return (tx.get("feeder") in self.feeders and isinstance(tx.get("critical"), bool)
                    and type(tx.get("nonce")) is int and self._signed_by(tx, AUTHORITY))
        if tx.get("type") != ROTATE:
            return False
        seats = tx.get("seats")
        if tx.get("epoch") != state["epoch"] + 1 or not isinstance(seats, dict) or not seats:
            return False
        held = set(state["hosts"].values())
        new = list(seats.values())
        allowed = set(self.spares) if self.mode == "quorum" else self.hosts
        if (not set(seats) <= set(self.seats) or len(set(new)) != len(new)
                or any(h in held or h not in allowed for h in new)):
            return False
        return self.mode == "quorum" or self._signed_by(tx, ADMIN)

    def valid_list(self, txs, state: Mapping) -> bool:
        """A block's governance list: every transaction valid in turn, at most one rotation."""
        if not isinstance(txs, list):
            return False
        if sum(1 for tx in txs if isinstance(tx, dict) and tx.get("type") == ROTATE) > 1:
            return False
        for tx in txs:
            if not self.valid_tx(tx, state):
                return False
            state = self.advance(state, [tx])
        return True

    def approves(self, node: str, tx: Mapping, t: float) -> bool:
        """Would this validator's organisation vote for tx now? (quorum mode: rotations need its operator.)"""
        if tx.get("type") == ROTATE and self.mode == "quorum":
            when = self.approvals.get(node, {}).get(tx_id(tx))
            return when is not None and when <= t
        return True

    def pending(self, node: str, t: float, state: Mapping) -> List[dict]:
        """What an honest proposer puts in its block: submitted, valid, approved, in submission order."""
        out = []
        for when, tx in self.submitted:
            if when <= t and self.approves(node, tx, t) and self.valid_list(out + [tx], state):
                out.append(tx)
        return out

    def describe(self) -> dict:
        return {"mode": self.mode, "seats": self.seats, "spares": list(self.spares),
                "submitted": [{"t": t, "tx": {k: v for k, v in tx.items() if k != "sig"}} for t, tx in self.submitted]}


def critical_overrides(state: Optional[Mapping]) -> Optional[Dict[str, bool]]:
    """The critical-list changes on the chain, or None when there are none."""
    if not state or not state.get("critical"):
        return None
    return dict(state["critical"])


def changed_seats(old: Mapping[str, str], new: Mapping[str, str]) -> Set[str]:
    return {s for s in new if old.get(s) != new[s]}
