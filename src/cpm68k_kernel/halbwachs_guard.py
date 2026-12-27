"""Halbwachs (1993) Fig. 9.1 verification wrapper P' = P -> B and SHA-384 Flight Data Recorder.

Provides synchronous unit delay pre(x), past-time observers never(bad) and since(hold, trigger),
Esterel-style strong WATCHING preemption, and a tamper-evident SHA-384 chained ledger wire-compatible
with kildall_core.fdr_btree.Sha384FlightDataRecorder capsules.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from typing import Any

GENESIS_SHA384 = "0" * 96


class NeverObserver:
    def __init__(self, name: str) -> None:
        self.name = name
        self._violated = False
        self.first_violation_tick: int | None = None
        self.violation_count = 0

    @property
    def ok(self) -> bool:
        return not self._violated

    def observe(self, bad_condition: bool, tick: int) -> bool:
        if bad_condition:
            if not self._violated:
                self.first_violation_tick = tick
            self._violated = True
            self.violation_count += 1
        return self.ok


class SinceObserver:
    def __init__(self, name: str) -> None:
        self.name = name
        self.active = False

    def observe(self, hold_cond: bool, trigger_cond: bool) -> bool:
        if trigger_cond:
            self.active = True
        elif not hold_cond:
            self.active = False
        return self.active


@dataclass(frozen=True)
class WrapperVerdict:
    tick: int
    all_ok: bool
    violated: tuple[str, ...]
    mode: str
    preempted: bool


class KernelVerificationWrapper:
    """Halbwachs verification wrapper P' = P -> B for CP/M-68K & CP/NET invariants."""

    DEFAULT_INVARIANTS: tuple[str, ...] = (
        "tpa_oob_write",
        "unaligned_m68k_word_access",
        "reloc_out_of_segment",
        "privilege_vector_escape",
        "cpnet_queue_overflow",
    )

    def __init__(self, invariants: tuple[str, ...] = DEFAULT_INVARIANTS) -> None:
        self.observers = {name: NeverObserver(name) for name in invariants}
        self.dma_since_load = SinceObserver("since_dma_valid_after_load")
        self.preempted = False
        self.mode = "NORMAL"

    def observe_tick(
        self,
        tick: int,
        bad_signals: dict[str, bool],
        *,
        dma_valid: bool = True,
        load_event: bool = False,
    ) -> WrapperVerdict:
        self.dma_since_load.observe(hold_cond=dma_valid, trigger_cond=load_event)
        violated: list[str] = []
        for name, obs in self.observers.items():
            if not obs.observe(bool(bad_signals.get(name, False)), tick):
                violated.append(name)
        if violated:
            self.preempted = True
            self.mode = "SAFE_ABSTAIN"
        return WrapperVerdict(
            tick=tick,
            all_ok=(len(violated) == 0),
            violated=tuple(violated),
            mode=self.mode,
            preempted=self.preempted,
        )


def _record_digest(seq: int, tag: str, payload: dict[str, Any], prev_sha384: str) -> str:
    canonical = json.dumps(
        {"seq": seq, "tag": tag, "payload": payload, "prev_sha384": prev_sha384},
        separators=(",", ":"),
        sort_keys=True,
        ensure_ascii=True,
    ).encode("ascii")
    return hashlib.sha384(canonical).hexdigest()


@dataclass(frozen=True)
class LedgerEntry:
    seq: int
    tag: str
    payload: dict[str, Any]
    prev_sha384: str
    frame_sha384: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "tag": self.tag,
            "payload": self.payload,
            "prev_sha384": self.prev_sha384,
            "frame_sha384": self.frame_sha384,
        }


class Sha384ExecutionLedger:
    """Tamper-evident SHA-384 chained flight recorder (capsule-compatible with kildall_core)."""

    def __init__(self, stream_id: str = "fdr::cpm68k:") -> None:
        self.stream_id = stream_id
        self.entries: list[LedgerEntry] = []
        self.head_sha384 = GENESIS_SHA384

    def record(self, tag: str, payload: dict[str, Any]) -> LedgerEntry:
        seq = len(self.entries)
        digest = _record_digest(seq, tag, payload, self.head_sha384)
        entry = LedgerEntry(seq=seq, tag=tag, payload=payload, prev_sha384=self.head_sha384, frame_sha384=digest)
        self.entries.append(entry)
        self.head_sha384 = digest
        return entry

    def verify(self) -> tuple[bool, str]:
        prev = GENESIS_SHA384
        for idx, entry in enumerate(self.entries):
            if entry.seq != idx:
                return False, f"non-sequential seq {entry.seq} at index {idx}"
            if entry.prev_sha384 != prev:
                return False, f"broken prev_sha384 link at seq={idx}"
            expected = _record_digest(entry.seq, entry.tag, entry.payload, entry.prev_sha384)
            if entry.frame_sha384 != expected:
                return False, f"tampered digest at seq={idx}"
            prev = entry.frame_sha384
        if prev != self.head_sha384:
            return False, "head_sha384 mismatch"
        return True, f"verified {len(self.entries)} records (head={self.head_sha384[:16]}...)"

    def export_capsule(self) -> dict[str, Any]:
        return {
            "stream_id": self.stream_id,
            "count": len(self.entries),
            "head_sha384": self.head_sha384,
            "records": [e.to_dict() for e in self.entries],
        }
