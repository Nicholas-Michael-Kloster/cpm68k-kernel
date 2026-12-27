"""Non-conflicting adapters connecting cpm68k-kernel to kildall-frontier and Zoe Metacognition.

Zero writes are made to external repositories; all outputs are pure serializable
JSON capsules following verified kildall_core and Kloster Operational Metacognition
schemas (advisory_only=True, measurement != evidence != belief update != action).
"""

from __future__ import annotations

import math
from typing import Any, Sequence

from . import CONSTITUTIONAL_INVARIANTS
from .formats import RelocatedProgram
from .halbwachs_guard import Sha384ExecutionLedger

NDC_MAX = 32767


def kloster_accessible_volume(probs: Sequence[float], tau: float) -> int:
    total = sum(probs)
    norm = [p / total for p in probs]
    return sum(1 for p in norm if p > tau)


def kloster_quartic_sharpness(probs: Sequence[float]) -> float:
    total = sum(probs)
    norm = [p / total for p in probs]
    return sum(p ** 4 for p in norm) ** 0.25


def export_zoe_metacog_packet(
    probs: Sequence[float],
    *,
    tau: float = 0.15,
    phi4_commit: float = 0.65,
    context: str = "cpm68k_kernel_audit",
) -> dict[str, Any]:
    """Emit a 0-token advisory Operational Metacognition telemetry packet."""
    total = sum(probs)
    if total <= 0.0:
        raise ValueError("probability vector sum must be positive")
    norm = [p / total for p in probs]
    ordered = sorted(norm, reverse=True)
    a_tau = kloster_accessible_volume(norm, tau)
    phi4 = kloster_quartic_sharpness(norm)
    top1 = ordered[0]
    top2 = ordered[1] if len(ordered) > 1 else 0.0
    if a_tau == 0:
        decision = "ABSTAIN"
    elif a_tau >= 2 or phi4 < phi4_commit:
        decision = "GATHER_MORE"
    else:
        decision = "ANSWER"
    return {
        "context": context,
        "axiom": "measurement != evidence != belief update != action",
        "tau": tau,
        "a_tau": a_tau,
        "phi_4": round(phi4, 8),
        "top1_prob": round(top1, 8),
        "top1_margin": round(top1 - top2, 8),
        "advisory_decision": decision,
        "constitutional": dict(CONSTITUTIONAL_INVARIANTS),
    }


def export_vdi_memory_map_ops(reloc: RelocatedProgram, *, ram_size: int = 0x10000) -> list[dict[str, Any]]:
    """Compile a 15-bit integer GSX / GEM VDI display list (0..32767 NDC) of the TPA layout.

    Wire-compatible with kildall_core.vdi_ndc.verify_vdi_stream (zero floating-point coords).
    """
    def _scale_y(addr: int) -> int:
        val = int(round((addr / max(1, ram_size)) * 28000)) + 2000
        return max(0, min(NDC_MAX, val))

    ops: list[dict[str, Any]] = [
        {"op": 0x01, "sub": 0, "c": 1, "st": 1, "pts": [], "in": [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0], "txt": "vdi01:"},
        {"op": 0x03, "sub": 0, "c": 0, "st": 1, "pts": []},
    ]
    segments = [
        ("BASE PAGE (256B)", reloc.base_page_addr, reloc.base_page_addr + 256, 2),
        ("TEXT", reloc.text_base, reloc.text_base + len(reloc.text), 1),
        ("DATA", reloc.data_base, reloc.data_base + len(reloc.data), 6),
        ("BSS", reloc.bss_base, reloc.bss_base + reloc.bss_len, 3),
        ("FREE TPA", reloc.bss_base + reloc.bss_len, reloc.bss_base + reloc.bss_len + reloc.free_len, 5),
    ]
    for label, start, end, color in segments:
        y0 = _scale_y(start)
        y1 = max(y0 + 120, _scale_y(end))
        y1 = min(NDC_MAX, y1)
        ops.append({"op": 0x0B, "sub": 1, "c": color, "st": 1, "pts": [4000, y0, 18000, y1]})
        ops.append({"op": 0x08, "sub": 0, "c": 7, "st": 1, "pts": [19000, y0], "in": [1, 0], "txt": f"{label} 0x{start:04X}-0x{end:04X}"})
    ops.append({"op": 0x04, "sub": 0, "c": 1, "st": 1, "pts": []})
    return ops


def export_kildall_fdr_capsule(ledger: Sha384ExecutionLedger) -> dict[str, Any]:
    """Export SHA-384 ledger in kildall_core.fdr_btree.Sha384FlightDataRecorder capsule format."""
    return ledger.export_capsule()
