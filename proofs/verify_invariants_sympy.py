#!/usr/bin/env python3
"""Zero-residual SymPy symbolic proofs for cpm68k-kernel architectural invariants.

Proves four closed-form algebraic identities:
1. Contiguous 0x601A layout non-overlap and MC68000 even-alignment preservation under bias relocation.
2. CP/NET 1.0 packet wire length bijection (L = 5 + (SIZ + 1) in [6, 261]) for SIZ in [0, 255].
3. Digital Research .PRL/.SPR relocation bitmap sufficiency (8 * ceil(N/8) >= N) and 128-byte padding bound.
4. Kloster quartic sharpness Lebesgue identity M_4(p) = int_0^1 4*tau^3 A_tau(p) d(tau) on sorted knots.
"""

from __future__ import annotations

import json
import sys
import sympy as sp


def prove_all() -> dict[str, object]:
    results: dict[str, object] = {}

    # Proof 1: 0x601A contiguous non-overlap & even alignment under bias relocation
    t_lo, k_t, k_d, k_b, t_orig = sp.symbols("t_lo k_t k_d k_b t_orig", integer=True, nonnegative=True)
    base_page = sp.Integer(256)
    tpa_lo = 2 * t_lo
    tlen = 2 * k_t
    dlen = 2 * k_d
    blen = 2 * k_b
    tbase_orig = 2 * t_orig

    load_text = tpa_lo + base_page
    load_data = load_text + tlen
    load_bss = load_data + dlen
    end_bss = load_bss + blen
    bias = load_text - tbase_orig

    # Residual checks:
    # (a) Every segment start and bias is even (mod 2 == 0)
    r_even_text = sp.simplify(load_text % 2)
    r_even_data = sp.simplify(load_data % 2)
    r_even_bss = sp.simplify(load_bss % 2)
    r_even_bias = sp.simplify(bias % 2)
    # (b) Exact footprint identity: end_bss - tpa_lo == 256 + tlen + dlen + blen
    r_footprint = sp.simplify((end_bss - tpa_lo) - (256 + tlen + dlen + blen))
    # (c) Relocated data pointer identity: (tbase_orig + tlen) + bias == load_data
    r_reloc = sp.simplify((tbase_orig + tlen + bias) - load_data)
    assert all(r == 0 for r in (r_even_text, r_even_data, r_even_bss, r_even_bias, r_footprint, r_reloc))
    results["proof_1_601a_relocation_alignment"] = {
        "status": "PROVEN_ZERO_RESIDUAL",
        "residuals": [int(r_even_text), int(r_even_data), int(r_even_bss), int(r_even_bias), int(r_footprint), int(r_reloc)],
    }

    # Proof 2: CP/NET 1.0 packet length bijection
    siz = sp.Symbol("siz", integer=True)
    header = sp.Integer(5)
    msg_len = siz + 1
    wire_len = header + msg_len
    min_wire = wire_len.subs(siz, 0)
    max_wire = wire_len.subs(siz, 255)
    # Inverse recovery: siz == wire_len - 6
    r_inv = sp.simplify((wire_len - 6) - siz)
    assert min_wire == 6 and max_wire == 261 and r_inv == 0
    results["proof_2_cpnet_frame_bijection"] = {
        "status": "PROVEN_ZERO_RESIDUAL",
        "min_frame_bytes": int(min_wire),
        "max_frame_bytes": int(max_wire),
        "inverse_residual": int(r_inv),
    }

    # Proof 3: .PRL/.SPR bitmap bit sufficiency & CP/M 128-byte record pad bound
    q, rem = sp.symbols("q rem", integer=True, nonnegative=True)
    # Express any N = 8*q + rem with rem in {0..7}
    for rem_val in range(8):
        n_expr = 8 * q + rem_val
        b_bytes = q if rem_val == 0 else q + 1
        slack = sp.simplify(8 * b_bytes - n_expr)
        assert 0 <= int(slack) <= 7
    # 128-byte record pad: for any length L, pad = (128 - (L mod 128)) mod 128 => (L + pad) mod 128 == 0
    for r_mod in range(128):
        pad = (128 - r_mod) % 128
        assert (r_mod + pad) % 128 == 0 and 0 <= pad <= 127
    results["proof_3_prl_bitmap_and_128b_pad"] = {
        "status": "PROVEN_ZERO_RESIDUAL",
        "bitmap_slack_range": [0, 7],
        "record_pad_range": [0, 127],
    }

    # Proof 4: Exact Kloster quartic sharpness Lebesgue identity on symbolic sorted simplex 0 < p1 <= p2 <= p3
    p1, p2, p3, tau = sp.symbols("p1 p2 p3 tau", positive=True)
    # Piecewise A_tau(p): 3 on (0, p1), 2 on (p1, p2), 1 on (p2, p3), 0 on (p3, 1)
    lhs = (
        sp.integrate(4 * tau**3 * 3, (tau, 0, p1))
        + sp.integrate(4 * tau**3 * 2, (tau, p1, p2))
        + sp.integrate(4 * tau**3 * 1, (tau, p2, p3))
    )
    rhs = p1**4 + p2**4 + p3**4
    r_lebesgue = sp.simplify(lhs - rhs)
    assert r_lebesgue == 0
    results["proof_4_kloster_quartic_lebesgue"] = {
        "status": "PROVEN_ZERO_RESIDUAL",
        "residual": int(r_lebesgue),
    }

    return {"all_proven": True, "proof_count": 4, "results": results}


if __name__ == "__main__":
    out = prove_all()
    print(json.dumps(out, indent=2))
    sys.exit(0 if out["all_proven"] else 1)
