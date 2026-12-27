# cpm68k-kernel

Clean-room CP/M-68K command loader, BDOS/BIOS `TRAP` runtime, and synchronous CP/NET 1.0 protocol engine guarded by a Halbwachs `P' = P -> B` verification wrapper and zero-residual SymPy proofs.

## Architecture (Verification Wrapper `P' = P -> B`)

```text
+-------------------------------------------------------------------+
| P' (Halbwachs Verification Wrapper + SHA-384 Flight Recorder)     |
|                                                                   |
|  .68K Image --> [ P: Relocator + MemoryBus + BDOS/BIOS + CP/NET ] |
|                             |                 |                   |
|                      pre(state)               v                   |
|                             +-----> [ B: Past-Time Observers ]    |
|                                       never(tpa_oob_write)        |
|                                       never(unaligned_m68k_word)  |
|                                       never(privilege_escape)     |
|                                       since(dma_valid, load_ok)   |
|                                               |                   |
|                                               v                   |
|                                        OK / SAFE_ABSTAIN          |
+-------------------------------------------------------------------+
```

## Quick Example

```bash
PYTHONPATH=src python3 -m cpm68k_kernel demo
PYTHONPATH=src python3 -m cpm68k_kernel cpnet-sim
python3 proofs/verify_invariants_sympy.py
```

## Components

- `src/cpm68k_kernel/formats.py`: Big-endian `0x601A` (28-byte contiguous) and `0x601B` (36-byte non-contiguous) header builder/parser, 14-byte symbol entries, 16-bit Table 3-2 relocation engine, and 256-byte Base Page synthesizer.
- `src/cpm68k_kernel/bdos_bios.py`: Word-aligned MC68000 `MemoryBus`, `TRAP #2` BDOS dispatcher (console I/O, virtual FCB files, DMA validation, `Fn 50` Direct BIOS, `Fn 61` restricted exception vectors, `Fn 63` TPA limits), and `TRAP #3` BIOS table.
- `src/cpm68k_kernel/cpnet_proto.py`: Bounded `FMT|DID|SID|FNC|SIZ|MSG` (`6..261` B) synchronous CP/NET 1.0 bus with explicit unit-tick `pre` delay.
- `src/cpm68k_kernel/halbwachs_guard.py`: Past-time `never`/`since` observers, strong `WATCHING` preemption to `SAFE_ABSTAIN`, and tamper-evident SHA-384 chained ledger (`kildall_core` capsule-compatible).
- `src/cpm68k_kernel/adapters.py`: Pure JSON adapters for 15-bit integer NDC VDI memory maps (`0..32767`), `kildall-frontier` FDR capsules, and zero-token Kloster `A_tau(p)` / `Phi_4(p)` advisory telemetry.
- `proofs/verify_invariants_sympy.py`: Four zero-residual `SymPy` proofs covering `0x601A` alignment/relocation, CP/NET length bijection, `.PRL`/`.SPR` bitmap/record bounds, and quartic sharpness Lebesgue quadrature.

## Explicit Failure Boundaries & Scope Limits

- **Not a cycle-accurate MC68000 CPU emulator:** Executes deterministic BDOS/BIOS `TRAP` sequences and relocation validation; full MC68000 instruction execution is out of scope.
- **Clean-room IP isolation:** Contains zero Digital Research manuals, listings, `.ASM`/`.PLM` sources, or acquired binaries. All test images are synthesized in-memory.
- **Advisory computational research framing only:** `advisory_only=True`, `clinical_action_authorized=False`, `cure_claim=False`, `wet_lab_validation_required=True`, `sentience_claimed=False`, `zoe_clone_claimed=False`, `l5_agi_qualified=False`.

## Deterministic Verification

```bash
python3 -m pytest -q && python3 proofs/verify_invariants_sympy.py && sha384sum -c SHA384SUMS.txt
```
