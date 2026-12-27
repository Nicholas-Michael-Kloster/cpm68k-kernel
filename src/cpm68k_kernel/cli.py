"""Command-line interface for clean-room cpm68k-kernel."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import struct
import sys

from . import CONSTITUTIONAL_INVARIANTS, __version__
from .adapters import export_kildall_fdr_capsule, export_vdi_memory_map_ops, export_zoe_metacog_packet
from .bdos_bios import Cpm68kKernel, MemoryBus
from .cpnet_proto import FMT_REQUEST, CpnetFrame, SynchronousCpnetBus
from .formats import (
    RELOC_DATA,
    RELOC_INSTR_FIRST,
    RELOC_LONG_UPPER,
    SymbolEntry,
    build_68k_image,
    parse_68k_image,
)
from .halbwachs_guard import KernelVerificationWrapper, Sha384ExecutionLedger


def run_demo() -> dict[str, object]:
    """Run an end-to-end deterministic clean-room CP/M-68K + CP/NET + Halbwachs verification demo."""
    # Build synthetic relocatable 0x601A image at tbase=0x0000
    # TEXT (18 B): move.w #9, d0 | move.l #0x0012, d1 | trap #2 | move.w #0, d0 | trap #2
    text = bytes.fromhex("303c0009223c000000124e42303c00004e42")
    data = b"CLEAN-ROOM CPM-68K OK$\x00\x00"  # 24 B (even)
    total_words = (len(text) + len(data)) // 2
    relocs = [0] * total_words
    relocs[0] = RELOC_INSTR_FIRST
    relocs[2] = RELOC_INSTR_FIRST
    relocs[3] = RELOC_LONG_UPPER
    relocs[4] = RELOC_DATA
    relocs[5] = RELOC_INSTR_FIRST

    raw_img = build_68k_image(
        text,
        data,
        blen=64,
        tbase=0x0000,
        symbols=(SymbolEntry("_start", 0xA200, 0x0000), SymbolEntry("_msg", 0xA400, len(text))),
        reloc_words=tuple(relocs),
        contiguous=True,
    )
    img = parse_68k_image(raw_img)

    mem = MemoryBus(size=0x10000, tpa_low=0x1000, tpa_high_plus_1=0xF000)
    kernel = Cpm68kKernel(mem)
    wrapper = KernelVerificationWrapper()
    ledger = Sha384ExecutionLedger("fdr::cpm68k:demo:")

    reloc = kernel.load_program(img, command_tail="DEMO.TXT", fcb1="A:DEMO.TXT")
    v0 = wrapper.observe_tick(0, {}, dma_valid=True, load_event=True)
    ledger.record("LOAD_68K", {"text_base": reloc.text_base, "data_base": reloc.data_base, "fixups": reloc.fixups_applied, "ok": v0.all_ok})

    # Verify relocated longword inside TEXT now points directly to reloc.data_base
    relocated_ptr = mem.read_u32(reloc.text_base + 6)
    ver = kernel.trap2_bdos(12)
    kernel.trap2_bdos(9, relocated_ptr)
    v1 = wrapper.observe_tick(
        1,
        {
            "tpa_oob_write": mem.last_oob_attempt,
            "unaligned_m68k_word_access": mem.last_unaligned_attempt,
            "privilege_vector_escape": kernel.last_privilege_escape_attempt,
        },
        dma_valid=(mem.tpa_low <= kernel.dma_addr <= mem.tpa_high_plus_1 - 128),
    )
    ledger.record("TRAP2_PRINT", {"bdos_ver": f"0x{ver:04x}", "console": "".join(kernel.console_out), "ok": v1.all_ok})

    # Synchronous CP/NET tick (pre-delayed request -> response)
    bus = SynchronousCpnetBus(master_id=0x00)
    bus.send_request(CpnetFrame(FMT_REQUEST, did=0x00, sid=0x12, fnc=64, msg=b"PASSWORD"))
    bus.send_request(CpnetFrame(FMT_REQUEST, did=0x00, sid=0x12, fnc=12, msg=b"\x00"))
    resps = bus.step_tick()
    v2 = wrapper.observe_tick(2, {"cpnet_queue_overflow": bus.dropped_overflow_count > 0})
    ledger.record("CPNET_TICK", {"responses": len(resps), "slaves_logged_in": sorted(bus.logged_in_slaves), "ok": v2.all_ok})

    ok_chain, chain_msg = ledger.verify()
    vdi_ops = export_vdi_memory_map_ops(reloc)
    metacog = export_zoe_metacog_packet([0.92, 0.04, 0.02, 0.02], context="cpm68k_demo")

    return {
        "version": __version__,
        "constitutional": CONSTITUTIONAL_INVARIANTS,
        "image_sha384": img.sha384,
        "relocated_data_ptr": f"0x{relocated_ptr:08x}",
        "expected_data_base": f"0x{reloc.data_base:08x}",
        "fixups_applied": reloc.fixups_applied,
        "bdos_version": f"0x{ver:04x}",
        "console_output": "".join(kernel.console_out),
        "cpnet_responses": [r.encode().hex() for r in resps],
        "wrapper_all_ok": (v0.all_ok and v1.all_ok and v2.all_ok),
        "wrapper_mode": wrapper.mode,
        "ledger_verified": ok_chain,
        "ledger_message": chain_msg,
        "vdi_op_count": len(vdi_ops),
        "fdr_capsule_head": export_kildall_fdr_capsule(ledger)["head_sha384"],
        "zoe_metacog": metacog,
    }


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="cpm68k-kernel", description="Clean-room CP/M-68K & CP/NET verified kernel CLI")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("demo", help="run deterministic CP/M-68K + CP/NET + Halbwachs verification demo")
    p_ins = sub.add_parser("inspect-68k", help="parse a clean-room .68K binary header")
    p_ins.add_argument("path")
    sub.add_parser("cpnet-sim", help="simulate a 2-tick synchronous CP/NET login/mail exchange")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd == "demo":
        print(json.dumps(run_demo(), indent=2))
        return 0
    if args.cmd == "inspect-68k":
        raw = Path(args.path).read_bytes()
        img = parse_68k_image(raw)
        print(
            json.dumps(
                {
                    "magic": f"0x{img.magic:04x}",
                    "contiguous": img.contiguous,
                    "tlen": img.tlen,
                    "dlen": img.dlen,
                    "blen": img.blen,
                    "tbase": f"0x{img.tbase:08x}",
                    "dbase": f"0x{img.dbase:08x}",
                    "bbase": f"0x{img.bbase:08x}",
                    "has_reloc": img.has_reloc,
                    "symbols": len(img.symbols),
                    "sha384": img.sha384,
                },
                indent=2,
            )
        )
        return 0
    if args.cmd == "cpnet-sim":
        bus = SynchronousCpnetBus()
        bus.send_request(CpnetFrame(FMT_REQUEST, did=0x00, sid=0x12, fnc=64, msg=b"LOGIN"))
        bus.send_request(CpnetFrame(FMT_REQUEST, did=0x00, sid=0x12, fnc=66, msg=bytes([0x34]) + b"HELLO"))
        t1 = bus.step_tick()
        bus.send_request(CpnetFrame(FMT_REQUEST, did=0x00, sid=0x34, fnc=67, msg=b"\x00"))
        t2 = bus.step_tick()
        print(
            json.dumps(
                {
                    "tick1_responses": [r.encode().hex() for r in t1],
                    "tick2_responses": [r.encode().hex() for r in t2],
                    "received_mail": t2[0].msg.decode("ascii"),
                },
                indent=2,
            )
        )
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
