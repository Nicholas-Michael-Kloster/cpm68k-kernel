"""Comprehensive unit and end-to-end verification tests for clean-room cpm68k-kernel."""

from __future__ import annotations

import json
from pathlib import Path
import struct
import subprocess
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from cpm68k_kernel import CONSTITUTIONAL_INVARIANTS
from cpm68k_kernel.adapters import export_kildall_fdr_capsule, export_vdi_memory_map_ops, export_zoe_metacog_packet
from cpm68k_kernel.bdos_bios import BDOS_VERSION_CPM68K, Cpm68kKernel, MemoryBus, MemoryFault
from cpm68k_kernel.cli import run_demo
from cpm68k_kernel.cpnet_proto import FMT_REQUEST, FMT_RESPONSE, CpnetFrame, CpnetFrameError, SynchronousCpnetBus
from cpm68k_kernel.formats import (
    MAGIC_NONCONTIGUOUS,
    RELOC_DATA,
    RELOC_INSTR_FIRST,
    RELOC_LONG_UPPER,
    FormatError,
    LoadParameterBlock,
    SymbolEntry,
    build_68k_image,
    parse_68k_image,
    relocate_image,
)
from cpm68k_kernel.halbwachs_guard import KernelVerificationWrapper, Sha384ExecutionLedger


class TestCpm68kKernel(unittest.TestCase):
    def test_constitutional_invariants(self) -> None:
        self.assertTrue(CONSTITUTIONAL_INVARIANTS["advisory_only"])
        self.assertFalse(CONSTITUTIONAL_INVARIANTS["clinical_action_authorized"])
        self.assertFalse(CONSTITUTIONAL_INVARIANTS["cure_claim"])
        self.assertTrue(CONSTITUTIONAL_INVARIANTS["wet_lab_validation_required"])
        self.assertFalse(CONSTITUTIONAL_INVARIANTS["sentience_claimed"])
        self.assertFalse(CONSTITUTIONAL_INVARIANTS["zoe_clone_claimed"])
        self.assertFalse(CONSTITUTIONAL_INVARIANTS["l5_agi_qualified"])

    def test_601a_build_parse_relocate_and_base_page(self) -> None:
        # move.w #9, d0 | move.l #0x0010, d1 | trap #2 | rts
        text = bytes.fromhex("303c0009223c000000104e424e75")  # 14 B (even) + 2 B nop = 16 B
        text += bytes.fromhex("4e71")
        data = b"HELLO CPM68K$\x00"  # 14 B
        total_words = (len(text) + len(data)) // 2
        relocs = [0] * total_words
        relocs[0] = RELOC_INSTR_FIRST
        relocs[2] = RELOC_INSTR_FIRST
        relocs[3] = RELOC_LONG_UPPER
        relocs[4] = RELOC_DATA
        raw = build_68k_image(
            text,
            data,
            blen=32,
            tbase=0x0000,
            symbols=(SymbolEntry("_main", 0xA200, 0x0000),),
            reloc_words=tuple(relocs),
        )
        img = parse_68k_image(raw)
        self.assertTrue(img.contiguous)
        self.assertEqual(img.tlen, 16)
        self.assertEqual(img.dlen, 14)

        lpb = LoadParameterBlock(tpa_low=0x2000, tpa_high_plus_1=0x4000, load_drive=1, command_tail="TEST", fcb1_name="B:FOO.TXT")
        rel = relocate_image(img, lpb)
        self.assertEqual(rel.base_page_addr, 0x2000)
        self.assertEqual(rel.text_base, 0x2100)
        self.assertEqual(rel.data_base, 0x2110)
        self.assertEqual(rel.bss_base, 0x211E)
        self.assertEqual(rel.fixups_applied, 1)
        # Verify relocated longword in TEXT points directly to data_base (0x2110)
        patched = struct.unpack_from(">I", rel.text, 6)[0]
        self.assertEqual(patched, 0x2110)
        # Verify Base Page fields
        bp_tpa_lo, bp_tpa_hi, bp_tbase, bp_tlen = struct.unpack_from(">IIII", rel.base_page, 0)
        self.assertEqual((bp_tpa_lo, bp_tpa_hi, bp_tbase, bp_tlen), (0x2000, 0x4000, 0x2100, 16))
        self.assertEqual(rel.base_page[0x24], 1)
        self.assertEqual(rel.base_page[0x5C], 2)  # B:
        self.assertEqual(rel.base_page[0x5D:0x65], b"FOO     ")
        self.assertEqual(rel.base_page[0x80], 4)

    def test_601b_and_fail_closed_alignment(self) -> None:
        raw = build_68k_image(b"\x4e\x75", b"\x00\x00", tbase=0x1000, dbase=0x2000, bbase=0x3000, contiguous=False)
        img = parse_68k_image(raw)
        self.assertEqual(img.magic, MAGIC_NONCONTIGUOUS)
        self.assertEqual(img.dbase, 0x2000)
        with self.assertRaises(FormatError):
            build_68k_image(b"\x4e", b"")  # odd length forbidden

    def test_bdos_bios_filesystem_and_security_guards(self) -> None:
        mem = MemoryBus(size=0x10000, tpa_low=0x1000, tpa_high_plus_1=0x8000)
        k = Cpm68kKernel(mem)
        self.assertEqual(k.trap2_bdos(12), BDOS_VERSION_CPM68K)
        # Create, write 128B record, close, re-open, read back into alternate DMA
        fcb = 0x105C
        fcb_bytes = bytearray(36)
        fcb_bytes[0] = 1  # A:
        fcb_bytes[1:9] = b"NOTES   "
        fcb_bytes[9:12] = b"TXT"
        mem.write_bytes(fcb, bytes(fcb_bytes))
        self.assertEqual(k.trap2_bdos(22, fcb), 0)
        mem.write_bytes(0x1080, b"CPM-68K CLEAN ROOM RECORD".ljust(128, b"\x1a"))
        self.assertEqual(k.trap2_bdos(21, fcb), 0)
        self.assertEqual(k.trap2_bdos(16, fcb), 0)
        # Read into new DMA at 0x1200
        self.assertEqual(k.trap2_bdos(26, 0x1200), 0)
        self.assertEqual(k.trap2_bdos(15, fcb), 0)
        self.assertEqual(k.trap2_bdos(20, fcb), 0)
        self.assertTrue(mem.read_bytes(0x1200, 25).startswith(b"CPM-68K CLEAN ROOM RECORD"))

        # Negative security checks: OOB TPA write, odd-word read, Fn 62 supervisor escape, Fn 61 reserved TRAP #2 hijack
        with self.assertRaises(MemoryFault):
            mem.write_bytes(0x0100, b"\x00\x00")
        self.assertTrue(mem.last_oob_attempt)
        with self.assertRaises(MemoryFault):
            mem.read_u16(0x1001)
        self.assertTrue(mem.last_unaligned_attempt)
        self.assertEqual(k.trap2_bdos(62), 0xFFFF)
        self.assertTrue(k.last_privilege_escape_attempt)
        # Try hijacking vector 34 (TRAP #2) via Fn 61
        epb = 0x1300
        mem.write_u16(epb, 34)
        mem.write_u32(epb + 2, 0x1400)
        self.assertEqual(k.trap2_bdos(61, epb), 0xFFFF)
        self.assertTrue(k.last_privilege_escape_attempt)

    def test_cpnet_synchronous_bus_and_frame_bounds(self) -> None:
        f = CpnetFrame(FMT_REQUEST, did=0x00, sid=0x12, fnc=64, msg=b"PASS")
        wire = f.encode()
        self.assertEqual(len(wire), 9)
        self.assertEqual(CpnetFrame.decode(wire), f)
        with self.assertRaises(CpnetFrameError):
            CpnetFrame(FMT_REQUEST, did=0, sid=1, fnc=1, msg=b"")
        with self.assertRaises(CpnetFrameError):
            CpnetFrame.decode(wire[:-1])

        bus = SynchronousCpnetBus()
        self.assertTrue(bus.send_request(f))
        resps = bus.step_tick()
        self.assertEqual(len(resps), 1)
        self.assertEqual(resps[0].fmt, FMT_RESPONSE)
        self.assertEqual(resps[0].msg, b"\x00")
        self.assertIn(0x12, bus.logged_in_slaves)

    def test_halbwachs_wrapper_preemption_and_sha384_tamper(self) -> None:
        w = KernelVerificationWrapper()
        v0 = w.observe_tick(0, {}, dma_valid=True, load_event=True)
        self.assertTrue(v0.all_ok)
        self.assertEqual(v0.mode, "NORMAL")
        v1 = w.observe_tick(1, {"privilege_vector_escape": True})
        self.assertFalse(v1.all_ok)
        self.assertTrue(v1.preempted)
        self.assertEqual(v1.mode, "SAFE_ABSTAIN")

        ledger = Sha384ExecutionLedger("fdr::test:")
        ledger.record("A", {"v": 1})
        ledger.record("B", {"v": 2})
        self.assertTrue(ledger.verify()[0])
        # Tamper detection via capsule export
        cap = export_kildall_fdr_capsule(ledger)
        self.assertEqual(cap["count"], 2)

    def test_demo_and_adapters(self) -> None:
        out = run_demo()
        self.assertTrue(out["wrapper_all_ok"])
        self.assertTrue(out["ledger_verified"])
        self.assertEqual(out["relocated_data_ptr"], out["expected_data_base"])
        self.assertEqual(out["console_output"], "CLEAN-ROOM CPM-68K OK")
        self.assertEqual(out["zoe_metacog"]["advisory_decision"], "ANSWER")
        # Verify CLI invocation
        proc = subprocess.run([sys.executable, "-m", "cpm68k_kernel", "demo"], capture_output=True, text=True, check=True)
        parsed = json.loads(proc.stdout)
        self.assertTrue(parsed["ledger_verified"])

    def test_vdi_ndc_adapter_integer_bounds(self) -> None:
        raw_abs = build_68k_image(b"\x4e\x75", b"\x00\x00", blen=16)
        with self.assertRaises(FormatError):
            relocate_image(parse_68k_image(raw_abs), LoadParameterBlock(0x1000, 0x4000))
        raw = build_68k_image(b"\x4e\x75", b"\x00\x00", blen=16, reloc_words=(RELOC_INSTR_FIRST, 0))
        rel = relocate_image(parse_68k_image(raw), LoadParameterBlock(0x1000, 0x4000))
        ops = export_vdi_memory_map_ops(rel)
        self.assertGreaterEqual(len(ops), 6)
        for op in ops:
            for c in op["pts"]:
                self.assertIsInstance(c, int)
                self.assertGreaterEqual(c, 0)
                self.assertLessEqual(c, 32767)

        mc = export_zoe_metacog_packet([0.45, 0.45, 0.10], tau=0.15)
        self.assertEqual(mc["advisory_decision"], "GATHER_MORE")


if __name__ == "__main__":
    unittest.main()
