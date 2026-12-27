"""Clean-room CP/M-68K TRAP #2 BDOS, TRAP #3 BIOS, and MC68000 word-aligned MemoryBus."""

from __future__ import annotations

from dataclasses import dataclass, field
import struct

from .formats import BASE_PAGE_BYTES, LoadParameterBlock, ProgramImage, RelocatedProgram, relocate_image

BDOS_VERSION_CPM68K = 0x0022  # CP/M-68K BDOS Fn 12 returns 0x0022 (CP/M 2.2 compatibility level)


class MemoryFault(RuntimeError):
    """Raised on MC68000 address alignment error or out-of-TPA bus access."""


class MemoryBus:
    """Bounded big-endian MC68000 address space enforcing TPA and word-alignment invariants."""

    def __init__(self, size: int = 0x10000, tpa_low: int = 0x0400, tpa_high_plus_1: int = 0xF000) -> None:
        if (size & 1) or (tpa_low & 1) or (tpa_high_plus_1 & 1):
            raise ValueError("MemoryBus size and TPA bounds must be even")
        if not (0 <= tpa_low < tpa_high_plus_1 <= size):
            raise ValueError("Invalid TPA bounds within MemoryBus")
        self.ram = bytearray(size)
        self.tpa_low = tpa_low
        self.tpa_high_plus_1 = tpa_high_plus_1
        self.last_oob_attempt = False
        self.last_unaligned_attempt = False

    def clear_fault_flags(self) -> None:
        self.last_oob_attempt = False
        self.last_unaligned_attempt = False

    def _check_tpa(self, addr: int, length: int, *, write: bool) -> None:
        if addr < 0 or addr + length > len(self.ram):
            self.last_oob_attempt = True
            raise MemoryFault(f"bus access [0x{addr:x}..0x{addr + length:x}) outside RAM [0..0x{len(self.ram):x})")
        if write and (addr < self.tpa_low or addr + length > self.tpa_high_plus_1):
            self.last_oob_attempt = True
            raise MemoryFault(
                f"TPA write violation [0x{addr:x}..0x{addr + length:x}) outside [0x{self.tpa_low:x}..0x{self.tpa_high_plus_1:x})"
            )

    def read_bytes(self, addr: int, length: int) -> bytes:
        self._check_tpa(addr, length, write=False)
        return bytes(self.ram[addr : addr + length])

    def write_bytes(self, addr: int, data: bytes, *, enforce_tpa: bool = True) -> None:
        self._check_tpa(addr, len(data), write=enforce_tpa)
        self.ram[addr : addr + len(data)] = data

    def read_u16(self, addr: int) -> int:
        if addr & 1:
            self.last_unaligned_attempt = True
            raise MemoryFault(f"MC68000 odd word read at 0x{addr:x}")
        self._check_tpa(addr, 2, write=False)
        return struct.unpack_from(">H", self.ram, addr)[0]

    def write_u16(self, addr: int, val: int, *, enforce_tpa: bool = True) -> None:
        if addr & 1:
            self.last_unaligned_attempt = True
            raise MemoryFault(f"MC68000 odd word write at 0x{addr:x}")
        self._check_tpa(addr, 2, write=enforce_tpa)
        struct.pack_into(">H", self.ram, addr, val & 0xFFFF)

    def read_u32(self, addr: int) -> int:
        if addr & 1:
            self.last_unaligned_attempt = True
            raise MemoryFault(f"MC68000 odd longword read at 0x{addr:x}")
        self._check_tpa(addr, 4, write=False)
        return struct.unpack_from(">I", self.ram, addr)[0]

    def write_u32(self, addr: int, val: int, *, enforce_tpa: bool = True) -> None:
        if addr & 1:
            self.last_unaligned_attempt = True
            raise MemoryFault(f"MC68000 odd longword write at 0x{addr:x}")
        self._check_tpa(addr, 4, write=enforce_tpa)
        struct.pack_into(">I", self.ram, addr, val & 0xFFFFFFFF)


@dataclass
class VirtualFile:
    name: str
    data: bytearray = field(default_factory=bytearray)
    read_only: bool = False


class Cpm68kKernel:
    """Clean-room deterministic CP/M-68K BDOS (TRAP #2) + BIOS (TRAP #3) runtime kernel."""

    # Vectors BDOS Fn 61 permits user programs to hook (System/Programmers Guide restricts reserved OS traps)
    BDOS_ALLOWED_VECTORS: frozenset[int] = frozenset({4, 5, 6, 7, 8, 9, 10, 11, 32, 33, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47})

    def __init__(self, mem: MemoryBus | None = None) -> None:
        self.mem = mem or MemoryBus()
        self.current_drive: int = 0  # 0 = A:
        self.user_code: int = 0
        self.iobyte: int = 0
        self.dma_addr: int = self.mem.tpa_low + 0x80
        self.console_out: list[str] = []
        self.console_in: list[int] = []
        self.list_out: list[str] = []
        self.halted: bool = False
        self.supervisor_mode: bool = False
        self.exception_vectors: dict[int, int] = {}
        self.last_privilege_escape_attempt: bool = False
        self.loaded_program: RelocatedProgram | None = None
        # Virtual drives (0..15) -> (user_code, "NAME.EXT") -> VirtualFile
        self.drives: dict[int, dict[tuple[int, str], VirtualFile]] = {0: {}}
        self.read_only_drives: set[int] = set()
        self._search_cursor: list[tuple[int, str]] = []
        self._search_idx: int = 0

    def _fcb_key(self, fcb_addr: int) -> tuple[int, int, str]:
        raw = self.mem.read_bytes(fcb_addr, 36)
        drv = self.current_drive if raw[0] == 0 else (raw[0] - 1)
        name = bytes(b & 0x7F for b in raw[1:9]).decode("ascii", errors="replace").strip()
        ext = bytes(b & 0x7F for b in raw[9:12]).decode("ascii", errors="replace").strip()
        fname = f"{name}.{ext}" if ext else name
        return (drv, self.user_code, fname)

    def load_program(self, img: ProgramImage, *, command_tail: str = "", fcb1: str = "", fcb2: str = "") -> RelocatedProgram:
        """BDOS Function 59 clean-room program load into TPA with zeroed BSS and Base Page."""
        lpb = LoadParameterBlock(
            tpa_low=self.mem.tpa_low,
            tpa_high_plus_1=self.mem.tpa_high_plus_1,
            load_drive=self.current_drive,
            command_tail=command_tail,
            fcb1_name=fcb1,
            fcb2_name=fcb2,
        )
        reloc = relocate_image(img, lpb)
        self.mem.write_bytes(reloc.base_page_addr, reloc.base_page)
        self.mem.write_bytes(reloc.text_base, reloc.text)
        self.mem.write_bytes(reloc.data_base, reloc.data)
        if reloc.bss_len > 0:
            self.mem.write_bytes(reloc.bss_base, b"\x00" * reloc.bss_len)
        self.dma_addr = reloc.base_page_addr + 0x80
        self.loaded_program = reloc
        return reloc

    def trap2_bdos(self, fn: int, d1: int = 0) -> int:
        """Dispatch a CP/M-68K TRAP #2 BDOS call (D0.W = fn, D1 = param) -> D0."""
        self.last_privilege_escape_attempt = False
        fn_w = fn & 0xFFFF

        if fn_w == 0:  # System Reset
            self.halted = True
            return 0
        if fn_w == 1:  # Console Input
            ch = self.console_in.pop(0) if self.console_in else 0x1A
            self.console_out.append(chr(ch & 0x7F))
            return ch & 0xFF
        if fn_w == 2:  # Console Output
            self.console_out.append(chr(d1 & 0x7F))
            return 0
        if fn_w == 5:  # List Output
            self.list_out.append(chr(d1 & 0x7F))
            return 0
        if fn_w == 6:  # Direct Console I/O
            if (d1 & 0xFF) == 0xFF:
                return (self.console_in.pop(0) & 0xFF) if self.console_in else 0
            self.console_out.append(chr(d1 & 0x7F))
            return 0
        if fn_w == 7:
            return self.iobyte & 0xFF
        if fn_w == 8:
            self.iobyte = d1 & 0xFF
            return 0
        if fn_w == 9:  # Print '$' terminated string at D1.L
            addr = d1 & 0xFFFFFFFF
            chars: list[str] = []
            for step in range(4096):
                b = self.mem.read_bytes(addr + step, 1)[0]
                if b == ord("$"):
                    break
                chars.append(chr(b & 0x7F))
            self.console_out.append("".join(chars))
            return 0
        if fn_w == 11:  # Console Status
            return 0x00FF if self.console_in else 0x0000
        if fn_w == 12:  # Return Version Number
            return BDOS_VERSION_CPM68K
        if fn_w == 13:  # Reset Disk System
            self.current_drive = 0
            self.read_only_drives.clear()
            self.dma_addr = self.mem.tpa_low + 0x80
            return 0
        if fn_w == 14:  # Select Disk
            drv = d1 & 0x0F
            self.drives.setdefault(drv, {})
            self.current_drive = drv
            return 0
        if fn_w == 15:  # Open File
            drv, usr, fname = self._fcb_key(d1)
            if (usr, fname) in self.drives.get(drv, {}):
                self.mem.write_bytes(d1 + 32, b"\x00")  # cr = 0
                return 0
            return 0xFF
        if fn_w == 16:  # Close File
            drv, usr, fname = self._fcb_key(d1)
            return 0 if (usr, fname) in self.drives.get(drv, {}) else 0xFF
        if fn_w == 19:  # Delete File
            drv, usr, fname = self._fcb_key(d1)
            if drv in self.read_only_drives:
                return 0xFF
            return 0 if self.drives.get(drv, {}).pop((usr, fname), None) is not None else 0xFF
        if fn_w == 20:  # Read Sequential (128-byte CP/M record into DMA)
            drv, usr, fname = self._fcb_key(d1)
            vf = self.drives.get(drv, {}).get((usr, fname))
            if vf is None:
                return 0xFF
            cr = self.mem.read_bytes(d1 + 32, 1)[0]
            off = cr * 128
            if off >= len(vf.data):
                return 1  # EOF
            rec = bytes(vf.data[off : off + 128]).ljust(128, b"\x1a")
            self.mem.write_bytes(self.dma_addr, rec)
            self.mem.write_bytes(d1 + 32, bytes([(cr + 1) & 0xFF]))
            return 0
        if fn_w == 21:  # Write Sequential (128-byte record from DMA)
            drv, usr, fname = self._fcb_key(d1)
            if drv in self.read_only_drives:
                return 0xFF
            vf = self.drives.get(drv, {}).get((usr, fname))
            if vf is None or vf.read_only:
                return 0xFF
            cr = self.mem.read_bytes(d1 + 32, 1)[0]
            rec = self.mem.read_bytes(self.dma_addr, 128)
            off = cr * 128
            if len(vf.data) < off:
                vf.data.extend(b"\x00" * (off - len(vf.data)))
            vf.data[off : off + 128] = rec
            self.mem.write_bytes(d1 + 32, bytes([(cr + 1) & 0xFF]))
            return 0
        if fn_w == 22:  # Make File
            drv, usr, fname = self._fcb_key(d1)
            if drv in self.read_only_drives or not fname:
                return 0xFF
            self.drives.setdefault(drv, {})[(usr, fname)] = VirtualFile(fname)
            self.mem.write_bytes(d1 + 32, b"\x00")
            return 0
        if fn_w == 24:  # Login Vector
            mask = 0
            for drv in self.drives:
                mask |= 1 << drv
            return mask
        if fn_w == 25:  # Return Current Disk
            return self.current_drive
        if fn_w == 26:  # Set DMA Address
            if d1 < self.mem.tpa_low or d1 + 128 > self.mem.tpa_high_plus_1:
                self.mem.last_oob_attempt = True
                raise MemoryFault(f"DMA address 0x{d1:x} places 128-byte buffer outside TPA")
            self.dma_addr = d1
            return 0
        if fn_w == 28:  # Write Protect Disk
            self.read_only_drives.add(self.current_drive)
            return 0
        if fn_w == 29:  # Read-Only Vector
            mask = 0
            for drv in self.read_only_drives:
                mask |= 1 << drv
            return mask
        if fn_w == 32:  # Set/Get User Code
            if (d1 & 0xFF) == 0xFF:
                return self.user_code
            self.user_code = d1 & 0x0F
            return self.user_code
        if fn_w == 50:  # Direct BIOS Call (D1.L points to 10-byte BIOS PB: fn_u16, d1_u32, d2_u32)
            bfn = self.mem.read_u16(d1)
            bd1 = self.mem.read_u32(d1 + 2)
            bd2 = self.mem.read_u32(d1 + 6)
            return self.trap3_bios(bfn, bd1, bd2, from_user=True)
        if fn_w == 61:  # Set Exception Vector (restricted subset; rejects OS TRAP #2/#3 hijack)
            vec = self.mem.read_u16(d1)
            new_addr = self.mem.read_u32(d1 + 2)
            if vec not in self.BDOS_ALLOWED_VECTORS:
                self.last_privilege_escape_attempt = True
                return 0xFFFF
            prev = self.exception_vectors.get(vec, 0)
            self.exception_vectors[vec] = new_addr
            self.mem.write_u32(d1 + 6, prev)
            return 0
        if fn_w == 62:  # Set Supervisor State (denied in advisory user sandbox)
            self.last_privilege_escape_attempt = True
            return 0xFFFF
        if fn_w == 63:  # Get/Set TPA Limits (D1.L -> flag_u16, low_u32, high_u32)
            flag = self.mem.read_u16(d1)
            if flag == 0:
                self.mem.write_u32(d1 + 2, self.mem.tpa_low)
                self.mem.write_u32(d1 + 6, self.mem.tpa_high_plus_1)
                return 0
            new_lo = self.mem.read_u32(d1 + 2)
            new_hi = self.mem.read_u32(d1 + 6)
            if (new_lo & 1) or (new_hi & 1) or not (BASE_PAGE_BYTES <= new_lo < new_hi <= len(self.mem.ram)):
                return 0xFFFF
            self.mem.tpa_low = new_lo
            self.mem.tpa_high_plus_1 = new_hi
            return 0

        return 0xFFFF  # Invalid BDOS function per Table 4-2

    def trap3_bios(self, fn: int, d1: int = 0, d2: int = 0, *, from_user: bool = False) -> int:
        """Dispatch a CP/M-68K TRAP #3 BIOS call (System Guide Table 4-2, Fn 0..22)."""
        fn_w = fn & 0xFFFF
        if fn_w == 0:  # INIT
            return (self.user_code << 8) | self.current_drive
        if fn_w == 1:  # WBOOT
            self.halted = True
            return 0
        if fn_w == 2:  # CONST
            return 0x00FF if self.console_in else 0x0000
        if fn_w == 3:  # CONIN
            return (self.console_in.pop(0) & 0xFF) if self.console_in else 0x1A
        if fn_w == 4:  # CONOUT
            self.console_out.append(chr(d1 & 0x7F))
            return 0
        if fn_w == 5:  # LIST
            self.list_out.append(chr(d1 & 0x7F))
            return 0
        if fn_w == 15:  # LISTST
            return 0x00FF
        if fn_w == 19:  # GETIOB
            return self.iobyte & 0xFF
        if fn_w == 20:  # SETIOB
            self.iobyte = d1 & 0xFF
            return 0
        if fn_w == 21:  # FLUSH
            return 0
        if fn_w == 22:  # SETEXC (privileged BIOS vector overwrite; blocked if invoked from user Fn 50)
            if from_user and d1 not in self.BDOS_ALLOWED_VECTORS:
                self.last_privilege_escape_attempt = True
                return 0xFFFFFFFF
            prev = self.exception_vectors.get(d1 & 0xFF, 0)
            self.exception_vectors[d1 & 0xFF] = d2 & 0xFFFFFFFF
            return prev
        return 0
