"""Clean-room CP/M-68K 0x601A/0x601B command-file builder, parser, relocator, and 256-byte Base Page synthesizer.

Implements the exact binary specifications from the 1983 CP/M-68K Programmer's Guide:
- 0x601A contiguous (28-byte) and 0x601B non-contiguous (36-byte) headers
- 14-byte symbol entries (name[8], type_u16, value_u32)
- 16-bit relocation words (bits 0..2: 0=ABS, 1=DATA, 2=TEXT, 3=BSS, 4=EXT, 5=LONG_UPPER, 6=PC_REL16, 7=INSTR_FIRST)
- 256-byte transient program Base Page (Appendix C, offsets 0x0000..0x00FF)
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import struct

MAGIC_CONTIGUOUS = 0x601A
MAGIC_NONCONTIGUOUS = 0x601B
HEADER_601A_BYTES = 28
HEADER_601B_BYTES = 36
SYMBOL_BYTES = 14
BASE_PAGE_BYTES = 256

RELOC_ABS = 0
RELOC_DATA = 1
RELOC_TEXT = 2
RELOC_BSS = 3
RELOC_EXT = 4
RELOC_LONG_UPPER = 5
RELOC_PCREL16 = 6
RELOC_INSTR_FIRST = 7


class FormatError(ValueError):
    """Raised when a CP/M-68K image or relocation violates specification invariants."""


@dataclass(frozen=True)
class SymbolEntry:
    name: str
    sym_type: int
    value: int

    def pack(self) -> bytes:
        raw_name = self.name.encode("ascii")[:8].ljust(8, b"\x00")
        return raw_name + struct.pack(">HI", self.sym_type & 0xFFFF, self.value & 0xFFFFFFFF)


@dataclass(frozen=True)
class ProgramImage:
    magic: int
    tlen: int
    dlen: int
    blen: int
    slen: int
    tbase: int
    dbase: int
    bbase: int
    reloc_flag: int
    text: bytes
    data: bytes
    symbols: tuple[SymbolEntry, ...]
    reloc_words: tuple[int, ...]
    sha384: str

    @property
    def contiguous(self) -> bool:
        return self.magic == MAGIC_CONTIGUOUS

    @property
    def has_reloc(self) -> bool:
        return self.reloc_flag == 0


@dataclass(frozen=True)
class LoadParameterBlock:
    """CP/M-68K BDOS Function 59 Load Parameter Block (LPB)."""

    tpa_low: int
    tpa_high_plus_1: int
    load_drive: int = 0
    command_tail: str = ""
    fcb1_name: str = ""
    fcb2_name: str = ""


@dataclass(frozen=True)
class RelocatedProgram:
    """Result of relocating a ProgramImage into a bounded TPA memory region."""

    base_page_addr: int
    text_base: int
    data_base: int
    bss_base: int
    free_len: int
    base_page: bytes
    text: bytes
    data: bytes
    bss_len: int
    fixups_applied: int
    bias: int


def build_68k_image(
    text: bytes,
    data: bytes = b"",
    *,
    blen: int = 0,
    tbase: int = 0x00000000,
    dbase: int | None = None,
    bbase: int | None = None,
    symbols: tuple[SymbolEntry, ...] = (),
    reloc_words: tuple[int, ...] | None = None,
    contiguous: bool = True,
) -> bytes:
    """Assemble a valid big-endian CP/M-68K 0x601A or 0x601B command image."""
    if (len(text) & 1) or (len(data) & 1) or (blen & 1):
        raise FormatError("TEXT, DATA, and BSS lengths must be even (MC68000 word alignment)")
    if (tbase & 1) != 0:
        raise FormatError(f"odd tbase address 0x{tbase:x} forbidden on MC68000")

    sym_blob = b"".join(s.pack() for s in symbols)
    has_reloc = reloc_words is not None
    expected_words = (len(text) + len(data)) // 2
    if has_reloc and len(reloc_words) != expected_words:
        raise FormatError(f"reloc_words length {len(reloc_words)} != expected {expected_words}")

    magic = MAGIC_CONTIGUOUS if contiguous else MAGIC_NONCONTIGUOUS
    reloc_flag = 0 if has_reloc else 0xFFFF
    hdr = struct.pack(
        ">HIIIIIIH",
        magic,
        len(text),
        len(data),
        blen,
        len(sym_blob),
        0,
        tbase,
        reloc_flag,
    )
    if not contiguous:
        d_addr = (tbase + len(text)) if dbase is None else dbase
        b_addr = (d_addr + len(data)) if bbase is None else bbase
        if (d_addr & 1) or (b_addr & 1):
            raise FormatError("non-contiguous dbase and bbase must be even")
        hdr += struct.pack(">II", d_addr, b_addr)

    rel_blob = struct.pack(f">{expected_words}H", *reloc_words) if has_reloc else b""
    return hdr + text + data + sym_blob + rel_blob


def parse_68k_image(raw: bytes) -> ProgramImage:
    """Parse and strictly validate a CP/M-68K 0x601A/0x601B binary image."""
    if len(raw) < HEADER_601A_BYTES:
        raise FormatError(f"image too short ({len(raw)} B < {HEADER_601A_BYTES} B)")
    magic, tlen, dlen, blen, slen, reserved, tbase, reloc_flag = struct.unpack_from(">HIIIIIIH", raw, 0)
    if magic == MAGIC_CONTIGUOUS:
        hdr_sz = HEADER_601A_BYTES
        dbase = tbase + tlen
        bbase = dbase + dlen
    elif magic == MAGIC_NONCONTIGUOUS:
        if len(raw) < HEADER_601B_BYTES:
            raise FormatError("truncated 0x601B header")
        hdr_sz = HEADER_601B_BYTES
        dbase, bbase = struct.unpack_from(">II", raw, 28)
    else:
        raise FormatError(f"unsupported magic 0x{magic:04x}")
    if reserved != 0:
        raise FormatError(f"non-zero reserved header field 0x{reserved:08x}")
    if (tlen & 1) or (dlen & 1) or (blen & 1) or (tbase & 1) or (dbase & 1) or (bbase & 1):
        raise FormatError("unaligned segment length or base address")
    if slen % SYMBOL_BYTES != 0:
        raise FormatError(f"symbol table length {slen} not divisible by {SYMBOL_BYTES}")

    text_off = hdr_sz
    data_off = text_off + tlen
    sym_off = data_off + dlen
    rel_off = sym_off + slen
    if rel_off > len(raw):
        raise FormatError("truncated segment or symbol payload")

    text = raw[text_off:data_off]
    data = raw[data_off:sym_off]
    syms: list[SymbolEntry] = []
    for idx in range(slen // SYMBOL_BYTES):
        off = sym_off + idx * SYMBOL_BYTES
        nm = raw[off : off + 8].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        st, val = struct.unpack_from(">HI", raw, off + 8)
        syms.append(SymbolEntry(nm, st, val))

    reloc_words: tuple[int, ...] = ()
    if reloc_flag == 0:
        n_words = (tlen + dlen) // 2
        if rel_off + n_words * 2 > len(raw):
            raise FormatError("truncated relocation table")
        reloc_words = struct.unpack_from(f">{n_words}H", raw, rel_off)

    return ProgramImage(
        magic=magic,
        tlen=tlen,
        dlen=dlen,
        blen=blen,
        slen=slen,
        tbase=tbase,
        dbase=dbase,
        bbase=bbase,
        reloc_flag=reloc_flag,
        text=text,
        data=data,
        symbols=tuple(syms),
        reloc_words=reloc_words,
        sha384=hashlib.sha384(raw).hexdigest(),
    )


def _encode_fcb_36(spec: str) -> bytes:
    """Encode an 8.3 CP/M filename into a 36-byte FCB slice (drive + 8 + 3 + 24 zeros)."""
    out = bytearray(36)
    s = spec.strip().upper()
    if not s:
        out[1:12] = b" " * 11
        return bytes(out)
    drive = 0
    if len(s) >= 2 and s[1] == ":" and "A" <= s[0] <= "P":
        drive = ord(s[0]) - ord("A") + 1
        s = s[2:]
    if "." in s:
        name, ext = s.split(".", 1)
    else:
        name, ext = s, ""
    out[0] = drive
    out[1:9] = name.encode("ascii", errors="replace")[:8].ljust(8, b" ")
    out[9:12] = ext.encode("ascii", errors="replace")[:3].ljust(3, b" ")
    return bytes(out)


def build_base_page(
    *,
    tpa_low: int,
    tpa_high_plus_1: int,
    text_base: int,
    text_len: int,
    data_base: int,
    data_len: int,
    bss_base: int,
    bss_len: int,
    free_len: int,
    load_drive: int = 0,
    fcb1: str = "",
    fcb2: str = "",
    command_tail: str = "",
) -> bytes:
    """Synthesize a 256-byte CP/M-68K Base Page (Programmer's Guide Appendix C, Table C-1)."""
    bp = bytearray(BASE_PAGE_BYTES)
    struct.pack_into(
        ">IIIIIIIII",
        bp,
        0x00,
        tpa_low,
        tpa_high_plus_1,
        text_base,
        text_len,
        data_base,
        data_len,
        bss_base,
        bss_len,
        free_len,
    )
    bp[0x24] = load_drive & 0x0F
    bp[0x38:0x5C] = _encode_fcb_36(fcb2)
    bp[0x5C:0x80] = _encode_fcb_36(fcb1)
    tail_bytes = command_tail.encode("ascii", errors="replace")[:126]
    bp[0x80] = len(tail_bytes)
    bp[0x81 : 0x81 + len(tail_bytes)] = tail_bytes
    return bytes(bp)


def relocate_image(img: ProgramImage, lpb: LoadParameterBlock) -> RelocatedProgram:
    """Relocate a CP/M-68K image into the TPA specified by LPB (BDOS Function 59 semantics)."""
    if (lpb.tpa_low & 1) or (lpb.tpa_high_plus_1 & 1):
        raise FormatError("LPB TPA bounds must be even-aligned on MC68000")
    if lpb.tpa_high_plus_1 <= lpb.tpa_low + BASE_PAGE_BYTES:
        raise FormatError("TPA too small for 256-byte Base Page")

    base_page_addr = lpb.tpa_low
    load_text_base = base_page_addr + BASE_PAGE_BYTES
    load_data_base = load_text_base + img.tlen
    load_bss_base = load_data_base + img.dlen
    end_bss = load_bss_base + img.blen

    if end_bss > lpb.tpa_high_plus_1:
        raise FormatError(
            f"program footprint [0x{base_page_addr:x}..0x{end_bss:x}) exceeds TPA top 0x{lpb.tpa_high_plus_1:x}"
        )

    bias = load_text_base - img.tbase
    if (bias & 1) != 0:
        raise FormatError(f"odd relocation bias 0x{bias:x}")

    buf = bytearray(img.text + img.data)
    fixups = 0

    if bias != 0:
        if not img.has_reloc:
            raise FormatError("image lacks relocation words (reloc_flag != 0) but load address != tbase")
        i = 0
        n = len(img.reloc_words)
        while i < n:
            kind = img.reloc_words[i] & 0x7
            if kind == RELOC_LONG_UPPER:
                if i + 1 >= n:
                    raise FormatError(f"dangling RELOC_LONG_UPPER at word {i}")
                next_kind = img.reloc_words[i + 1] & 0x7
                if next_kind in (RELOC_TEXT, RELOC_DATA, RELOC_BSS):
                    off = i * 2
                    val = struct.unpack_from(">I", buf, off)[0]
                    struct.pack_into(">I", buf, off, (val + bias) & 0xFFFFFFFF)
                    fixups += 1
                elif next_kind == RELOC_EXT:
                    raise FormatError(f"unresolved external symbol in relocation at word {i + 1}")
                i += 2
                continue
            if kind in (RELOC_TEXT, RELOC_DATA, RELOC_BSS):
                off = i * 2
                val = struct.unpack_from(">H", buf, off)[0]
                struct.pack_into(">H", buf, off, (val + bias) & 0xFFFF)
                fixups += 1
            elif kind == RELOC_EXT:
                raise FormatError(f"unresolved external symbol in relocation at word {i}")
            i += 1

    free_len = lpb.tpa_high_plus_1 - end_bss
    bp = build_base_page(
        tpa_low=lpb.tpa_low,
        tpa_high_plus_1=lpb.tpa_high_plus_1,
        text_base=load_text_base,
        text_len=img.tlen,
        data_base=load_data_base,
        data_len=img.dlen,
        bss_base=load_bss_base,
        bss_len=img.blen,
        free_len=free_len,
        load_drive=lpb.load_drive,
        fcb1=lpb.fcb1_name,
        fcb2=lpb.fcb2_name,
        command_tail=lpb.command_tail,
    )

    return RelocatedProgram(
        base_page_addr=base_page_addr,
        text_base=load_text_base,
        data_base=load_data_base,
        bss_base=load_bss_base,
        free_len=free_len,
        base_page=bp,
        text=bytes(buf[: img.tlen]),
        data=bytes(buf[img.tlen :]),
        bss_len=img.blen,
        fixups_applied=fixups,
        bias=bias,
    )
