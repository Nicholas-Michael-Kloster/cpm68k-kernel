"""Clean-room CP/NET 1.0 synchronous packet engine (NDOS -> SNIOS -> NETWRKIF).

Models the 1980 Digital Research CP/NET message envelope:
  | FMT (1B) | DID (1B) | SID (1B) | FNC (1B) | SIZ (1B) | MSG (SIZ+1 B) |
where FMT=0 request, FMT=1 response, SIZ in [0, 255] encodes message payload
length - 1, giving exact wire length 5 + (SIZ + 1) in [6, 261] bytes.
Uses explicit Halbwachs pre(state) unit delay across ticks so request/response
loops never form instantaneous algebraic causality cycles.
"""

from __future__ import annotations

from dataclasses import dataclass

FMT_REQUEST = 0
FMT_RESPONSE = 1
HEADER_LEN = 5
MAX_PAYLOAD_LEN = 256
MAX_FRAME_LEN = HEADER_LEN + MAX_PAYLOAD_LEN  # 261


class CpnetFrameError(ValueError):
    """Raised when a CP/NET frame violates wire framing bounds."""


@dataclass(frozen=True)
class CpnetFrame:
    fmt: int
    did: int
    sid: int
    fnc: int
    msg: bytes

    def __post_init__(self) -> None:
        if self.fmt not in (FMT_REQUEST, FMT_RESPONSE):
            raise CpnetFrameError(f"invalid FMT={self.fmt} (must be 0 request or 1 response)")
        for field_name, val in (("did", self.did), ("sid", self.sid), ("fnc", self.fnc)):
            if not (0 <= val <= 0xFF):
                raise CpnetFrameError(f"{field_name} out of uint8 range: {val}")
        if not (1 <= len(self.msg) <= MAX_PAYLOAD_LEN):
            raise CpnetFrameError(f"MSG length {len(self.msg)} outside [1, {MAX_PAYLOAD_LEN}]")

    @property
    def siz(self) -> int:
        return len(self.msg) - 1

    def encode(self) -> bytes:
        return bytes([self.fmt, self.did, self.sid, self.fnc, self.siz]) + self.msg

    @classmethod
    def decode(cls, raw: bytes) -> "CpnetFrame":
        if len(raw) < HEADER_LEN + 1:
            raise CpnetFrameError(f"frame too short ({len(raw)} B < 6 B)")
        fmt, did, sid, fnc, siz = raw[0], raw[1], raw[2], raw[3], raw[4]
        expected_len = HEADER_LEN + siz + 1
        if len(raw) != expected_len:
            raise CpnetFrameError(f"frame length mismatch: expected {expected_len} B for SIZ={siz}, got {len(raw)} B")
        return cls(fmt=fmt, did=did, sid=sid, fnc=fnc, msg=raw[HEADER_LEN:])


class SynchronousCpnetBus:
    """Bounded, loop-free CP/NET master/slave bus with explicit pre() unit-tick latency."""

    def __init__(self, master_id: int = 0x00, max_queue: int = 16) -> None:
        self.master_id = master_id & 0xFF
        self.max_queue = max_queue
        self._pending_in_flight: list[CpnetFrame] = []
        self._delivered_prev_tick: list[CpnetFrame] = []
        self.tick_count = 0
        self.logged_in_slaves: set[int] = set()
        self.mailbox: dict[int, list[bytes]] = {}
        self.dropped_overflow_count = 0

    def send_request(self, frame: CpnetFrame) -> bool:
        """Enqueue a slave request for delivery on the NEXT synchronous tick (pre delay)."""
        if frame.fmt != FMT_REQUEST:
            raise CpnetFrameError("send_request requires FMT_REQUEST (0)")
        if len(self._pending_in_flight) >= self.max_queue:
            self.dropped_overflow_count += 1
            return False
        self._pending_in_flight.append(frame)
        return True

    def step_tick(self) -> list[CpnetFrame]:
        """Advance exactly one synchronous clock tick; handle pre(in_flight) requests and emit responses."""
        self.tick_count += 1
        # Consume frames queued in the PRIOR tick (explicit pre() causality break)
        to_process = list(self._pending_in_flight)
        self._pending_in_flight.clear()
        responses: list[CpnetFrame] = []

        for req in to_process:
            if req.fnc == 64:  # CP/NET Login
                self.logged_in_slaves.add(req.sid)
                resp_msg = bytes([0x00])  # login ok
            elif req.fnc == 65:  # CP/NET Logoff
                self.logged_in_slaves.discard(req.sid)
                resp_msg = bytes([0x00])
            elif req.fnc == 66:  # Send Mail (msg[0]=dest_id, msg[1:]=body)
                dest = req.msg[0]
                self.mailbox.setdefault(dest, []).append(req.msg[1:])
                resp_msg = bytes([0x00])
            elif req.fnc == 67:  # Receive Mail
                q = self.mailbox.get(req.sid, [])
                resp_msg = q.pop(0) if q else bytes([0xFF])
            elif req.fnc == 12:  # Network BDOS Version
                resp_msg = bytes([0x22, 0x02])  # CP/NET 1.0 over MP/M / CP/M 2.2
            else:
                # Echo status code 0x00 for modeled network BDOS calls if logged in, else 0xFF
                resp_msg = bytes([0x00 if req.sid in self.logged_in_slaves else 0xFF])

            responses.append(
                CpnetFrame(
                    fmt=FMT_RESPONSE,
                    did=req.sid,
                    sid=self.master_id,
                    fnc=req.fnc,
                    msg=resp_msg,
                )
            )

        self._delivered_prev_tick = responses
        return responses
