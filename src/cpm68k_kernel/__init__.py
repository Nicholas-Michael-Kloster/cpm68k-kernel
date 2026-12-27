"""Clean-room Digital Research CP/M-68K & CP/NET 1.0 verified kernel architecture.

Zero proprietary Digital Research source code, manuals, listings, or binaries
are included in this package. All structures, calling conventions, and
invariants are clean-room implementations derived from public 1980-1983
architectural specifications paired with Halbwachs (1993) synchronous reactive
verification wrappers and Kloster Operational Metacognition advisory telemetry.
"""

from __future__ import annotations

CONSTITUTIONAL_INVARIANTS: dict[str, bool] = {
    "advisory_only": True,
    "clinical_action_authorized": False,
    "cure_claim": False,
    "wet_lab_validation_required": True,
    "sentience_claimed": False,
    "zoe_clone_claimed": False,
    "l5_agi_qualified": False,
}

__version__ = "0.1.0"

__all__ = ["CONSTITUTIONAL_INVARIANTS", "__version__"]
