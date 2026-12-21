"""Out-of-band application security testing (OAST) infrastructure.

Exports: unique per-test tokens, a loopback HTTP+DNS callback service, an
event store with deduplication/expiry/retention, exact-token correlation, and a
local OAST provider. No public-DNS provider is claimed.
"""
from .callback_server import LocalCallbackServer
from .correlation import CorrelationResult, correlate, wait_for_interaction
from .event_store import AllocationCapacityError, OASTEventStore
from .models import Allocation, EventRecord, Interaction
from .provider import LocalOASTProvider

__all__ = [
    "AllocationCapacityError", "Allocation", "CorrelationResult", "EventRecord",
    "Interaction", "LocalCallbackServer", "LocalOASTProvider", "OASTEventStore",
    "correlate", "wait_for_interaction",
]
