"""APEX Vulnerability Pattern Intelligence (VPI).

The package converts public vulnerability disclosures into normalized root-cause
patterns, safe detection rules, regression fixtures and APEX findings. The
detection engines are deterministic and need no AI model at scan time.
"""
from .models import ENGINE_NAMES, VPI_VERSION

__all__ = ["ENGINE_NAMES", "VPI_VERSION"]
