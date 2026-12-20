"""Native source-code intelligence for APEX.

This package is an internal component of APEX.  It does not maintain a separate
findings store, scanner, dashboard or report format.  Results are emitted as
ordinary APEX findings and the inventory/graph artefacts are attached to the
scan that produced them.
"""
from .engine import analyze_source, build_source_intelligence, merge_projects, refresh_all

__all__ = ["analyze_source", "build_source_intelligence", "merge_projects", "refresh_all"]
