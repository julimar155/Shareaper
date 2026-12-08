"""Shareaper: Linux-native SMB share hunter with a self-contained HTML dashboard."""

__version__ = "0.1.2"
__tool__ = "Shareaper"

from .models import Finding, ShareResult, HostResult, ScanResult, ScanMeta  # noqa: E402,F401
