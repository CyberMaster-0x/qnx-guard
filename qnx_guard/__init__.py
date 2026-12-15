"""QNX Guard: a host tool that statically checks QNX 8.0 C/C++ projects."""
from .scanner import Finding, ScanResult, scan_path, scan_text

__all__ = ["Finding", "ScanResult", "scan_path", "scan_text"]
__version__ = "1.0.0"
