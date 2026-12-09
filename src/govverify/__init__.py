"""Is this government contact real? Check links, senders, saved pages and scripts."""

from .hosts import Host, SuffixList, parse
from .registry import Registry
from .verify import Case, Checker, Finding, Report

__version__ = "0.1.0"

__all__ = ["Case", "Checker", "Finding", "Host", "Registry", "Report", "SuffixList", "__version__", "parse"]
