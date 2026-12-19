"""Autonomous quorum edge sensor agent.

The agent runs inside the ``edge-sensor`` container, checks the target service from the
user's network and talks to the primary/secondary hub over HTTPS.  Only the standard library is
used at runtime; Xray and Hysteria binaries are started as isolated child
processes for VPN-path checks.
"""

__version__ = "0.1.0"

__all__ = ["__version__"]
