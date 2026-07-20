"""firebase_impact — defensive impact-assessment tooling for exposed Firebase credentials.

This package implements a *safe by default*, read-only workflow that determines
what an exposed Firebase credential (API key + project configuration) is able to
reach. It is intended for authorized security assessments and remediation, not
for exploitation.

Any operation that would create, modify, or delete a resource is disabled unless
the operator passes an explicit command-line flag (``--active`` /
``--storage-write``).
"""

from __future__ import annotations

__version__ = "1.0.0"
__all__ = ["__version__"]
