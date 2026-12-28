# Decisions

One short entry per real decision: what we chose, what we rejected, and why.

## 1. Require Python 3.11 or newer (28 Dec 2026)

- **Chose:** 3.11+, tested on 3.11 and 3.14.
- **Rejected:** keeping 3.10, which the original scripts ran on.
- **Why:** 3.10 stopped getting security fixes in October 2026. A security tool shouldn't ask people to run an unsupported Python.

<!-- Tyler: entries 2 and 3 are yours.
2. Why a failed lookup and "no CVEs found" are different states in models.py.
3. How you fixed the timeouts, and which alternative you rejected.
-->
