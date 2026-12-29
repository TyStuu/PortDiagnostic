# Decisions

One short entry per real decision: what we chose, what we rejected, and why.

## 1. Require Python 3.11 or newer (28 Dec 2026)

- **Chose:** 3.11+, tested on 3.11 and 3.14.
- **Rejected:** keeping 3.10, which the original scripts ran on.
- **Why:** 3.10 stopped getting security fixes in October 2026. A security tool shouldn't ask people to run an unsupported Python.

## 2. A failed lookup is not the same as "no CVEs found" (28 Dec 2026)

- **Chose:** a lookup result is either `ok` or `failed`, and a failed one must say why.
- **Rejected:** returning an empty list when a lookup fails, as the original script effectively did.
- **Why:** if NVD was down, the old report could say "No CVEs found", which looks like a clean result. A security tool shouldn't hide that it didn't check.

## 3. Set timeouts on each socket (29 Dec 2026)

- **Chose:** `sock.settimeout()` on the socket being used, with separate connect and read timeouts.
- **Rejected:** `socket.setdefaulttimeout()`, even if called earlier.
- **Why:** the default only applies to sockets created after it is set, so the first socket had no timeout and could hang forever. It also changes the timeout for the whole program.
