# Decisions

Choices made while building albauth that the code alone does not explain.

## 2026-12-16 — Oversized responses are saved to a file

**Problem.** A 9 MB API response came back as 1 MiB of broken JSON; the rest was
discarded. `max_response_bytes = 0`, documented as "no limit", was silently
turned back into 1 MiB.

**Decided by the maintainer.** Save a response over `max_response_bytes` to a
private local file, and have the change security-audited, because a large
payload may be malicious. Raising the cap instead was rejected: it relies on
each MCP client coping with very large results.

**Decided during the work, all reversible:**

- A body that cannot be saved is reported in `body_file_error`, not as a tool
  error. An error would hide the status of a write that had been applied.
- 256 MiB per response, four times that per domain and sixteen times overall,
  oldest first. Setting:
  `max_saved_response_bytes`; `0` keeps responses off the disk.
- Files live for 24 hours, or until logout.
- Returned headers are limited to 256 KiB. The largest are left out.
- The file name is random and its extension fixed, so a server influences
  nothing but the contents.

## 2026-12-17 — The audit's remaining low-severity issues are fixed

**Decided by the maintainer.** Fix them rather than document them.

**Decided during the work, all reversible:**

- A saved file cannot be evicted for 10 minutes; a save with no room is refused
  instead. The alternative, protecting only files finished before the new save
  began, still lets a path vanish while an agent is using it. The cost: one
  domain cannot save more than 1 GiB (by default) within 10 minutes. To undo:
  `protected` in `internal/respfile`.
- A partial file is abandoned when nobody holds its lock, not after a time.
- Downloads in progress are not counted towards the disk limits. Counting them
  made parallel downloads refuse each other although some would fit.
- Once a status has arrived, it is always returned, even if the body breaks off.
- CI tests the file handling on Windows, which nothing had run before.

## 2026-12-22 — A response from an earlier login no longer changes the session

**Decided by the maintainer.** Fix the bug the audit found in the session
refresh, on its own branch.

**Decided during the work, reversible:**

- Two sessions count as the same login when their `acquired_at` is equal. A
  refresh keeps that time and a login or import sets a new one. Comparing
  cookie values instead would drop a second refresh from a request sent at the
  same time as the first. To undo: the check in `Remember`,
  `internal/auth/remember.go`.
