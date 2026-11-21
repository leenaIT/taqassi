---
name: Starlette test state restoration
description: Avoid losing app.state values during pytest monkeypatch teardown.
---

Restore Starlette `State` values explicitly in fixture `finally` blocks rather
than using `monkeypatch.setattr` on the `State` object.

**Why:** With the installed pytest/Starlette combination, patching an existing
`app.state` attribute and undoing the patch removed the original attribute.
The next test then failed at setup. A minimal patch/undo reproduction confirmed
that this was a teardown behavior, not a missing application initialization.

**How to apply:** Save the old value, assign the temporary value, yield, and
restore the old value directly in `finally`. Keep production defaults intact;
isolate per-test admission quotas instead of disabling the limiter.
