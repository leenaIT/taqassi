---
name: Pytest project import path
description: Workaround for pytest collection failing to import the server package from the workspace root.
---

Use `PYTHONPATH=. pytest` from the workspace root when the installed `pytest` entry point fails collection with `ModuleNotFoundError: No module named 'server'`.

**Why:** In this Replit workspace, bare `pytest` did not include the repository root on the import path; adding it allowed the server tests to collect and pass.

**How to apply:** Keep the package structure unchanged; set `PYTHONPATH=.` for verification when this specific collection error occurs.
