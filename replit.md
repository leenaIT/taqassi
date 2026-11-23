# Running on Replit

This imported project uses React, TypeScript, Tailwind CSS, and Vite. Keep its existing structure and stack.

## Development

- Click **Run** to start **Start application** through the **Project** workflow. `npm run dev` starts FastAPI and Vite together, waits for API health before opening the preview, and stops both if either service fails.
- Vite listens on `0.0.0.0:5000` and allows Replit's preview proxy hosts.
- FastAPI listens internally on port 8000; Vite proxies relative `/api` requests to it.
- Install JavaScript dependencies with `npm ci` and Python dependencies with `python -m pip install -r requirements.txt`. Gitleaks is supplied by the existing Nix configuration.
- Routes use hash navigation, such as `/#/intake`, `/#/results`, and `/#/report`.
- Run `npm run build` for the TypeScript check and production build.
- Run `npm run lint` for ESLint.
- Run `npm test` for the automated tests.
- Run `python -m pytest server/tests -q` for the backend tests.
- Open `/#/compliance` for ZIP scanning. Check `/api/health?details=true` to confirm scanner availability.

## Current limitations

No API keys or database are required. The browser analysis tools perform SHA-256 hashing, limited file-signature and image-metadata checks, Apache log parsing, and pattern-based static Python checks. Code Security uploads ZIPs to FastAPI for Semgrep and Gitleaks checks with the existing NCA ECC mappings. Uploaded code is not intentionally executed or imported, and temporary scan directories are removed after each request. Findings are indicators for review, not proof of compromise, file authenticity, legal admissibility, or a certificate of compliance. Demo mode uses bundled training files.
