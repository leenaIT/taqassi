# Running on Replit

This imported project uses React, TypeScript, Tailwind CSS, and Vite. Keep its existing structure and stack.

## Development

- Click **Run** to start the **Start application** workflow (`npm run dev`).
- Vite listens on `0.0.0.0:5000` and allows Replit's preview proxy hosts.
- Routes use hash navigation, such as `/#/intake`, `/#/results`, and `/#/report`.
- Run `npm run build` for the TypeScript check and production build.
- Run `npm run lint` for ESLint.
- Run `npm test` for the automated tests.

## Current limitations

No API keys, database, or external services are needed to run the current frontend. Files are processed locally in the browser. The analysis service performs SHA-256 hashing, limited file-signature and image-metadata checks, Apache log parsing, and pattern-based static Python checks. Findings are indicators for review, not proof of compromise, file authenticity, or legal admissibility. Demo mode uses bundled training files.
