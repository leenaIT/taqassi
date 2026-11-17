# Running on Replit

This imported project uses React, TypeScript, Tailwind CSS, and Vite. Keep its existing structure and stack.

## Development

- Click **Run** to start the **Start application** workflow (`npm run dev`).
- Vite listens on `0.0.0.0:5000` and allows Replit's preview proxy hosts.
- Routes use hash navigation, such as `/#/intake`, `/#/results`, and `/#/report`.
- Run `npm run build` for the TypeScript check and production build.
- Run `npm run lint` for ESLint.

## Current limitations

No API keys, database, or external services are needed to run the current frontend. The analysis service in `src/services/analyzeCase.ts` is an imported stub: it produces sample findings and a fixed hash, not real evidence analysis. Do not treat its results as verified forensic findings.
