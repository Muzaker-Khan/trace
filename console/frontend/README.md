# TRACE console

The web console for TRACE: React, TypeScript and Vite, with no UI or data library.

```bash
npm ci
npm run dev        # http://127.0.0.1:5173, passes /api to the backend on :4100
npm run build      # type-checks, then writes dist/ (the backend serves it)
npm run lint
```

- `src/lib/api.ts`: the only code that talks to the backend. The session is an HttpOnly cookie; nothing about it is stored by the page.
- `src/lib/query.ts`: the shared cache, lists that load more as you scroll, and refresh on live changes.
- `src/lib/live.ts`: the server-sent event stream of "something changed" notices.
- `src/components/`: the shell, tables, drawer, dialogs, charts.
- `src/pages/`: one file per page, each loaded on first visit.
- `src/styles/tokens.css`: every colour, size and duration; the light theme and compact density are overrides of these.
