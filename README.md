# BOQ Quotation Studio

A shared quotation and BOQ editor for one organization. Team members use the same organization password and share one quotation library and stock list.

## Vercel deployment

This project serves the editor as a static page and uses Vercel Functions for its API. The hosted app needs a persistent Postgres database; Vercel's function filesystem is not durable, so the local SQLite database is only for development.

1. Create a Postgres database (Neon is supported) and copy its pooled connection string.
2. In Vercel Project Settings → Environment Variables, add `BOQ_DB` with that connection string for Production and Preview, then redeploy. The app also accepts `DATABASE_URL` as a fallback.
3. Add `BOQ_SETUP_TOKEN` with a randomly generated secret of at least 24 characters. Keep it private; it protects first-time organization setup.
4. Open the site, enter the one-time setup key, choose the organization name, and create a strong shared password (12 characters minimum). Setup is one-time.
5. Keep the database on a persistent plan, configure automated backups, and rotate the organization password if it is exposed. Do not commit database URLs or setup keys.

The API creates its Postgres tables automatically. If the database is missing, the sign-in page explains which Vercel setting is needed.

## Local development

Requires Node.js 22.5 or later.

```sh
npm install
npm start
```

Open `http://localhost:3000`. Local data is saved to `data/boq.sqlite` and is ignored by Git. For local production-mode setup, set a random `BOQ_SETUP_TOKEN` before starting the server.

## Product capabilities

- Shared quotation library with create, update, open, delete, JSON import, and JSON export.
- Shared stock list with item editing, bulk text/JSON import, JSON export, and starter items.
- Printable A4 quotation preview; use the browser's Print / Save PDF destination for PDF output.
- Salted scrypt password hashing, HTTP-only same-site session cookies, login rate limiting, protected first-run setup, and write-origin checks.

Every teammate uses the same password, as requested. The system therefore cannot distinguish individual people or provide per-person access controls or attribution. Anyone with the password can view, edit, export, or delete shared quotations and update the shared stock list.
