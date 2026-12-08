# BOQ Quotation Studio

A shared BOQ and quotation workspace with individual email/password accounts. There is no public sign-up: the first administrator is provisioned from private environment variables, and admins create or disable teammate accounts. All active users share the organization quotation library and stock list.

## Vercel deployment

The hosted app uses Vercel Functions and persistent Postgres. SQLite is only used for local development.

1. Connect a Neon Postgres database to the Vercel project. The API accepts `BOQ_DB_DATABASE_URL`, `BOQ_DB_POSTGRES_URL`, the prefixed `BOQ_DB_PGHOST` / `BOQ_DB_PGUSER` / `BOQ_DB_PGPASSWORD` / `BOQ_DB_PGDATABASE` fields, a literal `BOQ_DB` connection string, or `DATABASE_URL`.
2. Add `BOQ_ADMIN_EMAIL` and `BOQ_ADMIN_PASSWORD` as **Secret** environment variables for Production. The password must be at least 12 characters. Optional `BOQ_ORG_NAME` sets the workspace name.
3. Redeploy. The first visit to `/api/status` provisions the admin account once using a salted scrypt password hash. The environment password is not used to reset an existing account.
4. Sign in with that admin email and password. Use **Manage Users** to create or disable accounts. Give each teammate their own temporary password using a private channel; they must change it on first sign-in. No self-registration is enabled.
5. For self-serve password recovery, configure a [Resend](https://resend.com/) account and verify the sender domain. Add `RESEND_API_KEY` as a Secret, `BOQ_FROM_EMAIL` as the verified sender (for example, `BOQ Studio <quotes@yourdomain.com>`), and `BOQ_PUBLIC_URL=https://boqquotationstudio.vercel.app`. Redeploy. Reset links are single-use and expire after 30 minutes.

The API creates its Postgres tables automatically. Configure automated database backups and keep the connection string scoped to the environments that should access that database. Preview deployments should use a separate database if they are enabled.

## Local development

Requires Node.js 22.5 or later.

```sh
npm install
$env:BOQ_ADMIN_EMAIL="admin@example.com"
$env:BOQ_ADMIN_PASSWORD="use-a-long-unique-password"
npm start
```

On first run, the admin account is created in `data/boq.sqlite`, which is ignored by Git.

## Features

- Shared quotation library with create, update, open, archive/restore, and permanent deletion of drafts or archived quotations.
- Draft/final states, search by title/project/client/reference, sorting, duplicate, archive/restore, and safe delete rules for final quotations.
- Shared stock list, item editing, line-based bulk add, and starter items.
- Individual user accounts, admin-only account creation and disabling, first-login password changes, self-service email recovery when mail is configured, salted scrypt password hashes, rate-limited sign-in/recovery, and HTTP-only same-site session cookies.
- Live A4 quotation preview; use the browser's Print / Save PDF destination for PDF output.
