# Deploying SimpleSight

The whole stack runs from one `docker compose` file: Postgres, Redis, the API, an RQ worker,
the monitoring scheduler, and the frontend behind nginx. One backend image serves the three
Python roles — the entrypoint picks api / worker / scheduler from its argument.

## 1. Set the required secrets

Compose **refuses to start** without these two — there is no default, by design:

```bash
export JWT_SECRET="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
export SECRETS_ENCRYPTION_KEY="$(python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())')"
```

`SECRETS_ENCRYPTION_KEY` encrypts tenant provider keys at rest; **rotating it makes existing
stored secrets unreadable**, so set it once and keep it safe. Optional overrides:
`POSTGRES_USER` / `POSTGRES_PASSWORD` / `POSTGRES_DB`, and `APP_ENV` (defaults to `production`).

With `APP_ENV=production` the API, worker, and scheduler all run a startup check
(`validate_production`) and refuse to boot if either secret is still a shipped dev default, if
`AUTO_CREATE_TABLES` is true, or if `QUEUE_EAGER` is true — the compose file already sets the
last two to `false`.

## 2. Bring it up

```bash
docker compose up --build
```

- **frontend** → http://localhost:8080 (nginx serves the SPA and proxies `/api` to the API)
- **api** → http://localhost:8000/api/health

Startup order is enforced by health checks: Postgres and Redis become healthy first; the **api**
container then runs `alembic upgrade head` and starts serving; **worker** and **scheduler** wait
for the api to report healthy, so the schema is already migrated before they run. No
`create_all` in production — Alembic owns the schema.

## 3. How collection runs

- The API enqueues a collection run onto Redis (`QUEUE_EAGER=false`); the **worker** executes it.
- Scale workers horizontally: `docker compose up --scale worker=4`.
- The **scheduler** ticks every `SCHEDULER_INTERVAL_SECONDS` (default 300), asking `enqueue_due`
  which monitored investigations are due and enqueuing them — the production replacement for
  calling `POST /api/monitoring/run-due` by hand. To change the cadence, set
  `SCHEDULER_INTERVAL_SECONDS` in the environment.
- The rate limiter uses the Redis backend (`RATE_LIMIT_BACKEND=redis`) so limits hold across
  every worker, not just one process.

## 4. Migrations

Schema changes are Alembic migrations in `backend/migrations/versions/`. They apply
automatically on api boot; to run them on their own against the running database:

```bash
docker compose run --rm api migrate
```

## 5. Provider API keys

Keyless passive collectors work out of the box. Collectors that need a key are **skipped**, not
failed, until the key is set — add keys per tenant from the admin **Provider keys** page
(`PUT /api/secrets/{name}`); they are stored encrypted with `SECRETS_ENCRYPTION_KEY`.
