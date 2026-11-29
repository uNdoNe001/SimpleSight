#!/usr/bin/env sh
# SimpleSight backend entrypoint (Phase 6 · SMPLSGHT-68).
# Waits for the database, then dispatches on the role argument. Only the `api` and `migrate`
# roles apply Alembic migrations; worker/scheduler start after the api is healthy (compose
# depends_on), so the schema already exists by the time they run.
set -eu

role="${1:-api}"

wait_for_db() {
  python - <<'PY'
import sys, time
from sqlalchemy import create_engine
from app.core.config import settings

for attempt in range(60):
    try:
        create_engine(settings.database_url).connect().close()
        print("entrypoint: database is ready")
        sys.exit(0)
    except Exception as exc:  # noqa: BLE001
        print(f"entrypoint: waiting for database ({exc.__class__.__name__})...", flush=True)
        time.sleep(2)
print("entrypoint: database not reachable after 120s", file=sys.stderr)
sys.exit(1)
PY
}

wait_for_db

case "$role" in
  api)
    alembic upgrade head
    exec uvicorn app.main:app --host 0.0.0.0 --port 8000
    ;;
  worker)
    exec rq worker "${COLLECTION_QUEUE:-collection}" --url "${REDIS_URL:-redis://redis:6379/0}"
    ;;
  scheduler)
    exec python -m workers.scheduler
    ;;
  migrate)
    exec alembic upgrade head
    ;;
  *)
    # Anything else: run it verbatim (e.g. a shell for debugging).
    exec "$@"
    ;;
esac
