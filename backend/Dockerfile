# SimpleSight backend image (Phase 6 · SMPLSGHT-68).
# One image serves three roles — api, worker, scheduler — selected by the entrypoint arg.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Install the package. psycopg2-binary/redis/rq ship as wheels, so no build toolchain is needed.
# Copy metadata first for a cacheable dependency layer, then the source.
COPY pyproject.toml ./
COPY app ./app
COPY collectors ./collectors
COPY workers ./workers
COPY migrations ./migrations
COPY alembic.ini ./
COPY docker-entrypoint.sh ./

RUN pip install . \
    && chmod +x docker-entrypoint.sh \
    && useradd --create-home --uid 10001 appuser \
    && chown -R appuser:appuser /app

USER appuser
EXPOSE 8000

# No HEALTHCHECK here — only the api role serves HTTP; the compose file sets the api
# service's healthcheck and leaves worker/scheduler unchecked.
ENTRYPOINT ["./docker-entrypoint.sh"]
CMD ["api"]
