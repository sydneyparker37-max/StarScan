# --- Base image -------------------------------------------------------------
FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /srv/starscan

# build-essential is only needed while compiling wheels; psycopg[binary] ships
# its own libpq, so the runtime image stays slim.
#
# nmap is installed from the distribution package, not vendored into this
# repository: its licence is not ours to redistribute with our own code, and
# Phase 2's README says so. testssl.sh is a shell script; see README for
# installing it and pointing TESTSSL_BINARY at it.
RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential libpq5 curl nmap \
 && rm -rf /var/lib/apt/lists/*

COPY pyproject.toml ./
COPY app ./app
RUN pip install . \
 && apt-get purge -y build-essential && apt-get autoremove -y

COPY migrations ./migrations
COPY alembic.ini ./
# The authorisation keygen/sign tool and the demo seed are documented commands.
COPY scripts ./scripts

# Non-root: the app never needs to write to its own image.
RUN useradd --create-home --uid 10001 starscan \
 && chown -R starscan:starscan /srv/starscan
USER starscan

EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
