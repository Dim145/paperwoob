# syntax=docker/dockerfile:1.12
#
# paperwoob image (spec section 8). Rationale for the base images:
# docs/adr/0001-base-image.md. Every base image is pinned by digest and kept up
# to date by Renovate (PK-06).
#
# The final stage contains no shell, no package manager, no compiler: only the
# distro Python, the application virtualenv, the application code and gpgv
# (needed by woob to verify module signatures, CT-02).

ARG BUILDER_IMAGE=docker.io/library/debian:13-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
ARG RUNTIME_IMAGE=gcr.io/distroless/python3-debian13:nonroot@sha256:72de1dda9d4c52c370e2ef2d93c28e3e1a8193c92058b7dfa42bace38a83d114
ARG UV_IMAGE=ghcr.io/astral-sh/uv:0.13.10@sha256:a3ea1357342c1a4bf9a0c53a3deb1b55379aefa037338d8113d5771efa01774f

FROM ${UV_IMAGE} AS uv

# --------------------------------------------------------------------------- builder
# Same Debian release as the runtime image, so that the Python ABI and the
# shared libraries copied for gpgv match exactly.
FROM ${BUILDER_IMAGE} AS builder

SHELL ["/bin/bash", "-o", "pipefail", "-c"]

# hadolint ignore=DL3008
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 gpgv \
 && rm -rf /var/lib/apt/lists/*

COPY --from=uv /uv /usr/local/bin/uv

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_NO_CACHE=1 \
    UV_PYTHON_DOWNLOADS=never \
    UV_PYTHON=/usr/bin/python3 \
    UV_PROJECT_ENVIRONMENT=/opt/venv

WORKDIR /src

# Dependencies only, from the lock file (hashes verified by uv). The project
# itself is not installed as a package: no build backend runs in the image.
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project \
 && /opt/venv/bin/python -c "import woob, fastapi, sqlalchemy, alembic, uvicorn, jinja2, argon2, pyotp, segno"

# Application code, byte-compiled ahead of time: at runtime the filesystem is
# read-only and PYTHONDONTWRITEBYTECODE=1.
COPY src/paperwoob /app/paperwoob
RUN /opt/venv/bin/python -m compileall -q --invalidation-mode unchecked-hash /app/paperwoob

# gpgv and the two libraries the runtime image lacks (libgcrypt, libgpg-error).
# Nothing else is copied: libc, zlib and libbz2 already come with the runtime.
RUN mkdir -p /staging/gpgv/usr/bin \
 && cp /usr/bin/gpgv /staging/gpgv/usr/bin/gpgv \
 && for lib in $(ldd /usr/bin/gpgv | awk '/libgcrypt|libgpg-error/ { print $3 }'); do \
      # ldd reports /lib/...; /lib is a symlink in merged-usr Debian, so copy
      # under the real directory, keeping the soname as file name.
      dir="/staging/gpgv$(dirname "$(readlink -f "$lib")")"; \
      mkdir -p "$dir" && cp -L "$lib" "$dir/$(basename "$lib")"; \
    done \
 && test "$(find /staging/gpgv -name 'lib*.so*' | wc -l)" -eq 2

# /data is owned by the image user and private; Compose may override the UID.
RUN mkdir -p /staging/data/data && chmod 0700 /staging/data/data

# --------------------------------------------------------------------------- runtime
FROM ${RUNTIME_IMAGE}

ARG VERSION=0.0.0-dev
ARG REVISION=unknown
ARG CREATED=unknown

LABEL org.opencontainers.image.title="paperwoob" \
      org.opencontainers.image.description="Fetches documents from customer portals with woob and files them into Paperless-ngx." \
      org.opencontainers.image.source="https://github.com/Dim145/paperwoob" \
      org.opencontainers.image.url="https://github.com/Dim145/paperwoob" \
      org.opencontainers.image.documentation="https://github.com/Dim145/paperwoob#readme" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.created="${CREATED}"

COPY --from=builder /opt/venv /opt/venv
COPY --from=builder /app /app
COPY --from=builder /staging/gpgv/ /
COPY --from=builder --chown=65532:65532 /staging/data/ /

# CT-05: nothing writes outside /data and /tmp. HOME and XDG point to the tmpfs.
ENV PATH="/opt/venv/bin:/usr/bin:/bin" \
    PYTHONPATH=/app \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONSAFEPATH=1 \
    HOME=/tmp \
    XDG_CACHE_HOME=/tmp/.cache \
    XDG_CONFIG_HOME=/tmp/.config \
    XDG_DATA_HOME=/tmp/.local/share \
    XDG_STATE_HOME=/tmp/.local/state \
    PAPERWOOB_DATA_DIR=/data \
    TZ=UTC

# CT-04: fixed non-root UID/GID; any other one can be imposed with `user:`.
USER 65532:65532
WORKDIR /app
EXPOSE 8080
STOPSIGNAL SIGTERM

# CT-03: Python commands only, no curl/wget.
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD ["/opt/venv/bin/python", "-m", "paperwoob", "healthcheck"]

# ES-13 / CT-10: the Python process is PID 1, without any init.
ENTRYPOINT ["/opt/venv/bin/python", "-m", "paperwoob"]
CMD ["serve"]
