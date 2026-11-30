"""``serve`` command: hardened startup sequence of the main process."""

from __future__ import annotations

import logging
import os
import sys

import uvicorn
from sqlalchemy.orm import Session

from paperwoob import __version__
from paperwoob.config import (
    ConfigError,
    SandboxMode,
    Settings,
    load_settings,
    scrub_secret_environment,
)
from paperwoob.db.engine import create_db_engine
from paperwoob.db.migrate import MigrationError, upgrade_to_head
from paperwoob.hardening import harden_process, is_linux
from paperwoob.logging_setup import configure_logging, registry
from paperwoob.modules.catalogue import ensure_official_repository
from paperwoob.modules.gpg import find_gpgv
from paperwoob.modules.integrity import verify_installed
from paperwoob.reaper import OrphanReaper
from paperwoob.sandbox.landlock import abi_version
from paperwoob.storage import StorageError, prepare_data_dir
from paperwoob.web.app import create_app
from paperwoob.worker.client import registry as worker_registry

logger = logging.getLogger("paperwoob")


def _fail(message: str) -> int:
    print(message, file=sys.stderr)  # noqa: T201 - operator-facing startup error
    return 2


def _check_notification_urls(settings: Settings) -> None:
    """``PAPERWOOB_APPRISE_URLS`` follows the rules of the interface (ES-52, ES-42)."""
    if not settings.apprise_urls:
        return
    from paperwoob.notifications import NotificationError, validate_urls  # noqa: PLC0415

    try:
        validate_urls(" ".join(url.reveal() for url in settings.apprise_urls))
    except NotificationError as exc:
        raise ConfigError([f"PAPERWOOB_APPRISE_URLS: {exc}"]) from None


def _register_secrets(settings: Settings) -> None:
    """Make every configured secret maskable in logs (ES-06)."""
    for key in settings.secret_keys:
        registry.register(key.to_base64())
    if settings.paperless_token is not None:
        registry.register(settings.paperless_token.reveal())
    for url in settings.apprise_urls:
        registry.register(url.reveal())


def _uvicorn_config(settings: Settings) -> uvicorn.Config:
    app = create_app(settings, create_db_engine(settings.database_path), schedule=True)
    trusted = [str(network) for network in settings.trusted_proxies]
    return uvicorn.Config(
        app,
        # Inside the container; exposure is decided by the Docker port mapping.
        host="0.0.0.0",  # noqa: S104  # nosec B104
        port=settings.port,
        # X-Forwarded-* are only honoured from the configured proxies (ES-27).
        proxy_headers=bool(trusted),
        forwarded_allow_ips=trusted or "",
        server_header=False,
        log_config=None,
        access_log=True,
        lifespan="on",
        timeout_graceful_shutdown=20,
    )


def serve() -> int:
    """Start paperwoob. Returns a process exit code."""
    # 1. Protect the process before any secret is read (ES-13, ES-12).
    try:
        report = harden_process()
    except OSError as exc:
        return _fail(f"paperwoob cannot start: process hardening failed ({exc}).")

    # 2. Configuration, then drop secrets from the environment.
    try:
        settings = load_settings()
        _check_notification_urls(settings)
    except ConfigError as exc:
        return _fail(exc.render())
    scrub_secret_environment()

    configure_logging(settings.log_level.value)
    _register_secrets(settings)
    logger.info("paperwoob %s starting", __version__)
    if not report.non_dumpable:
        logger.warning("process could not be marked non-dumpable (not running on Linux)")

    # 3. Storage and database.
    try:
        prepare_data_dir(settings.data_dir)
        engine = create_db_engine(settings.database_path)
        revision = upgrade_to_head(engine)
        engine.dispose()
    except StorageError as exc:
        return _fail(f"paperwoob cannot start: {exc}")
    except MigrationError as exc:
        return _fail(f"paperwoob cannot start: {exc}")
    except Exception:
        # Logged (and therefore masked, ES-06) instead of an unfiltered traceback.
        logger.critical("paperwoob cannot start: unexpected error", exc_info=True)
        return 1
    logger.info("database schema at revision %s", revision)

    # 4. Signature checks of woob modules need gpgv (CT-02). Without it woob
    # silently skips verification, so its absence is reported loudly; module
    # installation refuses to proceed without it.
    if find_gpgv() is None:
        logger.error("gpgv not found: woob module signatures cannot be verified")
    _check_modules(settings)

    # 5. Worker isolation level (ES-14, shown in the interface by EF-66).
    _report_isolation(settings)

    # 6. Serve. uvicorn handles SIGTERM/SIGINT for a graceful shutdown (CT-10).
    reaper = OrphanReaper(worker_registry.pids) if os.getpid() == 1 and is_linux() else None
    if reaper is not None:
        reaper.start()
    try:
        server = uvicorn.Server(_uvicorn_config(settings))
        server.run()
    finally:
        worker_registry.terminate_all()
        if reaper is not None:
            reaper.stop()
    return 0


def _check_modules(settings: Settings) -> None:
    """WM-26: altered installed modules are reported at startup, not only at use."""
    engine = create_db_engine(settings.database_path)
    try:
        with Session(engine) as session:
            # WM-12/13: repositories the environment no longer allows are disabled.
            ensure_official_repository(session, settings)
            session.commit()
            report = verify_installed(session, settings, actor="startup")
    except Exception:
        logger.exception("woob module integrity check failed")
        return
    finally:
        engine.dispose()
    if not report.ok:
        logger.error("%s", report.summary())


def _report_isolation(settings: Settings) -> None:
    abi = abi_version()
    mode = settings.worker_sandbox
    if mode is SandboxMode.OFF:
        logger.warning("worker sandbox disabled (PAPERWOOB_WORKER_SANDBOX=off): not recommended")
    elif abi:
        logger.info("worker isolation: Landlock ABI %d", abi)
    elif mode is SandboxMode.REQUIRED:
        logger.error(
            "Landlock is unavailable on this kernel and PAPERWOOB_WORKER_SANDBOX=required: "
            "synchronisations will refuse to run"
        )
    else:
        logger.warning(
            "Landlock is unavailable: workers are isolated as processes only. "
            "Provide the master key through the environment, not a file (see docs/hardening.md)"
        )
