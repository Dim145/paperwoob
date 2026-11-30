"""Command-line interface: ``python -m paperwoob <command>`` (CT-03).

Commands are deliberately implemented in Python so that the image needs no
shell, ``curl`` or ``wget``. Heavy modules are imported lazily so that the
frequent ``healthcheck`` stays cheap.
"""

from __future__ import annotations

import argparse
import base64
import http.client
import os
import secrets
import sys
from collections.abc import Sequence

from paperwoob import __version__
from paperwoob.constants import DEFAULT_PORT, ENV_PREFIX
from paperwoob.sensitive import MASTER_KEY_SIZE


def generate_key() -> str:
    """Return a fresh master key: 32 random bytes, standard base64."""
    return base64.b64encode(secrets.token_bytes(MASTER_KEY_SIZE)).decode("ascii")


def _cmd_generate_key(_args: argparse.Namespace) -> int:
    print(generate_key())
    print(
        f"Store this value in {ENV_PREFIX}SECRET_KEY (env file with mode 600). "
        "Keep a copy in a password manager, never next to the /data backups: "
        "losing it means re-entering every credential.",
        file=sys.stderr,
    )
    return 0


def healthcheck(port: int, timeout: float = 3.0) -> bool:
    """Query ``/healthz`` on the loopback interface."""
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        connection.request("GET", "/healthz", headers={"Host": "localhost"})
        response = connection.getresponse()
        return response.status == 200 and response.read(16) == b"ok"
    except OSError:
        return False
    finally:
        connection.close()


def _cmd_healthcheck(_args: argparse.Namespace) -> int:
    # Only the port is read: the healthcheck never loads the master key.
    raw_port = os.environ.get(f"{ENV_PREFIX}PORT", "").strip() or str(DEFAULT_PORT)
    try:
        port = int(raw_port)
    except ValueError:
        return 1
    return 0 if healthcheck(port) else 1


def _cmd_serve(_args: argparse.Namespace) -> int:
    from paperwoob.server import serve  # noqa: PLC0415 - lazy import

    return serve()


def _cmd_version(_args: argparse.Namespace) -> int:
    from woob import __version__ as woob_version  # noqa: PLC0415 - lazy import

    print(f"paperwoob {__version__}")
    print(f"woob {woob_version}")
    print(f"python {sys.version.split()[0]}")
    return 0


def _run_admin(args: argparse.Namespace) -> int:
    from paperwoob.cli_commands import run  # noqa: PLC0415 - lazy import

    return run(args)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="paperwoob",
        description="Fetch documents with woob and file them into Paperless-ngx.",
    )
    parser.add_argument("--version", action="version", version=f"paperwoob {__version__}")
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")
    commands.add_parser("serve", help="start the web interface and the scheduler").set_defaults(
        func=_cmd_serve
    )
    commands.add_parser(
        "healthcheck", help="exit 0 if the local service answers /healthz"
    ).set_defaults(func=_cmd_healthcheck)
    commands.add_parser(
        "generate-key", help="print a new random master key (PAPERWOOB_SECRET_KEY)"
    ).set_defaults(func=_cmd_generate_key)
    commands.add_parser("version", help="print paperwoob, woob and Python versions").set_defaults(
        func=_cmd_version
    )
    from paperwoob.cli_commands import register  # noqa: PLC0415 - lazy import

    register(commands)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    if arguments == ["healthcheck"]:
        # Fast path: probed every 30 s, must not import the whole application.
        return _cmd_healthcheck(argparse.Namespace())
    args = build_parser().parse_args(arguments)
    if args.func.__module__ in {
        "paperwoob.cli_commands",
        "paperwoob.cli_paperless",
        "paperwoob.cli_modules",
    }:
        return _run_admin(args)
    result: int = args.func(args)
    return result
