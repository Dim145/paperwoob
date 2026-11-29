"""Entry point for ``python -m paperwoob``.

Every command first marks the process non-dumpable, before anything else is
imported: commands started with ``docker exec`` (including the HEALTHCHECK)
inherit the container environment, master key included, and must not expose
it through ``/proc/<pid>/environ`` to other processes of the same user (ES-13).
``serve`` re-applies the full hardening and fails closed if it does not hold.
"""

from paperwoob.hardening import make_non_dumpable_best_effort

make_non_dumpable_best_effort()

from paperwoob.cli import main  # noqa: E402 - must run after the call above

raise SystemExit(main())
