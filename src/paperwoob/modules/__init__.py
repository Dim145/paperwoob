"""woob module management in the main process (J4: WM-10 to WM-34).

Nothing in this package imports or runs module code: repositories are read
with httpx, signatures are checked with ``gpgv`` and everything that needs a
module (parameters, loading) happens in workers.
"""
