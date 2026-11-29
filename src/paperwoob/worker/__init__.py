"""Worker processes: the only place where woob module code runs (ES-10).

Keep this package's ``__init__`` free of imports: ``python -m
paperwoob.worker`` must confine itself before importing anything heavy.
"""
