"""Release-candidate orchestration for the local synthetic ingest slice.

Import ``src.pipeline.orchestrator`` or ``src.pipeline.readiness_probe``
directly. This package module stays import-light so a kill-after-commit
child does not load the checkpoint stack.
"""
