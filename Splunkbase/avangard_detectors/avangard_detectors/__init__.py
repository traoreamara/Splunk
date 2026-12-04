# -*- coding: utf-8 -*-
"""avangard_detectors - shared detection library for AI Privacy Gateway for Splunk and
Secrets Posture & Audit for Splunk. Pure Python (3.9+), no dependency.

    from avangard_detectors import Scanner
    for f in Scanner(edition="community").scan(text):
        print(f.type, f.label, f.qualifier, f.start, f.end)

Copyright 2026 Amara Traore - Apache-2.0
"""
from .detectors import Finding, Scanner, load_catalog  # noqa: F401
from . import validators  # noqa: F401

__version__ = "0.1.0"
