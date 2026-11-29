"""ExtSentinel risk engine.

Builds on the analysis backend (`extsentinel`) without modifying it:
scores reports, extracts network endpoints, checks them against threat
intelligence and compares extension versions.
"""

# Bump whenever the output for the same input can change (endpoints, intel, review, scoring):
# saved scored reports from another version are recomputed instead of reused.
__version__ = "0.3.8"
