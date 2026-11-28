"""Test isolation: riskintel tests never use real API keys, the network or the scheduler.

Set before riskintel is imported, so the values in backend/.env do not apply
(load_dotenv never overrides variables that are already set).
"""

import os

os.environ["RISKINTEL_OFFLINE"] = "1"
os.environ["RISKINTEL_SCHEDULER"] = "0"
os.environ["RISKINTEL_SAFE_BROWSING_KEY"] = ""
os.environ["RISKINTEL_VIRUSTOTAL_KEY"] = ""
