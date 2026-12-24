import logging
import os
import sys
import tempfile
from pathlib import Path

# Make the single-file module importable from the repository root
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

# intel_collector creates its requests-cache sqlite database in the current
# working directory at import time. Switch to a throwaway directory first so
# test artifacts never land in the repository, and so a developer's real .env
# (which would enable live sources) is never picked up by the suite.
os.chdir(tempfile.mkdtemp(prefix="intel_collector_tests_"))

import intel_collector  # noqa: E402

logging.getLogger("intel_collector").setLevel(logging.CRITICAL)