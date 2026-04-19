import sys
from pathlib import Path

import pytest

# Add repository-root/src to sys.path so tests can import vulvul_gh_trivy_scanner.* modules.
ROOT = Path(__file__).resolve().parents[2]
SRC_DIR = ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))


@pytest.fixture(autouse=True)
def _stub_trivy_db_warmup(monkeypatch):
    import vulvul_gh_trivy_scanner.get_vuls as get_vuls_module

    if hasattr(get_vuls_module, "warmup_trivy_vuln_db"):
        monkeypatch.setattr(get_vuls_module, "warmup_trivy_vuln_db", lambda timeout_sec=300: None)
