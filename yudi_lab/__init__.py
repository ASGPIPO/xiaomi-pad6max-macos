"""yudi-port-lab verification, post-BL-unlock gating, and board-readiness tools.

Stdlib-only (Python 3.9+). Never touches hardware directly and never
fabricates device measurements or bypasses signature enforcement.
"""
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
CONFIGS_DIR = REPO_ROOT / "configs"
DEFAULT_FORBIDDEN_TABLE = CONFIGS_DIR / "sm8475_yudi_forbidden.json"
DEFAULT_UFS_TEMPLATE = CONFIGS_DIR / "yudi_ufs_partition_template.json"
