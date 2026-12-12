# Reuse BBOT's own test fixtures, and make BBOT aware of this repo's module folder.
from pathlib import Path

from bbot.test.conftest import *  # noqa: F401,F403
from bbot.test.bbot_fixtures import *  # noqa: F401,F403
from bbot.core.modules import MODULE_LOADER

MODULE_DIR = Path(__file__).resolve().parent.parent / "disclose_modules"
MODULE_LOADER.add_module_dir(MODULE_DIR)
