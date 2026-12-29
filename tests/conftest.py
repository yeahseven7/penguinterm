import os
import sys
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


@pytest.fixture()
def anyio_backend():
    return "asyncio"


@pytest.fixture(autouse=True)
def _reset_login_limiters():
    """Login limiters are process-global; keep tests from sharing budgets."""
    module = sys.modules.get("backend.main")
    if module is not None:
        module._ip_login_limiter.clear()
        module._account_login_limiter.clear()
    yield
    module = sys.modules.get("backend.main")
    if module is not None:
        module._ip_login_limiter.clear()
        module._account_login_limiter.clear()
