import os
import subprocess
import sys
import threading

import pytest
from fake_api import TOKEN, FakeApi
from schema_check import check_request, check_response


@pytest.fixture
def api():
    """The fake API. Every call to it must agree with Cloudflare's official schema."""
    server = FakeApi()
    server.checks = check_request, check_response
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}).start()
    yield server
    server.shutdown()
    server.server_close()
    assert server.problems == []


@pytest.fixture
def env(api):
    # Without proxy settings from the machine, which would also apply to localhost.
    clean = {k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy")}
    return {**clean, "CLOUDFLARE_API_TOKEN": TOKEN, "CFT_API_URL": api.url}


@pytest.fixture
def cft(env):
    """Run the real command in its own process. No output may ever contain the token."""

    def run(*args, **extra_env):
        result = subprocess.run(
            [sys.executable, "-m", "cft", *map(str, args)],
            capture_output=True,
            text=True,
            timeout=60,
            env={**env, **extra_env},
        )
        assert TOKEN not in result.stdout + result.stderr
        assert "Traceback" not in result.stderr
        return result

    return run
