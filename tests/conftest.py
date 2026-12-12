import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import pytest

from fake_servers import ScriptedServer


@pytest.fixture
def start_server():
    servers = []

    def _start(handler):
        s = ScriptedServer(handler)
        servers.append(s)
        return s

    yield _start
    for s in servers:
        s.stop()
