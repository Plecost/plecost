"""Docker context for tests that start containers: lighter locally, overridable in CI."""

import os

DOCKER_CONTEXT = os.environ.get("PLECOST_TEST_DOCKER_CONTEXT", "lighter")
