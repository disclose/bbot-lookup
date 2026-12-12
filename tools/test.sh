#!/usr/bin/env bash
# Run the test suite in a Linux container (BBOT 3.x has no macOS build of its HTTP engine).
# Usage: tools/test.sh [pytest args]
set -euo pipefail
cd "$(dirname "$0")/.."
docker run --rm -v "$PWD":/src:ro -v bbot-lookup-venv:/venv -e HOME=/tmp/home python:3.12-slim bash -c '
  set -euo pipefail
  if [ ! -x /venv/bin/pytest ]; then
    python -m venv /venv
    /venv/bin/pip -q install --disable-pip-version-check "bbot==3.1.0" "pytest==9.2.0" "pytest-asyncio==1.5.0" "pytest-httpserver==1.2.1" "pytest-timeout==2.4.0" "werkzeug==3.1.9"
  fi
  rm -rf /work && cp -r /src /work && chmod -R go-w /work && cd /work
  /venv/bin/python -m pytest tests -p no:cacheprovider "$@"
' -- "$@"
