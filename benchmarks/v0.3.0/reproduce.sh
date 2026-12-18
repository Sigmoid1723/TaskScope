#!/usr/bin/env bash
set -euo pipefail
PYTHONPATH=src python3 -m taskscope bench --suite all --seed 42 --fuzz-cases 400 --multiturn --scale-profile --format markdown
