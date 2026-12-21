#!/bin/sh
set -eu
cd "$(dirname "$0")"
python -m unittest discover -v
cfn-lint network.json
python guard.py network.json
bandit -q lab.py guard.py
