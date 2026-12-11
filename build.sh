#!/bin/bash
# build.sh — build MacSecMenuBar from source and install to /Applications.
# Needs the Xcode command line tools (xcode-select --install).
set -euo pipefail
cd "$(dirname "$0")"
./bundle.sh
ditto -c -k --keepParent dist/MacSecMenuBar.app dist/MacSecMenuBar.zip
shasum -a 256 dist/MacSecMenuBar.zip > dist/MacSecMenuBar.zip.sha256
./install.sh --zip dist/MacSecMenuBar.zip --sha256 dist/MacSecMenuBar.zip.sha256
