#!/bin/sh
set -eu

example_dir=$(dirname "$0")
CBOMKIT_TARGET=cressida exec "$example_dir/../upload-cbom.sh" "$example_dir"
