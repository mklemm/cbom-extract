#!/bin/sh
set -eu

export CBOMKIT_BASE_URL=http://cbomkit.fornax.arpa
export CBOMKIT_AUTH_MODE=none
export CBOMKIT_ALLOW_INSECURE_HTTP=true
export CBOMKIT_CBOM_FILE=target/reports/cbom.json

exec mvn -f "$(dirname "$0")/pom.xml" cbom:upload
