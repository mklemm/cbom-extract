#!/bin/sh
set -eu

if [ "$#" -ne 1 ] || [ ! -f "$1/pom.xml" ]; then
    printf '%s\n' 'Usage: examples/upload-cbom.sh <Maven example directory>' >&2
    exit 2
fi

case "${CBOMKIT_TARGET-cressida}" in
    cressida)
        export CBOMKIT_BASE_URL=http://cbomkit.fornax.arpa
        export CBOMKIT_AUTH_MODE=none
        export CBOMKIT_ALLOW_INSECURE_HTTP=true
        ;;
    vps)
        : "${CBOMKIT_BASIC_USERNAME:?Set CBOMKIT_BASIC_USERNAME for VPS uploads}"
        : "${CBOMKIT_BASIC_PASSWORD:?Set CBOMKIT_BASIC_PASSWORD for VPS uploads}"
        export CBOMKIT_BASE_URL=https://cbomkit.codesup.net
        export CBOMKIT_AUTH_MODE=basic
        export CBOMKIT_ALLOW_INSECURE_HTTP=false
        ;;
    *)
        printf '%s\n' 'CBOMKIT_TARGET must be cressida or vps' >&2
        exit 2
        ;;
esac

export CBOMKIT_CBOM_FILE=target/reports/cbom.json
exec mvn -f "$1/pom.xml" cbom:upload
