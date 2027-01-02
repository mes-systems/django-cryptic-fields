#!/usr/bin/env bash
# The gated publisher and non-networking transport witness share this file list.
set -euo pipefail

mode=$1
directory=$2
wheel=$3
sdist=$4
test -z "${UV_PUBLISH_TOKEN:-}${UV_PUBLISH_USERNAME:-}${UV_PUBLISH_PASSWORD:-}"
case "$mode" in
    dry-run)
        options=(-v --dry-run --trusted-publishing never --publish-url http://127.0.0.1:9/legacy/)
        ;;
    publish)
        test "$GITHUB_EVENT_NAME" = workflow_dispatch
        test "$PUBLISH_INTENT" = true
        case "$DCF_RELEASE_TARGET" in
            pypi)
                test "$RELEASE_ENABLED" = true
                options=(--trusted-publishing always --publish-url https://upload.pypi.org/legacy/)
                ;;
            testpypi)
                test "$TEST_RELEASE_ENABLED" = true
                options=(--trusted-publishing always --publish-url https://test.pypi.org/legacy/)
                ;;
            *) echo 'Unapproved publication target' >&2; exit 1 ;;
        esac
        ;;
    *)
        echo 'Invalid publication mode' >&2
        exit 1
        ;;
esac
files=(
    "$directory/$wheel" "$directory/$wheel.slsa.attestation" "$directory/$wheel.publish.attestation"
    "$directory/$sdist" "$directory/$sdist.slsa.attestation" "$directory/$sdist.publish.attestation"
)
for file in "${files[@]}"; do
    test -f "$file" && test ! -L "$file"
done
uv --no-config publish "${options[@]}" --attestations never --keyring-provider disabled "${files[@]}"
