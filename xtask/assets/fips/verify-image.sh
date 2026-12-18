#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Praxis Contributors

# Podman fetches detached signatures separately from the pinned image.
# Repeat the entire verification when Red Hat's signature store returns
# a transient server error. Keep the verifier's arguments and exit status.
set -eu
for delay in 2 4 0; do
    if output=$("$@" 2>&1); then
        printf '%s\n' "$output"
        exit 0
    else
        status=$?
    fi
    printf '%s\n' "$output" >&2
    if [ "$delay" = 0 ] || ! printf '%s\n' "$output" | grep -Eq \
        'reading signature from https://access\.redhat\.com/webassets/docker/content/sigstore/[^[:space:]]+: status (500|502|503|504)([[:space:]]|$)'; then
        exit "$status"
    fi
    printf 'Retrying signature verification in %s seconds\n' "$delay" >&2
    sleep "$delay"
done
