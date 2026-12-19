#!/bin/bash
# Shared engine selection for every hosted integration suite. Missing KVM is
# a failure here; Bazel tags select tests requiring that capability.
if [ -z "${RETROOS_TEST_ARTIFACTS:-}" ]; then
    echo "FAIL: run through Bazel (bazelisk test //tests:<target>), which builds every input" >&2
    exit 1
fi
case "${ENGINE:-tcg}" in
    tcg) HOST_TARGET=retroos-host ;;
    kvm)
        if ! { : <> /dev/kvm; } 2>/dev/null; then
            echo "FAIL: ENGINE=kvm requires access to /dev/kvm" >&2
            exit 1
        fi
        HOST_TARGET=retroos-host-kvm
        ;;
    *) echo "Unknown ENGINE: $ENGINE (expected tcg or kvm)" >&2; exit 1 ;;
esac
HOST_BIN="bazel-bin/kernel/$HOST_TARGET"
export RETRO_HOST_BIN="$HOST_BIN"
