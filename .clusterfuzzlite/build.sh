#!/bin/sh
# ClusterFuzzLite demands a build.sh; the work is done by tools/fuzz.py (CC, CFLAGS, LIB_FUZZING_ENGINE and OUT come from the builder).
set -eu
cd "${SRC:?SRC is not set}/nim-hsm"
exec python3 -I tools/fuzz.py cflite
