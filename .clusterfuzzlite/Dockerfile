# The builder of ClusterFuzzLite (https://google.github.io/clusterfuzzlite/): clang and libFuzzer are in the base image.
# The Nim compiler is the pinned image (the owner's mirror, by digest, as in tools/release/pins.json); the dependencies are the pinned ones, fetched by the same program as the release build.
FROM ghcr.io/zystem/nim-upstream:2.4.0@sha256:90010b41fe07ef09c9f489062cf04e5b7cbbeeafb03d90058588deab46f2798c AS nim

FROM gcr.io/oss-fuzz-base/base-builder@sha256:5c9ca0aedf9137c79c36219a47904393c3a0dcfd9ac3ae0d6cefd47a69ce482b
COPY tools/release/release.py tools/release/pins.json /pins/tools/release/
COPY --from=nim /opt/nim /opt/nim
RUN ["python3", "/pins/tools/release/release.py", "deps", "/opt/deps"]
ENV NIM_BIN=/opt/nim/bin/nim NIMHSM_DEPS=/opt/deps
COPY . $SRC/nim-hsm
COPY .clusterfuzzlite/build.sh $SRC/
WORKDIR $SRC/nim-hsm
