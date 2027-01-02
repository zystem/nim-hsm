# The image of the short fuzz run of a pull request (the shared workflow zystem/ci fuzz-pr-libfuzzer.yml builds it and runs
# `python3 -I tools/fuzz.py ...` in it with the repository mounted at /src): clang 18 with libFuzzer, Python, git (tools/fuzz.py fetches the
# pinned sources with it before the fuzzing starts) and the pinned Nim compiler (the owner's mirror, by digest, as in tools/release/pins.json).
FROM ghcr.io/zystem/nim-upstream:2.4.0@sha256:90010b41fe07ef09c9f489062cf04e5b7cbbeeafb03d90058588deab46f2798c AS nim

FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
RUN ["apt-get", "update"]
RUN ["apt-get", "install", "-y", "--no-install-recommends", "ca-certificates", "clang", "libclang-rt-dev", "libc6-dev", "git", "python3"]
COPY --from=nim /opt/nim /opt/nim
ENV PATH=/opt/nim/bin:$PATH
