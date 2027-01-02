# The image of the short fuzz run of a pull request (the shared workflow zystem/ci fuzz-pr-libfuzzer.yml builds it and runs
# `python3 -I tools/fuzz.py ...` in it with the repository mounted at /src): clang 18 with libFuzzer, Python, git (tools/fuzz.py fetches the
# pinned sources with it before the fuzzing starts) and the pinned Nim compiler (the owner's mirror, by digest, as in tools/release/pins.json).
FROM ghcr.io/zystem/nim-upstream:2.4.4@sha256:b1a122dab489df93c0d16aaf3875933f756f8241e3e4932296d7727b26b0a127 AS nim

FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09
RUN ["apt-get", "update"]
RUN ["apt-get", "install", "-y", "--no-install-recommends", "ca-certificates", "clang", "libclang-rt-dev", "libc6-dev", "git", "python3"]
COPY --from=nim /opt/nim /opt/nim
ENV PATH=/opt/nim/bin:$PATH
