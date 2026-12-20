# nim-hsm built from the pinned sources and put on a distroless base with the OpenSC PKCS#11 module (a SmartCard-HSM through the host's pcscd).
#   docker build --build-arg VERSION=0.1.0 --build-arg COMMIT=$(git rev-parse HEAD) -t nimhsm .
#   docker build --target binary --output type=local,dest=dist ...     the same program as a file (for the archive and the packages)
# The image and the archive hold the same file: the archive is made from the output of the stage `binary`, which is the stage the image copies.
# Every step is one program with its arguments; the logic is in tools/release/release.py (Python), not in shell. Base images are pinned by digest.
# The program is dynamic (the PKCS#11 module is loaded with dlopen, which a static program cannot do); the program needs glibc 2.34 or newer (it is built on Debian 12, which has 2.36).
# the compiler from the owner's mirror of the official Nim image, by digest (the same reference is in tools/release/pins.json)
FROM ghcr.io/zystem/nim-upstream:2.4.0@sha256:90010b41fe07ef09c9f489062cf04e5b7cbbeeafb03d90058588deab46f2798c AS nim

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS build
ARG VERSION=dev
ARG COMMIT=unknown
ENV VERSION=${VERSION} COMMIT=${COMMIT}
RUN ["apt-get", "update"]
RUN ["apt-get", "install", "-y", "--no-install-recommends", "ca-certificates", "git", "gcc", "libc6-dev", "python3"]
WORKDIR /src
COPY tools/release/release.py tools/release/pins.json tools/release/
COPY --from=nim /opt/nim /opt/nim
RUN ["python3", "tools/release/release.py", "deps", "/opt/deps"]
COPY config.nims nim_hsm.nimble ./
COPY src src
RUN ["python3", "tools/release/release.py", "build", "--out", "/out/nimhsm", "--deps", "/opt/deps", "--nim", "/opt/nim", "--cache", "/tmp/nimcache"]

# the module of OpenSC and what it needs, with the same paths, into /rootfs; the core of glibc comes from the final image
FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS libs
RUN ["apt-get", "update"]
RUN ["apt-get", "install", "-y", "--no-install-recommends", "opensc-pkcs11", "libpcsclite1", "libssl3", "python3"]
COPY tools/release/release.py tools/release/pins.json /r/tools/release/
RUN ["python3", "/r/tools/release/release.py", "rootfs", "--out", "/rootfs"]

FROM scratch AS binary
COPY --from=build /out/nimhsm /nimhsm

FROM gcr.io/distroless/base-debian12@sha256:fabbf1c0c357a3d42550111351daed089b20a2c954df13ee2fcff60602515e84
COPY --from=libs /rootfs/ /
COPY --from=binary /nimhsm /usr/local/bin/nimhsm
COPY LICENSE /usr/share/doc/nimhsm/LICENSE
LABEL org.opencontainers.image.source="https://github.com/zystem/nim-hsm" \
      org.opencontainers.image.description="nim-hsm: a policy-checked network door in front of a key token (hsmgate written in Nim)" \
      org.opencontainers.image.licenses="MIT"
USER 10001:10001
EXPOSE 8443
# a TCP connect to the listener: it never touches the token (a locked token is a state of the service, not a failure of the container)
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s CMD ["/usr/local/bin/nimhsm", "ping", "-addr", "127.0.0.1:8443"]
ENTRYPOINT ["/usr/local/bin/nimhsm"]
CMD ["serve", "-config", "/etc/nimhsm/nimhsm.yaml"]
