# Single stage: the .gcda files land beside the objects, so /src must survive
# into the running container.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN apt-get update && apt-get install -y --no-install-recommends \
        gcc make autoconf automake libtool pkg-config \
        libmariadb-dev libsnmp-dev libssl-dev gcovr \
    && rm -rf /var/lib/apt/lists/*
RUN useradd --create-home spine
WORKDIR /src
RUN chown spine:spine /src
COPY --chown=spine:spine configure.ac Makefile.am ./
COPY --chown=spine:spine src/ src/
COPY --chown=spine:spine vendor/ vendor/
# The instrumented binary writes its .gcda files under /src at run time.
USER spine
RUN autoreconf -fi \
    && ./configure CFLAGS="-fprofile-arcs -ftest-coverage -O0 -g" LDFLAGS="-fprofile-arcs" \
    && make -j"$(nproc)" spine
ENTRYPOINT ["/src/spine"]
