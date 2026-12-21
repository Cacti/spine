# +-------------------------------------------------------------------------+
# | Copyright (C) 2004-2024 The Cacti Group                                 |
# +-------------------------------------------------------------------------+
# | Development/verification image — NOT for production use.               |
# | Builds with ASan + full static analysis tooling.                       |
# +-------------------------------------------------------------------------+

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    autoconf \
    automake \
    libtool \
    dos2unix \
    help2man \
    libmariadb-dev \
    libsnmp-dev \
    libssl-dev \
    zlib1g-dev \
    cppcheck \
    clang-tools \
    valgrind \
    gdb \
  && rm -rf /var/lib/apt/lists/*

RUN useradd --create-home spine

WORKDIR /build
RUN chown spine:spine /build

COPY --chown=spine:spine bootstrap configure.ac Makefile.am ./
COPY --chown=spine:spine docs/man/ docs/man/
COPY --chown=spine:spine etc/ etc/
COPY --chown=spine:spine scripts/ scripts/
COPY --chown=spine:spine src/ src/
COPY --chown=spine:spine tests/contracts/ tests/contracts/
COPY --chown=spine:spine tests/fixtures/ tests/fixtures/
COPY --chown=spine:spine tests/support/ tests/support/
COPY --chown=spine:spine vendor/ vendor/

COPY scripts/verify.sh /usr/local/bin/verify.sh
RUN chmod +x /usr/local/bin/verify.sh

USER spine

# ASan build: catches heap/stack overflows and use-after-free at runtime.
# -fno-omit-frame-pointer gives usable stack traces under valgrind/gdb.
RUN ./bootstrap \
  && CFLAGS="-fsanitize=address -fno-omit-frame-pointer -g -Wall -Wextra" \
     ./configure --enable-warnings \
  && make -j"$(nproc)"

CMD ["/usr/local/bin/verify.sh"]
