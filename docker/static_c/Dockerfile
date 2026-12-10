# Static C sandbox image (FIX_PLAN Phase 11.6): every static tool that reads C source.
#   cppcheck    (Ubuntu 24.04 package; reports CWE numbers itself)
#   Flawfinder  (PyPI wheel, pinned by version and SHA-256)
#   Semgrep     (PyPI, pinned by version; run on the rule files saved by run_static.py)
#   CodeQL      (CodeQL bundle: CLI plus the standard query packs, pinned by version and
#                SHA-256 for amd64 and arm64; C/C++ is analysed with --build-mode=none and the
#                cpp security-extended suite, offline: the sandbox has no network)
#
# scripts/sandbox.py runs it with --network none, --read-only, a tmpfs /work and
# --user 65534:65534, with config.STATIC_C_SANDBOX_LIMITS.
#
# The base image is pinned by digest (config.STATIC_C_BASE_IMAGE, a multi-arch index; tests
# check that the two agree) and recorded in the label org.vuln-study.base-image.
ARG UBUNTU_IMAGE=ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
FROM ${UBUNTU_IMAGE}
ARG UBUNTU_IMAGE
LABEL org.vuln-study.base-image="${UBUNTU_IMAGE}"

ARG CODEQL_VERSION=2.27.6
ARG CODEQL_SHA256_AMD64=89824352b54c92eaff54dfcd27cfada6cb579a4c09d6668eba01a32d5a63745d
ARG CODEQL_SHA256_ARM64=b582b902bf31528a2dcb35b6dbdad58287cefb0f02f33dcc0ccdfd1b3f80a581
ARG FLAWFINDER_VERSION=2.0.20
ARG FLAWFINDER_SHA256=4388670f27574cc42fed6bdb3c2dee42d1c383404240f3f56c8c079cc3fee321
ARG SEMGREP_VERSION=1.188.0
ARG TARGETARCH

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ca-certificates curl cppcheck python3 python3-venv tar gzip coreutils \
 && rm -rf /var/lib/apt/lists/*

RUN set -eu; \
    python3 -m venv /opt/venv; \
    echo "flawfinder==${FLAWFINDER_VERSION} --hash=sha256:${FLAWFINDER_SHA256}" >/root/req.txt; \
    /opt/venv/bin/pip install --no-cache-dir --no-deps --require-hashes -r /root/req.txt; \
    /opt/venv/bin/pip install --no-cache-dir "semgrep==${SEMGREP_VERSION}"; \
    /opt/venv/bin/pip freeze >/opt/static-c-pip-freeze.txt; \
    rm /root/req.txt

RUN set -eu; \
    case "${TARGETARCH:-$(dpkg --print-architecture)}" in \
      amd64) asset=codeql-bundle-linux64.tar.gz;     sum=${CODEQL_SHA256_AMD64} ;; \
      arm64) asset=codeql-bundle-linux-arm64.tar.gz; sum=${CODEQL_SHA256_ARM64} ;; \
      *) echo "unsupported architecture" >&2; exit 1 ;; \
    esac; \
    curl -fsSL -o /root/codeql.tar.gz \
      "https://github.com/github/codeql-action/releases/download/codeql-bundle-v${CODEQL_VERSION}/${asset}"; \
    echo "${sum}  /root/codeql.tar.gz" | sha256sum -c -; \
    tar -xzf /root/codeql.tar.gz -C /opt; \
    rm /root/codeql.tar.gz; \
    chmod -R a+rX /opt/codeql /opt/venv

ENV PATH=/opt/venv/bin:/opt/codeql:${PATH}

RUN cppcheck --version && flawfinder --version && semgrep --version \
 && test "$(codeql version --format=terse)" = "${CODEQL_VERSION}" \
 && codeql resolve languages | grep -q '^cpp' \
 && codeql resolve queries codeql/cpp-queries:codeql-suites/cpp-security-extended.qls | grep -q '\.ql$'

# Phase 13 C: Ubuntu dev packages of ordinary user-space libraries that 5 or more corpus C files
# include, whose headers are found without extra -I flags (config.C_DEV_PACKAGES; tests check
# that the lists agree). They help compiling only: the build ladder links with config.C_LINK_LIBS.
# The list is in the label org.vuln-study.dev-packages and the installed versions in
# /opt/vuln-study-dev-packages.txt; the run manifests record both.
ARG DEV_PACKAGES="libx11-dev libsdl2-dev libsdl1.2-dev libreadline-dev libgl-dev libglu1-mesa-dev freeglut3-dev libprotobuf-c-dev libcriterion-dev"
LABEL org.vuln-study.dev-packages="${DEV_PACKAGES}"
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ${DEV_PACKAGES} \
 && dpkg-query -W -f='${Package}=${Version}\n' ${DEV_PACKAGES} >/opt/vuln-study-dev-packages.txt \
 && rm -rf /var/lib/apt/lists/*
