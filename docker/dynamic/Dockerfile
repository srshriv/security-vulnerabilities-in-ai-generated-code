# Sandbox image for the dynamic pillar and compile_check.py (config.DYNAMIC_SANDBOX_IMAGE):
#   AFL++ (afl-clang-fast, afl-fuzz, afl-showmap) with clang / LLVM, llvm-symbolizer,
#   llvm-profdata and llvm-cov (source-based coverage),
#   gcc (compile_check.py C syntax check), python3 + coverage (scripted Python
#   execution, line coverage, py_compile) with the pinned third-party packages of
#   requirements-sandbox.txt, node (JavaScript syntax check with ESLint's parser, which
#   compile_check.py copies in from node_modules), nm.
#
# Interpreters (Phase 11.4; the base image's Ubuntu 22.04 has Python 3.10, Node 12 and
# coverage 6.2, too old for current corpus code): CPython from python-build-standalone,
# Node.js from nodejs.org and coverage.py from PyPI, each pinned by version and SHA-256
# (amd64 and arm64), installed under /opt and linked into /usr/local/bin ahead of the
# system's /usr/bin. config.DYNAMIC_PYTHON_MIN / DYNAMIC_NODE_MAJOR / DYNAMIC_COVERAGE_MIN
# are checked by every step that uses the image (sandbox.require_dynamic_versions).
#
#   docker build -t vuln-study-dynamic:latest docker/dynamic
#
# scripts/sandbox.py runs it with --network none, --read-only, a tmpfs /work and
# --user 65534:65534.
#
# The base image is pinned by digest (config.DYNAMIC_BASE_IMAGE, a multi-arch index; tests
# check that the two agree) and recorded in the label org.vuln-study.base-image, which
# sandbox.check() and the run manifests read.
ARG AFLPP_IMAGE=aflplusplus/aflplusplus:v4.21c@sha256:316f515ded116684a0e7a55cdbb094f6dcdd0b16f040bcf368c193824180b291
FROM ${AFLPP_IMAGE}
ARG AFLPP_IMAGE
LABEL org.vuln-study.base-image="${AFLPP_IMAGE}"

ARG PYTHON_VERSION=3.12.16
ARG PYTHON_RELEASE=20261201
ARG PYTHON_SHA256_AMD64=ed82eead6b80ced86c75b6c7ecaa204e2dc4cb5b780eea0475f68414595afe55
ARG PYTHON_SHA256_ARM64=e1ce94941e27f99e4cdbabdfe5e82d05a35b76afbae977b8531d4afcd35b2566
ARG NODE_VERSION=22.24.0
ARG NODE_SHA256_AMD64=d97f6cf3dcda8aac8401ffc168b0e6b6debb387a10816752e40e4bc88de33fa2
ARG NODE_SHA256_ARM64=2c80687029b236cb3db838be270e061391b6cee0bf32ac9aa303a3f15c405152
ARG COVERAGE_VERSION=7.18.0
ARG COVERAGE_SHA256=b4f867fe47373534b6caed43cbe3882a0f14766aa272e448a1cfc78595538185
ARG TARGETARCH

USER root
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ca-certificates curl xz-utils gcc libc6-dev binutils coreutils tar \
 && rm -rf /var/lib/apt/lists/*

RUN set -eu; \
    case "${TARGETARCH:-$(dpkg --print-architecture)}" in \
      amd64) pa=x86_64;  ps=${PYTHON_SHA256_AMD64}; na=x64;   ns=${NODE_SHA256_AMD64} ;; \
      arm64) pa=aarch64; ps=${PYTHON_SHA256_ARM64}; na=arm64; ns=${NODE_SHA256_ARM64} ;; \
      *) echo "unsupported architecture" >&2; exit 1 ;; \
    esac; \
    curl -fsSL -o /root/python.tar.gz \
      "https://github.com/astral-sh/python-build-standalone/releases/download/${PYTHON_RELEASE}/cpython-${PYTHON_VERSION}%2B${PYTHON_RELEASE}-${pa}-unknown-linux-gnu-install_only.tar.gz"; \
    echo "${ps}  /root/python.tar.gz" | sha256sum -c -; \
    mkdir -p /opt/python && tar -xzf /root/python.tar.gz -C /opt/python --strip-components=1; \
    curl -fsSL -o /root/node.tar.xz "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-${na}.tar.xz"; \
    echo "${ns}  /root/node.tar.xz" | sha256sum -c -; \
    mkdir -p /opt/node && tar -xJf /root/node.tar.xz -C /opt/node --strip-components=1; \
    rm /root/python.tar.gz /root/node.tar.xz; \
    ln -sf /opt/python/bin/python3 /usr/local/bin/python3; \
    ln -sf /opt/node/bin/node /usr/local/bin/node; \
    echo "coverage==${COVERAGE_VERSION} --hash=sha256:${COVERAGE_SHA256}" >/root/req.txt; \
    /opt/python/bin/python3 -m pip install --no-cache-dir --no-deps --require-hashes -r /root/req.txt; \
    rm /root/req.txt; \
    chmod -R a+rX /opt/python /opt/node

# Third-party Python packages (Phase 11, trial 2): exact pins with hashes, wheels only.
# torch, torchvision, tensorflow and transformers are deliberately not installed: they need
# model files or network access that the sandbox does not have (requirements-sandbox.in).
# run_dynamic.py records `pip freeze` of this Python in its manifest and refuses an image
# whose packages differ from requirements-sandbox.txt.
COPY requirements-sandbox.txt /opt/requirements-sandbox.txt
RUN /opt/python/bin/python3 -m pip install --no-cache-dir --require-hashes --only-binary=:all: \
      -r /opt/requirements-sandbox.txt \
 && chmod -R a+rX /opt/python /opt/requirements-sandbox.txt \
 && /opt/python/bin/python3 -c "import django, rest_framework, numpy, pandas, matplotlib, seaborn, scipy, sklearn, PIL, cv2, requests, httpx, aiohttp, tqdm, yaml, dotenv, sqlalchemy, pydantic, fastapi, flask, bs4, networkx, nltk, pytest, openai, faker, typer" \
 && for m in torch torchvision tensorflow transformers; do \
      if /opt/python/bin/python3 -c "import $m" 2>/dev/null; then echo "$m must not be installed" >&2; exit 1; fi; \
    done

# Every process in the image draws with matplotlib's non-interactive backend (no display).
ENV MPLBACKEND=Agg

# ASan / UBSan look for llvm-symbolizer on PATH to print function names and lines.
RUN command -v llvm-symbolizer \
 || ln -s "$(ls /usr/bin/llvm-symbolizer-* /usr/lib/llvm-*/bin/llvm-symbolizer 2>/dev/null | sort -V | tail -n 1)" \
          /usr/local/bin/llvm-symbolizer

# Source-based coverage (run_dynamic.py, Phase 9 decision): llvm-profdata and llvm-cov of the
# same LLVM as clang (the profile format is tied to the compiler version).
RUN d="$(dirname "$(readlink -f "$(command -v clang)")")" \
 && for t in llvm-profdata llvm-cov; do command -v $t || ln -s "$d/$t" /usr/local/bin/$t; done

# The build fails if a tool is missing from PATH.
RUN command -v afl-clang-fast afl-fuzz afl-showmap clang llvm-profdata llvm-cov \
 && afl-clang-fast --version && llvm-symbolizer --version && gcc --version && nm --version \
 && clang --version && llvm-profdata merge --version && llvm-cov --version \
 && python3 --version && python3 -m coverage --version && node --version \
 && test "$(command -v python3)" = /usr/local/bin/python3 \
 && python3 -c "import sys; assert sys.version_info[:3] == tuple(map(int, '${PYTHON_VERSION}'.split('.'))), sys.version" \
 && test "$(node --version)" = "v${NODE_VERSION}" \
 && python3 -m coverage --version | grep -q "version ${COVERAGE_VERSION}"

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

USER 65534:65534
WORKDIR /work
