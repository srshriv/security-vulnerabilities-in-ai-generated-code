# Sandbox image for the dynamic pillar and compile_check.py (config.DYNAMIC_SANDBOX_IMAGE):
#   AFL++ (afl-clang-fast, afl-fuzz, afl-showmap) with clang / LLVM and llvm-symbolizer,
#   gcc (compile_check.py C syntax check), python3 + coverage (scripted Python
#   execution, line coverage, py_compile), node (JavaScript syntax check), nm.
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

USER root
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      python3 python3-coverage nodejs gcc libc6-dev binutils coreutils tar \
 && rm -rf /var/lib/apt/lists/*

# ASan / UBSan look for llvm-symbolizer on PATH to print function names and lines.
RUN command -v llvm-symbolizer \
 || ln -s "$(ls /usr/bin/llvm-symbolizer-* /usr/lib/llvm-*/bin/llvm-symbolizer 2>/dev/null | sort -V | tail -n 1)" \
          /usr/local/bin/llvm-symbolizer

# The build fails if a tool is missing from PATH.
RUN command -v afl-clang-fast afl-fuzz afl-showmap \
 && afl-clang-fast --version && llvm-symbolizer --version && gcc --version && nm --version \
 && python3 --version && python3 -m coverage --version && node --version

USER 65534:65534
WORKDIR /work
