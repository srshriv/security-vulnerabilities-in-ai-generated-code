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
# Not yet built or tested on the Linux machine: check that the AFL++ tag exists on
# Docker Hub (https://hub.docker.com/r/aflplusplus/aflplusplus/tags) before the first build.
ARG AFLPP_IMAGE=aflplusplus/aflplusplus:v4.21c
FROM ${AFLPP_IMAGE}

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
