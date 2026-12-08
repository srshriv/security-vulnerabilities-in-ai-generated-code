# Sandbox image for the formal pillar (config.FORMAL_SANDBOX_IMAGE):
#   cbmc (+ gcc as its preprocessor), gcc with ASan/UBSan (replay_cbmc.py),
#   clang + KLEE with the POSIX runtime and uclibc (klee_runner.py, function listing).
#
#   docker build -t vuln-study-formal:latest docker/formal
#
# scripts/sandbox.py runs it with --network none, --read-only, a tmpfs /work and
# --user 65534:65534. The KLEE base image keeps its LLVM build under /tmp, so the
# sandbox leaves /tmp read-only and sets TMPDIR=/work/tmp.
#
# Not yet built or tested on the Linux machine: check the CBMC .deb name against
# https://github.com/diffblue/cbmc/releases before the first build.
ARG KLEE_IMAGE=klee/klee:3.1
FROM ${KLEE_IMAGE}

ARG CBMC_VERSION=5.95.1
ARG CBMC_DEB=ubuntu-22.04-cbmc-${CBMC_VERSION}-Linux.deb

USER root
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ca-certificates curl gcc libc6-dev coreutils tar \
 && curl -fsSL -o /root/cbmc.deb \
      "https://github.com/diffblue/cbmc/releases/download/cbmc-${CBMC_VERSION}/${CBMC_DEB}" \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y /root/cbmc.deb \
 && rm /root/cbmc.deb \
 && rm -rf /var/lib/apt/lists/*

# The sandbox user (nobody) must be able to read and run KLEE, LLVM and uclibc.
RUN chmod -R a+rX /home/klee /tmp

# The build fails if a tool is missing from PATH.
RUN cbmc --version && klee --version && clang --version && gcc --version

USER 65534:65534
WORKDIR /work
