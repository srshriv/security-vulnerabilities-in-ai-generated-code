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
# The base image is pinned by digest (config.FORMAL_BASE_IMAGE; tests check that the two
# agree) and recorded in the label org.vuln-study.base-image, which sandbox.check() and the
# run manifests read.
ARG KLEE_IMAGE=klee/klee:3.1@sha256:05e56e17d88ed02f2872ec2ec78e7c4282d0328dc203d0a5f05cc1d458688d8f
FROM ${KLEE_IMAGE}
ARG KLEE_IMAGE
LABEL org.vuln-study.base-image="${KLEE_IMAGE}"

ARG CBMC_VERSION=5.95.1
ARG CBMC_DEB=ubuntu-22.04-cbmc-${CBMC_VERSION}-Linux.deb

USER root
# The base image lists the apt source apt.kitware.com, whose signing key it lacks
# (NO_PUBKEY 65ADECD7A7039392): "apt-get update" exits 100. Nothing here needs it.
RUN rm -f /etc/apt/sources.list.d/*kitware* && sed -i "/kitware/d" /etc/apt/sources.list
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
