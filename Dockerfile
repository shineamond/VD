# syntax=docker/dockerfile:1
FROM public.ecr.aws/amazonlinux/amazonlinux@sha256:6d8e068b91f351df5bf6acd4bd261316e42747ad4bae76689ff6f4939e2180a2

SHELL ["/bin/bash", "-o", "pipefail", "-c"]

ARG JOERN_VERSION=4.0.579
ARG JOERN_SHA256=42ef562ebf6dbd49c1dd17bc49c3657782171fb04543534d34c6599b3d19b7c1
ARG CORRETTO_VERSION=21.0.12+8-1.amzn2023.1
ARG PYTHON_VERSION=3.12.11-2.amzn2023.0.2
ARG SOURCE_GIT_COMMIT=unknown
ARG BUILD_DATE=unknown

LABEL org.opencontainers.image.title="VD Joern toolchain" \
      org.opencontainers.image.description="Qualified Joern environment for statement-graph dataset processing" \
      org.opencontainers.image.revision="${SOURCE_GIT_COMMIT}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.version="joern-${JOERN_VERSION}"

RUN dnf install -y \
      bash \
      curl-minimal \
      diffutils \
      findutils \
      gawk \
      git \
      grep \
      "java-21-amazon-corretto-devel-${CORRETTO_VERSION}" \
      make \
      "python3.12-${PYTHON_VERSION}" \
      sed \
      unzip \
    && dnf clean all \
    && rm -rf /var/cache/dnf

RUN ln -sf /usr/bin/python3.12 /usr/local/bin/python3 \
    && python3 --version \
    && test "$(python3 -c 'import platform; print(platform.python_version())')" = "3.12.11"

ENV JAVA_HOME=/usr/lib/jvm/java-21-amazon-corretto.x86_64
ENV PATH="${JAVA_HOME}/bin:${PATH}"
ENV JOERN_HOME=/workspace/.toolchain/joern/v${JOERN_VERSION}/joern-cli
ENV JOERN_PARSE_JVM_ARGS=-J-Xmx12G
ENV JOERN_SCRIPT_JVM_ARGS=-J-Xmx12G
ENV PATH="${JOERN_HOME}:${PATH}"

WORKDIR /workspace
COPY . /workspace

RUN chmod +x \
      scripts/setup_toolchain.sh \
      tests/joern/scripts/*.sh \
      tests/statement_extractor/scripts/*.sh

RUN INSTALL_JAVA=0 \
    WRITE_CONFIG=0 \
    WRITE_INSTALL_MANIFEST=0 \
    RUN_TESTS=0 \
    JOERN_VERSION="${JOERN_VERSION}" \
    JOERN_SHA256="${JOERN_SHA256}" \
    INSTALL_ROOT=/workspace/.toolchain/joern \
    CACHE_DIR=/tmp/joern-cache \
    bash ./scripts/setup_toolchain.sh \
    && rm -rf /tmp/joern-cache

RUN test -x "${JOERN_HOME}/joern" \
    && test -x "${JOERN_HOME}/joern-parse" \
    && java -version \
    && javac -version

CMD ["/bin/bash"]
