# DRAFT (quality-release part, added in review 2026-11-20): SQLite 3.37.2 floor image.
# Ubuntu 22.04 ships libsqlite3 3.37.2 (JSON1 compiled in). CPython 3.12 is built from the python.org
# source tarball, verified by sha256, and links that system library dynamically. uv-managed Pythons
# bundle their own newer SQLite and cannot be used for this job; deadsnakes is avoided (third-party PPA).
# Built once per Dockerfile change; tests then run with `docker run --network none`, which is the network
# fence here (unshare is blocked by Docker's default seccomp profile inside containers).
FROM ubuntu:22.04@sha256:PIN_DIGEST
ARG PY_VERSION=3.12.PIN
ARG PY_SHA256=PIN_SHA256
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ca-certificates curl build-essential libsqlite3-dev libssl-dev zlib1g-dev libbz2-dev \
      libffi-dev liblzma-dev libreadline-dev uuid-dev make \
 && rm -rf /var/lib/apt/lists/*
RUN curl -fsSLo /tmp/py.tgz "https://www.python.org/ftp/python/${PY_VERSION}/Python-${PY_VERSION}.tgz" \
 && echo "${PY_SHA256}  /tmp/py.tgz" | sha256sum -c - \
 && mkdir /tmp/py && tar -xzf /tmp/py.tgz -C /tmp/py --strip-components=1 \
 && cd /tmp/py && ./configure --prefix=/opt/py312 --enable-loadable-sqlite-extensions \
 && make -j"$(nproc)" && make altinstall && rm -rf /tmp/py /tmp/py.tgz
# Fail the image build unless the interpreter really uses SQLite 3.37.2 with JSON1 and without ->>.
COPY ci/floor_check.py /opt/floor_check.py
RUN /opt/py312/bin/python3.12 -I /opt/floor_check.py
RUN useradd -m -u 1000 tester
USER tester
WORKDIR /w
