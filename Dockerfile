# syntax=docker/dockerfile:1
FROM debian:trixie

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential \
        ca-certificates \
        cmake \
        git \
        pkg-config \
        python3-venv \
        time \
    && rm -rf /var/lib/apt/lists/*

RUN git clone --depth 1 https://github.com/radareorg/radare2.git /tmp/radare2 \
    && /tmp/radare2/sys/install.sh --install --without-pull \
    && ldconfig \
    && rm -rf /tmp/radare2

RUN python3 -m venv /opt/metame-venv
ENV PATH="/opt/metame-venv/bin:${PATH}"

ARG METAME_REF=master
ADD https://github.com/a0rtega/metame.git#${METAME_REF} /usr/src/metame/
RUN python -m pip install --no-cache-dir /usr/src/metame simplejson
