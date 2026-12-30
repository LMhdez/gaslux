FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
RUN apt-get update -qq \
    && apt-get install -y --no-install-recommends qemu-system-x86 ovmf seabios python3 \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /evidence
