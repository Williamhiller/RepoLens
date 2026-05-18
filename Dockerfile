FROM ghcr.io/sourcegraph/zoekt:latest AS zoekt-tools

FROM python:3.11-slim

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends git ripgrep \
    && rm -rf /var/lib/apt/lists/*

COPY --from=zoekt-tools /usr/local/bin/zoekt-git-index /usr/local/bin/zoekt-git-index
COPY --from=zoekt-tools /usr/local/bin/universal-ctags /usr/local/bin/universal-ctags
RUN ln -sf /usr/local/bin/universal-ctags /usr/local/bin/ctags

COPY pyproject.toml README.md /app/
COPY src /app/src
COPY bin /app/bin
COPY config /app/config

RUN PIP_DISABLE_PIP_VERSION_CHECK=1 python -m pip install --default-timeout=100 .

ENV PYTHONPATH=/app/src

CMD ["/app/bin/docker-entrypoint"]
