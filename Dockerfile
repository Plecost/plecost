FROM python:3.13-slim
LABEL org.opencontainers.image.source=https://github.com/iniqua/plecost
LABEL org.opencontainers.image.description="Plecost - WordPress Security Scanner"
LABEL org.opencontainers.image.licenses=PolyForm-Shield-1.0.0

WORKDIR /app
COPY pyproject.toml README.md ./
COPY plecost/ ./plecost/
RUN pip install --no-cache-dir -e ".[fast,server,postgres]"

ENTRYPOINT ["plecost"]
CMD ["--help"]
