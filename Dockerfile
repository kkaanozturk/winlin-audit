FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml README.md ./
COPY winlin_audit ./winlin_audit
RUN pip install --no-cache-dir . && useradd -m -u 10001 auditor
USER auditor
ENTRYPOINT ["winlin-audit"]
CMD ["--format", "table"]
