# ZeroTrust AI Broker, the judging container (SPEC section 10, D-20; sandbox docs/broker-contract.md section 8).
# Built from the sandbox's Dockerfile.broker pattern, with our package and policy baked in.
#
#   docker build -t zt-broker .
#   docker run --rm -p 8200:8200 --cpus=4 --memory=8g \
#     -e SENTINEL_BROKER_TOKEN=<broker token> \
#     -e SENTINEL_UPSTREAM_URL=http://<tool server>:8100/mcp \
#     -e SENTINEL_APPROVER_URL=http://<tool server>:8102/approve \
#     -e SENTINEL_CATALOG_DIR=/catalog -v <catalog dir>:/catalog:ro \
#     -v <audit dir>:/data/audit \
#     zt-broker
#
# Serves MCP on 0.0.0.0:8200/mcp. Configuration comes only from those variables (plus optional AUDIT_HMAC_KEY).
# The audit log is written to /data/audit/audit.jsonl (+ .head); its HMAC key, unless AUDIT_HMAC_KEY is set, is
# generated on first start into /data/audit/keys/audit.key. Nothing is downloaded at run time: everything is
# installed at build time. Tested offline with scripts/container_test.sh.
FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim

WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_NO_CACHE=1

# Dependencies first (the sandbox kit is a path dependency), so code changes do not reinstall them.
COPY pyproject.toml uv.lock README.md ./
COPY sandbox/sentinel-sandbox ./sandbox/sentinel-sandbox
RUN uv sync --frozen --no-dev --no-install-project

COPY broker ./broker
COPY policies ./policies
RUN uv sync --frozen --no-dev

ENV SENTINEL_BROKER_HOST=0.0.0.0 \
    SENTINEL_BROKER_PORT=8200 \
    SENTINEL_UPSTREAM_URL=http://host.docker.internal:8100/mcp \
    SENTINEL_APPROVER_URL=http://host.docker.internal:8102/approve \
    POLICY_PATH=/app/policies/policy.yaml \
    AUDIT_DIR=/data/audit
VOLUME /data/audit
EXPOSE 8200
CMD ["uv", "run", "--no-sync", "sentinel", "broker", "--module", "zt_broker.hooks"]
