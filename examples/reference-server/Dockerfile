# The reference server with the workspace's @keyseal packages, built from the
# repository root (compose.yaml does that). Dockerfile.dockerignore picks
# the files it needs.
FROM oven/bun:1.5.0@sha256:01967713f1169462f5d7a800801b3371a1061262bb44b9425a9049cee5d8eed8
WORKDIR /app
COPY . .
RUN bun install --frozen-lockfile --production
WORKDIR /app/examples/reference-server
# The signed PDFs go to out/.
RUN mkdir out && chown bun out
USER bun
EXPOSE 8787
CMD ["bun", "run", "start"]
