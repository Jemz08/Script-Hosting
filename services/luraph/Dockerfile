FROM node:22-bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 curl unzip ca-certificates \
  && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Download official Luau CLI binaries (luau & luau-ast) from luau-lang/luau releases
RUN mkdir -p /app/bin \
  && curl -fsSL https://github.com/luau-lang/luau/releases/latest/download/luau-ubuntu.zip -o /tmp/luau.zip \
  && unzip -o /tmp/luau.zip luau luau-ast -d /app/bin/ \
  && chmod +x /app/bin/luau /app/bin/luau-ast \
  && rm -f /tmp/luau.zip

COPY package.json deob.js server.js LICENSE ./
COPY src/ ./src/
COPY core/ ./core/
COPY runtime/ ./runtime/

ENV PORT=8080
ENV PYTHON_BIN=python3
EXPOSE 8080

CMD ["node", "server.js"]
