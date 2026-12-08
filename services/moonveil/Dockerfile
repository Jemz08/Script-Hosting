FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY MoonVeil/ ./MoonVeil/
RUN dotnet publish MoonVeil/MoonVeil.csproj -c Release -o /app/moonveil

FROM mcr.microsoft.com/dotnet/runtime:10.0 AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends curl unzip nodejs ca-certificates \
  && rm -rf /var/lib/apt/lists/*

# Install official Luau CLI binary for MoonVeil VM dumping
RUN ARCH="$(dpkg --print-architecture)" \
  && curl -fsSL https://api.github.com/repos/luau-lang/luau/releases/latest \
     | grep -o 'https://[^"]*luau-ubuntu\.zip' | head -n1 | xargs -r curl -fsSL -o /tmp/luau.zip \
  && unzip -o /tmp/luau.zip luau -d /usr/local/bin/ \
  && chmod +x /usr/local/bin/luau \
  && rm -f /tmp/luau.zip

WORKDIR /app
COPY --from=build /app/moonveil ./moonveil
COPY server.js ./server.js

ENV PORT=8080
ENV MOONVEIL_BIN=/app/moonveil/MoonVeil
EXPOSE 8080
CMD ["node", "server.js"]
