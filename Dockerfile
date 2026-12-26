# syntax=docker/dockerfile:1.7
# ==============================================================================
# NineLives — .NET 11 Native AOT Multi-Stage Dockerfile
# "Burn a life, not an endpoint."
# ==============================================================================

# --- Stage 1: Native AOT Compilation ---
FROM mcr.microsoft.com/dotnet/sdk:11.0-resolute-aot AS build
ARG VERSION=1.1.0-dev
WORKDIR /src

# Copy solution/build metadata and project files first for optimal layer caching
COPY global.json Directory.Build.props ./
COPY src/NineLives.Core/NineLives.Core.csproj src/NineLives.Core/
COPY src/NineLives.Security/NineLives.Security.csproj src/NineLives.Security/
COPY src/NineLives.Orchestrator/NineLives.Orchestrator.csproj src/NineLives.Orchestrator/
COPY src/NineLives.Api/NineLives.Api.csproj src/NineLives.Api/

RUN dotnet restore src/NineLives.Api/NineLives.Api.csproj

# Copy full source tree and compile Native AOT binary
COPY src/ src/

RUN dotnet publish src/NineLives.Api/NineLives.Api.csproj \
    -c Release \
    -o /app/publish \
    /p:PublishAot=true \
    /p:InvariantGlobalization=true \
    /p:StripSymbols=true \
    /p:Version="$VERSION"

# Pre-create writable /data mount point owned by the chiseled non-root APP_UID (1654)
RUN mkdir -p /data && chown 1654:1654 /data

# --- Stage 2: Chiseled Distroless Runtime (No shell, no package manager, non-root) ---
FROM mcr.microsoft.com/dotnet/runtime-deps:11.0-resolute-chiseled AS final

LABEL org.opencontainers.image.title="NineLives Cyber SOAR" \
      org.opencontainers.image.description="Burn a life, not an endpoint — Security-first .NET 11 Native AOT Cyber SOAR & Ephemeral Neko Detonation Platform" \
      org.opencontainers.image.source="https://github.com/jusso-dev/ninelives" \
      org.opencontainers.image.licenses="MIT"

WORKDIR /app

COPY --from=build --chown=$APP_UID:$APP_UID /app/publish /app
COPY --from=build --chown=$APP_UID:$APP_UID /data /data

# SQLite rewrites a database in a temporary file, for which the small /tmp of a container has no room
ENV ASPNETCORE_URLS=http://+:8080 \
    ASPNETCORE_ENVIRONMENT=Production \
    SQLITE_TMPDIR=/data

EXPOSE 8080

USER $APP_UID

# The image has no shell or curl, so the binary probes its own /healthz endpoint. An upgrade can prepare the database first,
# which takes a while with many cases, and the start period ends with the first success.
HEALTHCHECK --interval=15s --timeout=5s --start-period=300s --retries=3 \
    CMD ["/app/NineLives.Api", "--healthcheck"]

ENTRYPOINT ["/app/NineLives.Api"]
