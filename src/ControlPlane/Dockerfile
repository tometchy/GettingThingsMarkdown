FROM mcr.microsoft.com/dotnet/sdk:10.0 AS backend-build
WORKDIR /source
COPY src/ControlPlane/GettingThingsMarkdown.ControlPlane.csproj src/ControlPlane/
RUN dotnet restore src/ControlPlane/GettingThingsMarkdown.ControlPlane.csproj
COPY src/ControlPlane/ src/ControlPlane/
RUN dotnet publish src/ControlPlane/GettingThingsMarkdown.ControlPlane.csproj -c Release -o /out --no-restore

# Local desktop preview needs only the actual backend, not a WASM SDK.
FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS api-runtime
WORKDIR /app
COPY --from=backend-build /out .
RUN sed -i 's|http://archive.ubuntu.com/ubuntu|https://archive.ubuntu.com/ubuntu|g; s|http://security.ubuntu.com/ubuntu|https://security.ubuntu.com/ubuntu|g' /etc/apt/sources.list.d/ubuntu.sources \
    && (for attempt in 1 2 3; do \
          if apt-get -o Acquire::Retries=3 -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30 -o APT::Update::Error-Mode=any update; then break; fi; \
          [ "$attempt" -lt 3 ] || exit 1; \
          rm -rf /var/lib/apt/lists/*; sleep "$((attempt * 10))"; \
        done) \
    && apt-get -o Acquire::Retries=3 install -y --no-install-recommends python3 openssh-client openssl \
    && rm -rf /var/lib/apt/lists/* \
    && (getent group 1000 >/dev/null || groupadd --gid 1000 gtmd) \
    && (getent passwd 1000 >/dev/null || useradd --uid 1000 --gid 1000 --no-create-home --shell /usr/sbin/nologin gtmd) \
    && mkdir -p /app/data && chown -R 1000:1000 /app
# Root-owned code, one-shot invocation in the existing ControlPlane only.
COPY server/integrity/*.py /opt/gtmd-account/
COPY server/storage-controller/*.py /opt/gtmd-account/
USER 1000:1000
ENV ASPNETCORE_URLS=http://+:8080
EXPOSE 8080
ENTRYPOINT ["dotnet", "GettingThingsMarkdown.ControlPlane.dll"]

# The account/subscription portal is the same Avalonia WebAssembly code used by
# the desktop application. Bundle the browser build with the Control Plane API
# so that public /app/ registration actually works on a fresh kind deployment.
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS browser-build
WORKDIR /source
# Official HTTPS mirrors, bounded retry and fail on incomplete indexes.
RUN sed -i 's|http://archive.ubuntu.com/ubuntu|https://archive.ubuntu.com/ubuntu|g; s|http://security.ubuntu.com/ubuntu|https://security.ubuntu.com/ubuntu|g' /etc/apt/sources.list.d/ubuntu.sources \
    && (for attempt in 1 2 3; do \
          if apt-get -o Acquire::Retries=3 -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30 -o APT::Update::Error-Mode=any update; then break; fi; \
          [ "$attempt" -lt 3 ] || exit 1; \
          rm -rf /var/lib/apt/lists/*; sleep "$((attempt * 10))"; \
        done) \
    && apt-get -o Acquire::Retries=3 install -y --no-install-recommends python3 python-is-python3 \
    && rm -rf /var/lib/apt/lists/*
RUN dotnet workload install wasm-tools
COPY src/Automations/GettingThingsMarkdown.Automations.csproj src/Automations/
COPY src/Client/Shared/GettingThingsMarkdown.Client.Shared.csproj src/Client/Shared/
COPY src/Client/Browser/GettingThingsMarkdown.Client.Browser.csproj src/Client/Browser/
RUN dotnet restore src/Client/Browser/GettingThingsMarkdown.Client.Browser.csproj
COPY src/Automations/ src/Automations/
COPY src/Client/Shared/ src/Client/Shared/
COPY src/Client/Browser/ src/Client/Browser/
RUN dotnet publish src/Client/Browser/GettingThingsMarkdown.Client.Browser.csproj \
    -c Release -o /browserout --no-restore

FROM api-runtime AS full
COPY --from=browser-build --chown=1000:1000 /browserout/wwwroot ./wwwroot/app/
