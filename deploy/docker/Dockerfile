# Imagem única para a API e os workers. Ex.: --build-arg PROJECT=Workers/VulnPlatform.Worker.Cve --build-arg DLL=VulnPlatform.Worker.Cve.dll
ARG PROJECT=VulnPlatform.Api
ARG DLL=VulnPlatform.Api.dll

FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
ARG PROJECT
WORKDIR /src
COPY global.json Directory.Build.props Directory.Packages.props ./
COPY src/ src/
RUN dotnet publish "src/${PROJECT}" \
    --configuration Release \
    --output /app/publish \
    --no-self-contained

FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS runtime
ARG DLL
WORKDIR /app
COPY --from=build /app/publish .
ENV ASPNETCORE_URLS=http://+:8080 \
    DOTNET_EnableDiagnostics=0 \
    APP_DLL=${DLL}
EXPOSE 8080
USER $APP_UID
ENTRYPOINT ["sh", "-c", "exec dotnet \"$APP_DLL\""]
