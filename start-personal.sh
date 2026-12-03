#!/usr/bin/env bash
# Sobe a VulnPlatform para uso pessoal em http://localhost:8080 (Linux/macOS).
# Na primeira execução cria .env.personal com senhas aleatórias e mostra a chave de administrador.
set -euo pipefail
cd "$(dirname "$0")"

if ! docker info >/dev/null 2>&1; then
  echo "Docker não está rodando. Instale/abra o Docker Desktop (ou o serviço docker) e tente de novo." >&2
  exit 1
fi

ENV_FILE=.env.personal
if [ ! -f "$ENV_FILE" ]; then
  secret() { openssl rand -base64 48 | tr -d '\n/+=' | cut -c1-"$1"; }
  umask 077
  cat > "$ENV_FILE" <<EOF
POSTGRES_PASSWORD=$(secret 32)
API_DB_PASSWORD=$(secret 32)
WORKER_DB_PASSWORD=$(secret 32)
JWT_SIGNING_KEY=$(secret 64)
ADMIN_KEY=$(secret 32)
# Opcional, acelera muito a primeira carga: https://nvd.nist.gov/developers/request-an-api-key
NVD_API_KEY=
NVD_FULL_LOAD=true
PORT=8080
EOF
  echo "Criado $ENV_FILE (guarde-o; contém as senhas)."
fi

docker compose -f docker-compose.personal.yml --env-file "$ENV_FILE" up -d --build

PORT=$(grep '^PORT=' "$ENV_FILE" | cut -d= -f2)
echo
echo "Pronto:"
echo "  Catálogo público:  http://localhost:${PORT:-8080}/"
echo "  Administração:     http://localhost:${PORT:-8080}/admin.html"
echo "  Chave de admin:    $(grep '^ADMIN_KEY=' "$ENV_FILE" | cut -d= -f2)"
echo
echo "A primeira carga do NVD roda em segundo plano (acompanhe com:"
echo "  docker compose -f docker-compose.personal.yml --env-file $ENV_FILE logs -f worker-cve)"
