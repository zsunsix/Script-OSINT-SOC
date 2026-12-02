# VulnPlatform

Base de uma plataforma multi-tenant para inventário e gestão de vulnerabilidades.

## Executar localmente

Requisitos: Docker com Compose e .NET SDK 10.

```bash
cp .env.example .env
# Edite .env: troque as senhas de desenvolvimento e preencha JWT_SIGNING_KEY
openssl rand -base64 48
docker compose up --build
```

A API fica em `http://localhost:8080`; o PostgreSQL é publicado somente em `127.0.0.1:5432`.
O endpoint `/health` verifica a conexão com o banco.

Para obter um token local (disponível apenas no ambiente Development):

```bash
curl -s localhost:8080/auth/dev/token \
  -H 'content-type: application/json' \
  -d '{"tenantId":"11111111-1111-1111-1111-111111111111","role":"Analista"}'
```

Use o `accessToken` retornado como `Authorization: Bearer <token>`. CRUD de ativos:

```bash
curl -s localhost:8080/api/assets -H "Authorization: Bearer <token>"
```

Importação CSV usa `POST /api/assets/import`, `Content-Type: text/csv`, com cabeçalho:

```text
name,hostname,ipaddress,operatingsystem,owner,criticality,internetexposed,datasensitive
Servidor 01,srv-01,192.0.2.10,Linux,Infra,4,false,true
```

O volume Docker `pgdata` mantém os dados após reinícios. Os scripts de inicialização são executados somente
quando o volume do PostgreSQL é criado pela primeira vez. Em bases existentes, aplique as migrações
manualmente antes de atualizar a API.

## Implementado nesta base

- API .NET com autenticação JWT local para desenvolvimento e políticas básicas por perfil.
- CRUD e importação CSV de ativos, com tenant derivado do claim `tid`.
- PostgreSQL/Npgsql com role de API sem privilégios administrativos.
- Row-Level Security forçada: cada operação de inventário configura o tenant dentro de uma transação.
- Compose local, imagem multi-stage e container da API não-root/read-only.
- Health check de conectividade com PostgreSQL.

## Pendências antes de produção ou de uma aplicação web completa

1. **Autenticação:** concluir OIDC de ponta a ponta (Azure AD/Google), fluxo de login e mapeamento confiável
   de tenant/perfis. O endpoint MFA atual é somente um protótipo e não deve ser exposto; refresh tokens ainda
   ficam em memória e não têm revogação persistente.
2. **Interface web:** criar frontend Next.js, login, dashboard, telas de inventário e relatórios.
3. **Operação:** HTTPS/domínio/proxy, segredos em cofre, CORS restrito, logging/observabilidade, backup e
   política de migrações para produção.
4. **Produto:** catálogo CVE/KEV, correlação e motor de risco, conectores, relatórios e notificações.
5. **Qualidade:** testes de integração contra PostgreSQL, testes de autorização/RLS, importação e fluxo de
   deploy. O smoke test local desta fatia verificou CRUD, CSV, isolamento entre dois tenants e persistência
   após reiniciar a API.

Não há frontend, workers ou serviços de fila nesta versão. O Compose aqui é para desenvolvimento local;
não é um manifesto de deploy público.
