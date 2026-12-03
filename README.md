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

Com o seed de desenvolvimento (`db/seed/dev_seed.sql`, montado no compose), o **Cliente Alfa** terá 2 achados
(Apache 2.4.49 e Log4j 2.14.1) assim que o `worker-risk` rodar (até 15 min; reinicie o container para forçar) e o
**Cliente Beta** nenhum. Troque o `tenantId` do token para ver o isolamento.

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

Software por ativo e achados:

```bash
curl -s -X POST localhost:8080/api/assets/<assetId>/software -H "Authorization: Bearer <token>" \
  -H 'content-type: application/json' -d '{"vendor":"Apache","product":"HTTP Server","version":"2.4.49"}'
curl -s localhost:8080/api/findings?limit=10 -H "Authorization: Bearer <token>"
curl -s localhost:8080/api/dashboard/kpis     -H "Authorization: Bearer <token>"
```

`vendor`/`product` são normalizados como no CPE do NVD (`apache` / `http_server`).

Importação CSV usa `POST /api/assets/import`, `Content-Type: text/csv`, com cabeçalho:

```text
name,hostname,ipaddress,operatingsystem,owner,criticality,internetexposed,datasensitive
Servidor 01,srv-01,192.0.2.10,Linux,Infra,4,false,true
```

A importação é atômica (uma transação), limitada a 5 MB e 5.000 linhas; booleanos aceitam `true/false/1/0/yes/no/sim/não`.

O volume Docker `pgdata` mantém os dados após reinícios. Os scripts de inicialização são executados somente
quando o volume do PostgreSQL é criado pela primeira vez. Em bases existentes, aplique as migrações
manualmente antes de atualizar a API.

## Implementado nesta base

- **Catálogo CVE/KEV** (`worker-cve`): NVD API 2.0 (carga completa + incremental) e CISA KEV, host fixo (SSRF),
  idempotente, checkpoint só avança após sucesso.
- **Correlação + risk engine** (`worker-risk`): casa software instalado × faixas de versão dos CPEs, calcula risco 0–100
  (CVSS 30, KEV 15, exposição 15, criticidade 15, exploit 10, dados sensíveis 8, facilidade 7; piso 81 para
  KEV + exposto + criticidade ≥ 4) e guarda o detalhamento por achado. Roda tenant a tenant, sob RLS.
- Roles separados: `vuln_api` (sem escrita no catálogo) e `vuln_worker`; nenhum com `BYPASSRLS`.
- Rate limiting, cabeçalhos de segurança, limites de tamanho de requisição.
- API .NET com autenticação JWT local para desenvolvimento e políticas básicas por perfil.
- CRUD e importação CSV de ativos, com tenant derivado do claim `tid`.
- PostgreSQL/Npgsql com role de API sem privilégios administrativos.
- Row-Level Security forçada: cada operação de inventário configura o tenant dentro de uma transação.
- Compose local, imagem multi-stage e container da API não-root/read-only.
- Health check de conectividade com PostgreSQL.

## Pendências antes de produção ou de uma aplicação web completa

1. **Autenticação:** concluir OIDC de ponta a ponta (Azure AD/Google), fluxo de login e mapeamento confiável
   de tenant/perfis (o claim `tid` do Entra é o diretório do IdP, não o tenant da plataforma — hoje seria usado
   como TenantId). Os endpoints anônimos de MFA foram **removidos** (permitiam forjar token de qualquer tenant);
   MFA só deve voltar com segredo guardado no servidor e vinculado a um usuário já autenticado. Refresh tokens
   ainda ficam em memória (uma instância, sem revogação persistente nem detecção de reuso).
2. **Interface web:** criar frontend Next.js, login, dashboard, telas de inventário e relatórios.
3. **Operação:** HTTPS/domínio/proxy, segredos em cofre, CORS restrito, logging/observabilidade, backup e
   política de migrações para produção.
4. **Produto:** conectores de descoberta, relatórios e notificações, endpoint para triagem de achados
   (Accepted/FalsePositive), cobertura de CPE (falsos positivos por condições `AND` e campo *update*).
5. **Validar antes de confiar:** este conjunto de alterações foi escrito **sem compilar nem executar** (sem SDK
   .NET nem PostgreSQL no ambiente). Rode `dotnet build && dotnet test`, e o job `db-rls` do CI (ou
   `psql -f db/tests/rls_isolation.sql` após aplicar as migrações) para validar esquema, RLS e privilégios.
6. **Pacotes:** o alvo é `net10.0`, mas EF Core/Npgsql/JwtBearer seguem em 8.x; migre para 10.x.
7. **Qualidade:** testes de integração contra PostgreSQL, testes de autorização/RLS, importação e fluxo de
   deploy. O smoke test local desta fatia verificou CRUD, CSV, isolamento entre dois tenants e persistência
   após reiniciar a API.

Não há frontend nem serviços de fila nesta versão; os workers usam polling com checkpoint. O Compose aqui é para desenvolvimento local;
não é um manifesto de deploy público.
