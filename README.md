# VulnPlatform

Base de uma plataforma multi-tenant para inventário e gestão de vulnerabilidades.

## Executar localmente

Requisitos: Docker com Compose (e .NET SDK 10 para rodar os testes fora do container).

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

## Interface web

A API serve uma interface mínima em `http://localhost:8080/` (dashboard, ativos, software por ativo, achados com
triagem e importação CSV). Em Development há login rápido por tenant/perfil; fora dele, cole um access token.

## Endpoints

| Método | Rota | Perfil |
|---|---|---|
| GET/POST | `/api/assets` | leitura: todos · escrita: Administrador/Analista |
| GET/PUT/DELETE | `/api/assets/{id}` | idem |
| POST | `/api/assets/import` (`text/csv`) | Administrador/Analista |
| GET/POST | `/api/assets/{id}/software` | idem |
| DELETE | `/api/assets/{id}/software/{softwareId}` | Administrador/Analista |
| GET | `/api/findings?limit&offset&status&minScore&assetId` | todos |
| GET | `/api/findings/{id}` | todos |
| PATCH | `/api/findings/{id}/status` `{"status":"Accepted","note":"..."}` | Administrador/Analista |
| GET | `/api/dashboard/kpis` | todos |
| POST | `/auth/dev/token` (só Development), `/auth/refresh` · GET `/auth/me` | — |
| GET | `/health`, `/api/info` | anônimo |

Triagem aceita `Open`, `Accepted` e `FalsePositive` (os dois últimos exigem justificativa). `Resolved` é definido pelo
risk engine quando o software deixa de ser afetado; se voltar a casar, o achado reabre. Faixas do dashboard:
crítico ≥ 80, alto 60–79, médio 40–59, baixo < 40.

## Implementado nesta base

- **Catálogo CVE/KEV** (`worker-cve`): NVD API 2.0 (carga completa paginada com retomada + incremental por
  `lastModified` em janelas de 119 dias) e CISA KEV. Hosts fixos no código (sem SSRF por configuração), retry com
  backoff, respeita o limite do NVD (6,5 s entre requisições sem chave, 0,7 s com `NVD_API_KEY`). Idempotente; o
  checkpoint (`sync_state`) é gravado na mesma transação da página. `NVD_FULL_LOAD=false` baixa só os últimos ~120 dias.
- **Correlação + risk engine** (`worker-risk`, a cada 15 min): casa software instalado × faixas de versão dos CPEs
  (`part = a`), calcula risco 0–100 (CVSS 30, KEV 15, exposição 15, criticidade 15, exploit 10 — referência
  "Exploit" no NVD ou KEV —, dados sensíveis 8, facilidade 7 pelo vetor CVSS; piso 81 para KEV + exposto +
  criticidade ≥ 4) e guarda o detalhamento (`risk_breakdown`, JSON). Roda tenant a tenant, sob RLS; os tenants vêm de
  `active_tenants()` (função `SECURITY DEFINER` que só devolve IDs).
- Roles separados: `vuln_api` (só lê o catálogo; em achados só altera `status`/`status_note`) e `vuln_worker`;
  nenhum com `BYPASSRLS`. RLS forçada em `assets`, `asset_software` e `findings`.
- Autenticação JWT local (HS256, chave ≥ 32 bytes obrigatória fora de Development) e OIDC opcional. Para OIDC, o
  tenant da plataforma vem da claim `Oidc:TenantClaim` (padrão `vp_tenant`); o `tid` do IdP é descartado e tokens
  sem a claim são rejeitados. Endpoints anônimos de MFA removidos.
- Rate limiting (300 req/min por usuário/IP; 20/min em `/auth`; 10/min na importação), cabeçalhos de segurança
  (CSP, `X-Frame-Options`, `nosniff`, `no-store` na API), corpo limitado a 1 MB (5 MB na importação).
- Importação CSV atômica: qualquer linha inválida rejeita o arquivo inteiro (400 com a lista de erros).
- Compose local, imagem multi-stage única (API e workers), containers não-root/read-only.
- Testes: 33 de domínio (versões, CPE, risco), 19 de infraestrutura (parser NVD/KEV, CSV, integração com PostgreSQL:
  risk engine sob RLS e API ponta a ponta), `db/tests/rls_isolation.sql`. CI em `.github/workflows/ci.yml`.

### Testes locais

```bash
dotnet test VulnPlatform.sln
```

Os testes de integração rodam quando `VULN_TEST_API_CONNECTION` e `VULN_TEST_WORKER_CONNECTION` apontam para um banco
com roles, migrações e seed aplicados (ex.: o do compose); sem elas são ignorados.

## Pendências antes de produção

1. **Autenticação:** fluxo de login OIDC no frontend e provisionamento de usuários/tenants (hoje o tenant precisa vir
   numa claim do IdP). Refresh tokens ficam em memória (uma instância, sem revogação persistente).
2. **Operação:** HTTPS/domínio/proxy reverso (configure `ForwardedHeaders:KnownProxies`), segredos em cofre,
   `Cors:AllowedOrigins` se houver frontend em outro domínio, observabilidade, backup e ferramenta de migrações.
3. **Produto:** conectores de descoberta, relatórios/notificações, cobertura de CPE (condições `AND` de plataforma e
   campo *update* ainda geram falsos positivos/negativos), CPEs de SO/hardware (`part` o/h).
4. **Tenants:** não há tabela de tenants; qualquer GUID no token é um tenant isolado.

O Compose aqui é para desenvolvimento local; não é um manifesto de deploy público.
