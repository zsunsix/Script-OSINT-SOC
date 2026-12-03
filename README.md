# VulnPlatform

Catálogo público de vulnerabilidades (CVEs do NVD + KEV da CISA) com área administrativa para inventário de
ativos, correlação de software × CVE e priorização por risco.

- **Público, sem login** (`/`): busca de CVEs por ID, palavra-chave, fabricante/produto, severidade e exploração
  ativa (KEV); detalhe com produtos e versões afetadas. Links compartilháveis (`/?cve=CVE-2021-44228`).
- **Administrativo** (`/admin.html`): protegido por uma chave configurada no servidor (`ADMIN_KEY`), sem cadastro
  de usuários. Inventário, software por ativo, achados com triagem e dashboard. Esses dados **nunca** são públicos.

## Uso pessoal (na sua máquina)

Requisitos: [Docker Desktop](https://www.docker.com/products/docker-desktop/) (Windows/macOS) ou Docker Engine
(Linux) e o Git. Na pasta do projeto:

```bash
./start-personal.sh                                          # Linux/macOS
powershell -ExecutionPolicy Bypass -File .\start-personal.ps1  # Windows
```

Na primeira vez o script cria `.env.personal` com senhas aleatórias e mostra a **chave de administrador**. Depois:

- Catálogo: `http://localhost:8080/` · Administração: `http://localhost:8080/admin.html`
- Parar: `docker compose -f docker-compose.personal.yml --env-file .env.personal down` (os dados ficam no volume)
- Ver a chave de novo: ela está em `ADMIN_KEY` dentro de `.env.personal`

Por padrão só a sua máquina acessa. Para abrir para outros aparelhos da rede de casa, troque
`"127.0.0.1:${PORT:-8080}:8080"` por `"${PORT:-8080}:8080"` em `docker-compose.personal.yml` e acesse
`http://<ip-do-computador>:8080` (sem HTTPS; não faça isso em redes públicas).

## Publicar na internet

Requisitos: um servidor Linux com Docker (ex.: VPS de 2 vCPU / 4 GB), um domínio com registro DNS `A` apontando
para o IP do servidor e as portas 80/443 liberadas.

```bash
git clone https://github.com/zsunsix/Script-OSINT-SOC.git && cd Script-OSINT-SOC
cp .env.prod.example .env.prod      # preencha DOMAIN, ACME_EMAIL, senhas, JWT_SIGNING_KEY, ADMIN_KEY, NVD_API_KEY
docker compose -f docker-compose.prod.yml --env-file .env.prod up -d --build
```

O Caddy obtém o certificado HTTPS automaticamente. A primeira carga do NVD (~300 mil CVEs) leva cerca de 15 min
com `NVD_API_KEY` (horas sem chave); o catálogo vai aparecendo durante a carga. O banco não é exposto; backups
diários ficam em `./backups` (14 dias). Para atualizar: `git pull` e o mesmo comando `up -d --build`.

Restaurar um backup: `docker compose -f docker-compose.prod.yml --env-file .env.prod exec -T db pg_restore -U postgres -d vulnplatform --clean < backups/<arquivo>.dump`.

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

Em desenvolvimento, a interface pública fica em `http://localhost:8080/` e a administrativa em
`http://localhost:8080/admin.html` (login rápido por tenant do seed, ou `ADMIN_KEY` se definida no `.env`).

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
manualmente antes de atualizar a API, por exemplo:

```bash
docker compose exec -T db psql -U postgres -d vulnplatform < db/migrations/003_public_catalog.sql
```


## Endpoints

| Método | Rota | Perfil |
|---|---|---|
| GET | `/api/catalog/cves?q&vendor&product&kev&severity&minCvss&sort&limit&offset` | público |
| GET | `/api/catalog/cves/{cveId}`, `/api/catalog/stats` | público |
| POST | `/auth/admin` `{"key":"..."}` → token de Administrador | — (5 tentativas / 5 min por IP) |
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
- Rate limiting (300 req/min por usuário/IP; 120/min no catálogo público; 20/min em `/auth`; 5 a cada 5 min na
  chave admin; 10/min na importação), cabeçalhos de segurança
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

## Limitações conhecidas

1. **Acesso administrativo:** uma única chave compartilhada, sem usuários individuais nem trilha de auditoria por
   pessoa. Para trocar a chave, altere `ADMIN_KEY` e reinicie a API (tokens já emitidos valem até 15 min; refresh
   tokens são perdidos no reinício). Para várias pessoas/organizações, use OIDC (`Oidc__*`).
2. **Operação:** monitoramento/alertas, cópia dos backups para fora do servidor e ferramenta de migrações.
3. **Produto:** conectores de descoberta, relatórios/notificações, cobertura de CPE (condições `AND` de plataforma e
   campo *update* ainda geram falsos positivos/negativos), CPEs de SO/hardware (`part` o/h).
4. **Tenants:** não há tabela de tenants; qualquer GUID no token é um tenant isolado.

O Compose aqui é para desenvolvimento local; não é um manifesto de deploy público.
