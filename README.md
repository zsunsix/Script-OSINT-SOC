# VulnPlatform — gestão de vulnerabilidades com risco contextual

Plataforma multi-tenant que cruza o **catálogo de CVEs** (NVD + CISA KEV) com o **inventário de software dos clientes**
e calcula um **risco real 0–100** por ativo (não apenas CVSS).

## O que já está implementado (fatia vertical 1)

| Camada | Conteúdo |
|---|---|
| `db/` | Esquema PostgreSQL, **RLS** por tenant (FORCE), FKs compostas `(id, tenant_id)`, 2 roles de menor privilégio (`vuln_api`, `vuln_worker`), seed de exemplo |
| `Domain` | Entidades, **Risk Engine**, comparador de versões, matcher de faixas CPE |
| `Application` | `CorrelationService` (CVE × software → findings), queries MediatR (KPIs, top findings), validação FluentValidation |
| `Infrastructure` | EF Core/Npgsql, filtro global de tenant + interceptor que seta `app.tenant_id`, clientes **NVD 2.0** e **CISA KEV**, sync idempotente com checkpoint |
| `Api` | JWT, policy por claim `tid`, rate limiting, security headers, CORS, auditoria, health checks, ProblemDetails |
| `Workers` | `Worker.Cve` (sync a cada 60 min) e `Worker.RiskEngine` (recalcula por tenant a cada 15 min) |
| `deploy/`, CI | Dockerfile (não-root), compose endurecido, GitHub Actions (build, testes, NuGet vulnerável, CodeQL, Trivy) |

## Rodando

```bash
cp .env.example .env            # preencha as senhas e JWT_SIGNING_KEY (openssl rand -base64 48)
docker compose up --build

# token de desenvolvimento (só em ASPNETCORE_ENVIRONMENT=Development)
curl -s localhost:8080/dev/token -H 'content-type: application/json' \
  -d '{"tenantId":"11111111-1111-1111-1111-111111111111","role":"Analista"}'

curl -s localhost:8080/api/dashboard/kpis -H "Authorization: Bearer <token>"
curl -s "localhost:8080/api/findings?limit=10" -H "Authorization: Bearer <token>"
```

Com o seed, o **Cliente Alfa** terá 2 findings (Apache 2.4.49 → Emergencial; Log4j 2.14.1 → Crítico/Emergencial) e o
**Cliente Beta** nenhum (Apache 2.4.58). Trocar o tenant do token mostra o isolamento. Testes: `dotnet test`.

## Risk Engine (soma = 100)

| Fator | Pontos |
|---|---|
| CVSS | 30 |
| CISA KEV | 15 |
| Exposição à internet | 15 |
| Criticidade do ativo (1–5) | 15 |
| Exploit público | 10 |
| Dados sensíveis | 8 |
| Facilidade (vetor, privilégios, interação) | 7 |

Faixas: 0–20 Baixo · 21–40 Médio · 41–60 Alto · 61–80 Crítico · 81–100 Emergencial.
Regra de piso: KEV + exposto + criticidade ≥ 4 ⇒ nunca abaixo de 81. Cada finding guarda o `breakdown_json` (explicável).

## Decisões de segurança

- **Tenant só vem do claim `tid` do JWT**; filtro EF + RLS (defesa em profundidade); roles sem `BYPASSRLS`; sem tenant ⇒ nenhuma linha.
- Workers percorrem tenant a tenant (escopo próprio), nunca com role privilegiado.
- Clientes HTTP com **host fixo** (SSRF), sem redirecionamento, retry/circuit breaker, chave NVD por variável de ambiente.
- Segredos fora do código (`.env`/variáveis; Key Vault em produção). Containers não-root, FS somente leitura, `cap_drop: ALL`.

## Limitações conhecidas (leia antes de confiar nos números)

1. **Código não compilado no ambiente em que foi gerado** (sem SDK .NET). Rode `dotnet build && dotnet test` primeiro e corrija eventuais ajustes.
2. **Correlação CPE**: ignora condições `AND` (ex.: "vulnerável só rodando em X") e o campo *update* do CPE ⇒ possíveis falsos positivos; `Broad` (sem limites de versão) exige revisão manual. Nomes de vendor/product do inventário precisam seguir o CPE (`apache` / `http_server`).
3. Versões com sufixo de patch (`2.4.49p1`) são comparadas como texto.
4. Auditoria é gravada após a resposta (ver comentário em `AuditMiddleware`); para SOC 2/ISO use outbox transacional.
5. `/dev/token` e a chave simétrica são só para desenvolvimento.

## Próximas fatias

1. Autenticação completa: OIDC (Azure AD/Google), refresh token com rotação, MFA, RBAC por perfil.
2. CRUD/importação de inventário (CSV, depois conectores Intune/Defender/Qualys/Nessus via interfaces).
3. Relatórios (HTML → PDF/DOCX), diagramas Mermaid, narrativa Azure OpenAI, notificações e regras automáticas.
4. Frontend Next.js (dashboard), RabbitMQ/Redis quando o volume justificar (hoje há polling com checkpoint, mais simples e robusto), observabilidade (OpenTelemetry), Kubernetes.

## Estado desta implementação

- Reconstruída a base `.NET` referenciada pela solution.
- API com JWT, tenant via claim `tid`, políticas RBAC, refresh token rotativo, MFA TOTP e suporte opcional a OIDC por autoridade configurável.
- CRUD de ativos e importação CSV tenant-scoped em `/api/assets`.
- Persistência em memória nesta fatia; PostgreSQL/RLS continuam pendentes para produção.
