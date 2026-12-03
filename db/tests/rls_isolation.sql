-- Testes de isolamento/privilégios. Rode como superusuário após aplicar 000_roles, 001, 002 e o seed:
--   psql -v ON_ERROR_STOP=1 -f db/tests/rls_isolation.sql
-- Qualquer falha gera EXCEPTION e o psql termina com código != 0.
\set ON_ERROR_STOP 1

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname IN ('vuln_api', 'vuln_worker') AND (rolbypassrls OR rolsuper)) THEN
    RAISE EXCEPTION 'roles de aplicação não podem ter BYPASSRLS/SUPERUSER';
  END IF;
END $$;

SET ROLE vuln_api;

-- Sem tenant configurado: nada é visível.
DO $$
BEGIN
  IF (SELECT count(*) FROM assets) <> 0 OR (SELECT count(*) FROM asset_software) <> 0 OR (SELECT count(*) FROM findings) <> 0 THEN
    RAISE EXCEPTION 'dados visíveis sem app.tenant_id';
  END IF;
END $$;

BEGIN;
SELECT set_config('app.tenant_id', '11111111-1111-1111-1111-111111111111', true);
DO $$
BEGIN
  IF (SELECT count(*) FROM assets) <> 2 THEN RAISE EXCEPTION 'Alfa deveria ver 2 ativos'; END IF;
  IF EXISTS (SELECT 1 FROM assets WHERE tenant_id <> '11111111-1111-1111-1111-111111111111') THEN
    RAISE EXCEPTION 'Alfa vê ativos de outro tenant';
  END IF;
  BEGIN
    INSERT INTO assets (id, tenant_id, name, criticality, internet_exposed, data_sensitive, created_at, updated_at)
    VALUES (gen_random_uuid(), '22222222-2222-2222-2222-222222222222', 'x', 1, false, false, now(), now());
    RAISE EXCEPTION 'inserção cross-tenant deveria falhar';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    INSERT INTO cves (cve_id) VALUES ('CVE-0000-0001');
    RAISE EXCEPTION 'vuln_api não pode escrever no catálogo';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    UPDATE findings SET risk_score = 0;
    RAISE EXCEPTION 'vuln_api não pode alterar risk_score';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
END $$;
COMMIT;

BEGIN;
SELECT set_config('app.tenant_id', '22222222-2222-2222-2222-222222222222', true);
DO $$
BEGIN
  IF (SELECT count(*) FROM assets) <> 1 THEN RAISE EXCEPTION 'Beta deveria ver 1 ativo'; END IF;
  IF (SELECT count(*) FROM asset_software) <> 1 THEN RAISE EXCEPTION 'Beta deveria ver 1 software'; END IF;
  UPDATE assets SET name = 'hack' WHERE tenant_id = '11111111-1111-1111-1111-111111111111';
  IF FOUND THEN RAISE EXCEPTION 'Beta alterou ativo de Alfa'; END IF;
END $$;
COMMIT;

DO $$
BEGIN
  PERFORM active_tenants();
  RAISE EXCEPTION 'vuln_api não deveria executar active_tenants()';
EXCEPTION WHEN insufficient_privilege THEN NULL;
END $$;

RESET ROLE;
SET ROLE vuln_worker;
DO $$
BEGIN
  IF (SELECT count(*) FROM active_tenants()) <> 2 THEN RAISE EXCEPTION 'active_tenants() deveria listar 2 tenants'; END IF;
  IF (SELECT count(*) FROM assets) <> 0 THEN RAISE EXCEPTION 'worker vê ativos sem tenant configurado'; END IF;
END $$;
RESET ROLE;

\echo 'rls_isolation: OK'
