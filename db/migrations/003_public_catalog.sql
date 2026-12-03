-- 003: consulta pública do catálogo (somente leitura) pela API.
CREATE EXTENSION IF NOT EXISTS pg_trgm;

CREATE INDEX IF NOT EXISTS ix_cves_published_at ON cves (published_at DESC NULLS LAST);
CREATE INDEX IF NOT EXISTS ix_cves_cvss_score ON cves (cvss_score DESC NULLS LAST);
CREATE INDEX IF NOT EXISTS ix_cves_description_trgm ON cves USING gin (description gin_trgm_ops);
CREATE INDEX IF NOT EXISTS ix_kev_entries_date_added ON kev_entries (date_added DESC);

-- A API lê o catálogo inteiro (sem dados de tenant) e o estado da sincronização para exibir a data da última carga.
GRANT SELECT ON cve_cpe_matches, sync_state TO vuln_api;
