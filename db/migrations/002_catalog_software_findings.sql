-- 002: catálogo CVE/KEV (global), software por ativo e achados (por tenant, sob RLS).

-- ---------------------------------------------------------------------------
-- Catálogo global (sem tenant). A API apenas lê; somente o worker escreve.
-- ---------------------------------------------------------------------------
CREATE TABLE cves (
    cve_id            varchar(32) PRIMARY KEY,
    description       text,
    published_at      timestamptz,
    last_modified_at  timestamptz,
    cvss_score        numeric(3,1),
    cvss_vector       varchar(200),
    severity          varchar(16),
    exploit_reference boolean NOT NULL DEFAULT false,
    updated_at        timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE cve_cpe_matches (
    id                        bigserial PRIMARY KEY,
    cve_id                    varchar(32) NOT NULL REFERENCES cves (cve_id) ON DELETE CASCADE,
    criteria                  varchar(512) NOT NULL,
    part                      char(1) NOT NULL,
    vendor                    varchar(200) NOT NULL,
    product                   varchar(200) NOT NULL,
    version                   varchar(100) NOT NULL,
    version_start_including   varchar(100),
    version_start_excluding   varchar(100),
    version_end_including     varchar(100),
    version_end_excluding     varchar(100)
);
CREATE INDEX ix_cve_cpe_matches_vendor_product ON cve_cpe_matches (vendor, product);
CREATE INDEX ix_cve_cpe_matches_cve_id ON cve_cpe_matches (cve_id);

CREATE TABLE kev_entries (
    cve_id            varchar(32) PRIMARY KEY,
    vendor_project    varchar(200),
    product           varchar(200),
    date_added        date,
    due_date          date,
    known_ransomware  boolean NOT NULL DEFAULT false
);

-- Checkpoints de sincronização: só avançam após a página/carga ter sido gravada com sucesso.
CREATE TABLE sync_state (
    source        varchar(32) PRIMARY KEY,
    cursor        text,
    last_success  timestamptz,
    updated_at    timestamptz NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------------------
-- Dados por tenant (RLS forçada).
-- ---------------------------------------------------------------------------
CREATE TABLE asset_software (
    id          uuid PRIMARY KEY,
    tenant_id   uuid NOT NULL,
    asset_id    uuid NOT NULL REFERENCES assets (id) ON DELETE CASCADE,
    vendor      varchar(200) NOT NULL,
    product     varchar(200) NOT NULL,
    version     varchar(100) NOT NULL,
    created_at  timestamptz NOT NULL,
    UNIQUE (asset_id, vendor, product, version)
);
CREATE INDEX ix_asset_software_tenant ON asset_software (tenant_id);
CREATE INDEX ix_asset_software_vendor_product ON asset_software (vendor, product);

CREATE TABLE findings (
    id              uuid PRIMARY KEY,
    tenant_id       uuid NOT NULL,
    asset_id        uuid NOT NULL REFERENCES assets (id) ON DELETE CASCADE,
    software_id     uuid NOT NULL REFERENCES asset_software (id) ON DELETE CASCADE,
    cve_id          varchar(32) NOT NULL REFERENCES cves (cve_id) ON DELETE CASCADE,
    risk_score      integer NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
    risk_breakdown  jsonb NOT NULL,
    status          varchar(16) NOT NULL DEFAULT 'Open'
                    CHECK (status IN ('Open', 'Accepted', 'FalsePositive', 'Resolved')),
    status_note     varchar(1000),
    first_seen_at   timestamptz NOT NULL,
    last_seen_at    timestamptz NOT NULL,
    UNIQUE (software_id, cve_id)
);
CREATE INDEX ix_findings_tenant_score ON findings (tenant_id, risk_score DESC);

ALTER TABLE asset_software ENABLE ROW LEVEL SECURITY;
ALTER TABLE asset_software FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON asset_software
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

ALTER TABLE findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE findings FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON findings
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

-- Lista os tenants com software cadastrado, sem expor nenhum outro dado. É a única forma de o worker
-- descobrir tenants sem BYPASSRLS; ele então processa cada um com app.tenant_id configurado.
CREATE FUNCTION active_tenants() RETURNS SETOF uuid
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path = pg_catalog, public
AS $$ SELECT DISTINCT tenant_id FROM public.asset_software $$;
REVOKE ALL ON FUNCTION active_tenants() FROM PUBLIC;

-- ---------------------------------------------------------------------------
-- Privilégios
-- ---------------------------------------------------------------------------
REVOKE ALL ON cves, cve_cpe_matches, kev_entries, sync_state, asset_software, findings FROM PUBLIC;

GRANT SELECT ON cves, kev_entries TO vuln_api;
GRANT SELECT, INSERT, DELETE ON asset_software TO vuln_api;
GRANT SELECT ON findings TO vuln_api;
GRANT UPDATE (status, status_note) ON findings TO vuln_api;

GRANT SELECT, INSERT, UPDATE, DELETE ON cves, cve_cpe_matches, kev_entries, sync_state TO vuln_worker;
GRANT USAGE, SELECT ON SEQUENCE cve_cpe_matches_id_seq TO vuln_worker;
GRANT SELECT ON assets, asset_software TO vuln_worker;
GRANT SELECT, INSERT, UPDATE, DELETE ON findings TO vuln_worker;
GRANT EXECUTE ON FUNCTION active_tenants() TO vuln_worker;
