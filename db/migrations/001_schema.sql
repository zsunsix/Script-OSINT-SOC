CREATE TABLE assets (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    name varchar(200) NOT NULL,
    host_name varchar(255),
    ip_address varchar(45),
    operating_system varchar(200),
    owner varchar(200),
    criticality integer NOT NULL CHECK (criticality BETWEEN 1 AND 5),
    internet_exposed boolean NOT NULL,
    data_sensitive boolean NOT NULL,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL
);

CREATE INDEX ix_assets_tenant_id_name ON assets (tenant_id, name);

ALTER TABLE assets ENABLE ROW LEVEL SECURITY;
ALTER TABLE assets FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON assets
    USING (
        tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
    )
    WITH CHECK (
        tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
    );

REVOKE ALL ON assets FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON assets TO vuln_api;
