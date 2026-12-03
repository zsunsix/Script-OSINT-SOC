-- SOMENTE DESENVOLVIMENTO. Dois tenants de exemplo e um recorte mínimo do catálogo (CVE/KEV),
-- para a demo funcionar sem esperar a carga completa do NVD.
--   Cliente Alfa: 11111111-1111-1111-1111-111111111111 -> 2 achados após o worker-risk rodar
--   Cliente Beta: 22222222-2222-2222-2222-222222222222 -> nenhum achado

INSERT INTO cves (cve_id, description, published_at, last_modified_at, cvss_score, cvss_vector, severity, exploit_reference)
VALUES
  ('CVE-2021-41773',
   'A flaw was found in a change made to path normalization in Apache HTTP Server 2.4.49. An attacker could use a path traversal attack to map URLs to files outside the directories configured by Alias-like directives.',
   '2021-10-05', '2021-10-05', 7.5, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N', 'HIGH', true),
  ('CVE-2021-44228',
   'Apache Log4j2 2.0-beta9 through 2.15.0 (excluding security releases 2.12.2, 2.12.3, and 2.3.1) JNDI features used in configuration, log messages, and parameters do not protect against attacker controlled LDAP and other JNDI related endpoints.',
   '2021-12-10', '2021-12-10', 10.0, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H', 'CRITICAL', true)
ON CONFLICT (cve_id) DO NOTHING;

INSERT INTO cve_cpe_matches (cve_id, criteria, part, vendor, product, version,
                             version_start_including, version_start_excluding, version_end_including, version_end_excluding)
SELECT v.* FROM (VALUES
  ('CVE-2021-41773', 'cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*', 'a', 'apache', 'http_server', '2.4.49', NULL, NULL, NULL, NULL),
  ('CVE-2021-44228', 'cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*', 'a', 'apache', 'log4j', '*', '2.0.1', NULL, NULL, '2.3.1'),
  ('CVE-2021-44228', 'cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*', 'a', 'apache', 'log4j', '*', '2.4.0', NULL, NULL, '2.12.2'),
  ('CVE-2021-44228', 'cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*', 'a', 'apache', 'log4j', '*', '2.13.0', NULL, NULL, '2.15.0')
) AS v(cve_id, criteria, part, vendor, product, version, si, se, ei, ee)
WHERE NOT EXISTS (SELECT 1 FROM cve_cpe_matches m WHERE m.cve_id = v.cve_id);

INSERT INTO kev_entries (cve_id, vendor_project, product, date_added, due_date, known_ransomware)
VALUES
  ('CVE-2021-41773', 'Apache', 'HTTP Server', '2021-11-03', '2021-11-17', true),
  ('CVE-2021-44228', 'Apache', 'Log4j2', '2021-12-10', '2021-12-24', true)
ON CONFLICT (cve_id) DO NOTHING;

-- Dados de tenant: o seed roda como superusuário, mas RLS está forçada; configuramos o tenant por bloco.
BEGIN;
SELECT set_config('app.tenant_id', '11111111-1111-1111-1111-111111111111', true);
INSERT INTO assets (id, tenant_id, name, host_name, ip_address, operating_system, owner, criticality,
                    internet_exposed, data_sensitive, created_at, updated_at)
VALUES
  ('a1a1a1a1-0000-0000-0000-000000000001', '11111111-1111-1111-1111-111111111111', 'Portal Web', 'web-01',
   '192.0.2.10', 'Ubuntu 20.04', 'Infra', 5, true, true, now(), now()),
  ('a1a1a1a1-0000-0000-0000-000000000002', '11111111-1111-1111-1111-111111111111', 'Serviço de Pedidos', 'app-01',
   '10.0.0.20', 'Debian 11', 'Backend', 4, false, true, now(), now());
INSERT INTO asset_software (id, tenant_id, asset_id, vendor, product, version, created_at)
VALUES
  ('b1b1b1b1-0000-0000-0000-000000000001', '11111111-1111-1111-1111-111111111111',
   'a1a1a1a1-0000-0000-0000-000000000001', 'apache', 'http_server', '2.4.49', now()),
  ('b1b1b1b1-0000-0000-0000-000000000002', '11111111-1111-1111-1111-111111111111',
   'a1a1a1a1-0000-0000-0000-000000000002', 'apache', 'log4j', '2.14.1', now());
COMMIT;

BEGIN;
SELECT set_config('app.tenant_id', '22222222-2222-2222-2222-222222222222', true);
INSERT INTO assets (id, tenant_id, name, host_name, ip_address, operating_system, owner, criticality,
                    internet_exposed, data_sensitive, created_at, updated_at)
VALUES
  ('a2a2a2a2-0000-0000-0000-000000000001', '22222222-2222-2222-2222-222222222222', 'Site Institucional', 'www-01',
   '198.51.100.5', 'Alpine 3.19', 'Marketing', 2, true, false, now(), now());
INSERT INTO asset_software (id, tenant_id, asset_id, vendor, product, version, created_at)
VALUES
  ('b2b2b2b2-0000-0000-0000-000000000001', '22222222-2222-2222-2222-222222222222',
   'a2a2a2a2-0000-0000-0000-000000000001', 'apache', 'http_server', '2.4.62', now());
COMMIT;
