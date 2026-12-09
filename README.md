# pgveil StrictPIIGuard GitHub Action

Fail-closed **PostgreSQL**, **SQL Server / Azure SQL**, **MySQL 8 / MariaDB**, **Oracle 19c/23ai**, and **MongoDB (`$jsonSchema` / BSON)** PII schema scanner, `masking.yaml` validator, **SARIF 2.1.0** security-tab reporter, and **StrictPIIGuard** schema-drift gate (`exit code 10`) for GDPR Art. 28 & DORA Art. 28–30 CI/CD pipelines.

Zero customer rows ever leave your runner — runs 100% offline against DDL / `$jsonSchema` / `schema-export.json` metadata.

## Quick Usage (Schema Drift Gate + SARIF 2.1.0 + PR Summary)

```yaml
- name: StrictPIIGuard Schema Drift Gate
  uses: irstefan-ai/pgveil-action@v1.1.0
  with:
    mode: diff
    policy: ./masking.yaml
    schema: ./schema.sql
    dialect: postgres # postgres | mssql | mysql | oracle | mongodb
    sarif-out: ./pgveil-drift.sarif
    pr-comment-out: ./pgveil-pr-comment.md
    fail-on-missing: "true"

- name: Upload SARIF to GitHub Code Scanning
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: ./pgveil-drift.sarif
```

## Scan Mode (SARIF / JSON / Markdown)

```yaml
- name: Scan DDL for High-Risk PII
  uses: irstefan-ai/pgveil-action@v1.1.0
  with:
    mode: scan
    schema: ./migrations/oracle_hr.sql
    dialect: oracle
    format: sarif
    out: ./pgveil-scan.sarif
    fail-on-high: "true"
```

## Inputs

| Input | Default | Description |
| --- | --- | --- |
| `mode` | `diff` | `diff`, `validate`, or `scan` |
| `policy` | `./masking.yaml` | Path to `masking.yaml` policy file |
| `schema` | `""` | Path to SQL DDL (`.sql`), MongoDB `$jsonSchema`, `schema-export.json`, or CSV |
| `dialect` | `postgres` | `postgres`, `mssql`, `mysql`, `oracle`, or `mongodb` |
| `format` | `""` | `markdown` / `json` / `sarif` (`scan`) or `yaml` / `sarif` / `pr-comment` (`diff`) |
| `sarif-out` | `""` | Write SARIF 2.1.0 report for GitHub Security / Code Scanning |
| `pr-comment-out` | `""` | Write Markdown PR summary snippet for pull request comments |
| `domain` | `""` | Synthetic staging email domain override (e.g. `anon.staging.eu`) |
| `fail-on-missing` | `"true"` | Exit with code `10` on unmapped columns/tables (`diff`) |
| `fail-on-high` | `"false"` | Exit with code `10` on high-risk PII columns (`scan`) |
| `out` | `""` | Optional output path for YAML remediation snippet or scan report |

## Documentation & Free Browser Tools

- Website & EU Control Plane: https://pgveil.com
- SDKs, CLI & MCP Server: https://pgveil.com/en/sdks
- Ephemeral PR DBs, Helm, Terraform & SIEM Blueprints: https://pgveil.com/en/integrations/ephemeral-devops
- Tonic.ai Structural → `masking.yaml` Migrator: https://pgveil.com/en/tools/tonic-migrator
- Policy Templates Hub: https://pgveil.com/en/templates
