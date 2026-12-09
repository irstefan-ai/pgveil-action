# pgveil StrictPIIGuard GitHub Action

Fail-closed **PostgreSQL**, **SQL Server / Azure SQL**, and **MySQL 8 / MariaDB** PII schema scanner, `masking.yaml` validator, and **StrictPIIGuard** schema-drift gate (`exit code 10`) for GDPR Art. 28 & DORA Art. 28–30 CI/CD pipelines.

Zero customer rows ever leave your runner — runs 100% offline against DDL / `schema-export.json` metadata.

## Quick Usage

```yaml
- name: StrictPIIGuard Schema Drift Gate
  uses: irstefan-ai/pgveil-action@v1.0.0
  with:
    mode: diff
    policy: ./masking.yaml
    schema: ./schema.sql
    dialect: postgres # postgres | mssql | mysql
    fail-on-missing: "true"
```

## Documentation & Free Browser Tools

- Website & EU Control Plane: https://pgveil.com
- SDKs, CLI & MCP Server: https://pgveil.com/en/sdks
- Policy Templates Hub: https://pgveil.com/en/templates
