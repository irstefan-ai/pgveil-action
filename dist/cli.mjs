#!/usr/bin/env node

// packages/policy-cli/src/index.ts
import { promises as fs } from "node:fs";
import path from "node:path";

// src/utils/mongodbSchemaParser.ts
function walkProperties(collection, properties, prefix, out) {
  for (const [key, rawDef] of Object.entries(properties)) {
    const fieldPath = prefix ? `${prefix}.${key}` : key;
    if (typeof rawDef !== "object" || rawDef === null) continue;
    const def = rawDef;
    const rawType = typeof def.bsonType === "string" ? def.bsonType : Array.isArray(def.bsonType) ? String(def.bsonType[0] ?? "string") : typeof def.type === "string" ? def.type : "string";
    if (def.properties && typeof def.properties === "object" && !Array.isArray(def.properties)) {
      walkProperties(collection, def.properties, fieldPath, out);
    } else if (def.items && typeof def.items === "object" && !Array.isArray(def.items) && typeof def.items.properties === "object") {
      walkProperties(
        collection,
        def.items.properties,
        `${fieldPath}[]`,
        out
      );
    } else {
      out.push({
        tableName: collection,
        columnName: fieldPath,
        dataType: rawType
      });
    }
  }
}
function extractColumnsFromMongoJsonSchema(parsed) {
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return [];
  }
  const obj = parsed;
  const rootSchema = typeof obj.$jsonSchema === "object" && obj.$jsonSchema !== null ? obj.$jsonSchema : obj;
  const out = [];
  if (Array.isArray(obj.collections)) {
    for (const coll of obj.collections) {
      if (typeof coll !== "object" || coll === null) continue;
      const rec = coll;
      const collName = typeof rec.collection === "string" ? rec.collection : typeof rec.name === "string" ? rec.name : "app.documents";
      const normalizedColl = collName.includes(".") ? collName : `app.${collName}`;
      const schemaNode = typeof rec.$jsonSchema === "object" && rec.$jsonSchema !== null ? rec.$jsonSchema : rec;
      if (schemaNode.properties && typeof schemaNode.properties === "object" && !Array.isArray(schemaNode.properties)) {
        walkProperties(
          normalizedColl,
          schemaNode.properties,
          "",
          out
        );
      }
    }
    return out;
  }
  if (rootSchema.properties && typeof rootSchema.properties === "object" && !Array.isArray(rootSchema.properties)) {
    const rawColl = typeof obj.collection === "string" ? obj.collection : typeof obj.title === "string" ? obj.title : "app.documents";
    const normalizedColl = rawColl.includes(".") ? rawColl : `app.${rawColl}`;
    walkProperties(
      normalizedColl,
      rootSchema.properties,
      "",
      out
    );
  }
  return out;
}

// src/utils/maskingPolicyGenerator.ts
var idCounter = 0;
function createPolicyEntityId(prefix) {
  idCounter = (idCounter + 1) % 1e6;
  const rand = Math.random().toString(36).slice(2, 7);
  return `${prefix}_${idCounter.toString(36)}_${rand}`;
}
function classifyScalarByNameOrHint(rawName, rawHint, rawDataType) {
  const name = rawName.trim().toLowerCase();
  const hint = rawHint.trim().toLowerCase();
  const dtype = rawDataType.trim().toLowerCase();
  if (name.includes("email") || name.includes("e_mail") || /(?:^|_)mail(?:$|_?address$)/.test(name) || hint.includes("email") || /(?:^|\W)e?-?mail(?:$|\W)/.test(hint)) {
    return {
      piiCategory: "email",
      strategy: "hmac_email",
      needsReview: false,
      reason: "Matched email pattern"
    };
  }
  if (name.includes("iban") || name.includes("bank_account") || name.includes("bankaccount") || hint.includes("iban")) {
    return {
      piiCategory: "iban",
      strategy: "preserve_format_iban",
      needsReview: false,
      reason: "Matched IBAN pattern"
    };
  }
  if (name === "cnp" || name.includes("cnp") || name.includes("national_id") || name.includes("nationalid") || name.includes("ssn") || hint.includes("national id") || hint.includes("cnp")) {
    return {
      piiCategory: "ro_cnp",
      strategy: "preserve_format_ro_cnp",
      needsReview: false,
      reason: "Matched National ID / CNP pattern"
    };
  }
  if (name.includes("phone") || name.includes("mobile") || name.includes("tel") || hint.includes("phone")) {
    return {
      piiCategory: "phone",
      strategy: "preserve_format_phone",
      needsReview: false,
      reason: "Matched phone pattern"
    };
  }
  if (name.includes("full_name") || name.includes("fullname") || name.includes("first_name") || name.includes("firstname") || name.includes("last_name") || name.includes("lastname") || name === "name" || hint.includes("name")) {
    return {
      piiCategory: "full_name",
      strategy: "synthetic_full_name",
      needsReview: name === "name",
      reason: name === "name" ? "Generic 'name' column \u2014 verify if entity name or person name" : "Matched person name pattern"
    };
  }
  if (name.includes("password") || name.includes("reset_token") || name.includes("resettoken") || name.includes("secret") || hint.includes("secret") || hint.includes("credential")) {
    return {
      piiCategory: "custom",
      strategy: "nullify",
      needsReview: false,
      reason: "Matched credential/token pattern \u2014 safely nullified in staging"
    };
  }
  if (dtype.includes("uniqueidentifier") || dtype.includes("uuid") || name === "id" || name.endsWith("_id") || name.endsWith("guid") || name.endsWith("_uuid")) {
    return {
      piiCategory: "uuid_id",
      strategy: "hmac_uuid",
      needsReview: true,
      reason: "Identifier/FK column \u2014 verify if deterministic pseudonymization is needed"
    };
  }
  if (dtype.includes("timestamp") || dtype.includes("datetime") || dtype === "date") {
    return {
      piiCategory: "date_value",
      strategy: "date_shift",
      needsReview: true,
      reason: "Date/timestamp column \u2014 verify shift window and group",
      dateShift: {
        minDays: -14,
        maxDays: 14,
        preserveTimeOfDay: true
      }
    };
  }
  if (name.includes("salary") || name.includes("amount") || name.includes("balance") || name.includes("bonus")) {
    return {
      piiCategory: "numeric_value",
      strategy: "numeric_jitter",
      needsReview: true,
      reason: "Sensitive numeric column \u2014 verify jitter range and bounds",
      numericJitter: {
        mode: "percent",
        percentRange: 10,
        minValue: 0,
        decimals: 2
      }
    };
  }
  return {
    piiCategory: "custom",
    strategy: "nullify",
    needsReview: true,
    reason: "Custom / unclassified column \u2014 review PII impact before rollout"
  };
}
function inferJsonPathRule(pathExpr) {
  const cleanPath = pathExpr.trim();
  const leafSegment = cleanPath.replace(/^\$\.?/, "").replace(/\[\*?\]/g, "").split(".").filter(Boolean).pop() ?? cleanPath;
  const inferred = classifyScalarByNameOrHint(leafSegment, "", "");
  return {
    id: createPolicyEntityId("jpath"),
    path: cleanPath,
    piiCategory: inferred.piiCategory,
    strategy: inferred.strategy,
    needsReview: inferred.needsReview,
    reviewReason: inferred.reason,
    dateShift: inferred.dateShift,
    numericJitter: inferred.numericJitter
  };
}
function inferStrategyFromColumn(col) {
  const name = col.columnName.trim().toLowerCase();
  const dtype = (col.dataType ?? "").trim().toLowerCase();
  const providedPaths = (col.jsonPaths ?? []).map((p) => p.trim()).filter(Boolean);
  const cleanWhen = col.when?.trim() || void 0;
  const isJsonContainer = dtype.includes("json") || providedPaths.length > 0 || name === "payload" || name === "metadata" || name.endsWith("_payload") || name.endsWith("_metadata") || name.endsWith("_json") || name.endsWith("_jsonb");
  if (isJsonContainer) {
    const pathsToUse = providedPaths.length > 0 ? providedPaths : ["customer.email"];
    return {
      piiCategory: "json_payload",
      strategy: "json_mask",
      needsReview: providedPaths.length === 0,
      reason: providedPaths.length > 0 ? "JSON container with explicit path rules" : "JSON/JSONB payload column \u2014 review targeted PII paths (or nullify)",
      jsonPaths: pathsToUse.map(inferJsonPathRule),
      when: cleanWhen
    };
  }
  const base = classifyScalarByNameOrHint(
    col.columnName,
    col.sensitivityHint ?? "",
    col.dataType ?? ""
  );
  return {
    ...base,
    when: cleanWhen,
    dateShift: col.dateShift ?? base.dateShift,
    numericJitter: col.numericJitter ?? base.numericJitter
  };
}
function propagateForeignKeyStrategies(inputs) {
  const fkStrategyByGroup = /* @__PURE__ */ new Map();
  for (const item of inputs) {
    const group = item.foreignKeyGroup?.trim();
    if (!group) continue;
    const inferred = inferStrategyFromColumn(item);
    const existing = fkStrategyByGroup.get(group);
    if (!existing || existing.strategy === "nullify" && inferred.strategy !== "nullify") {
      fkStrategyByGroup.set(group, {
        strategy: inferred.strategy,
        piiCategory: inferred.piiCategory
      });
    }
  }
  return fkStrategyByGroup;
}
function generatePolicyDraftFromSchema(inputs) {
  const fkStrategyByGroup = propagateForeignKeyStrategies(inputs);
  const grouped = /* @__PURE__ */ new Map();
  for (const item of inputs) {
    const tableKey = item.tableName.trim();
    const colKey = item.columnName.trim();
    if (!tableKey || !colKey) continue;
    const base = inferStrategyFromColumn(item);
    const fkGroup = item.foreignKeyGroup?.trim();
    const fkResolved = fkGroup ? fkStrategyByGroup.get(fkGroup) : void 0;
    const strategy = fkResolved ? fkResolved.strategy : base.strategy;
    const piiCategory = fkResolved ? fkResolved.piiCategory : base.piiCategory;
    const syncedNote = fkGroup ? `${base.reason} [FK: ${fkGroup}]` : base.reason;
    const draftCol = {
      id: createPolicyEntityId("col"),
      columnName: colKey,
      piiCategory,
      strategy,
      ...fkGroup ? { foreignKeyGroup: fkGroup } : {},
      jsonPaths: base.jsonPaths,
      when: base.when,
      dateShift: base.dateShift,
      numericJitter: base.numericJitter,
      needsReview: base.needsReview,
      reviewReason: syncedNote,
      reason: syncedNote
    };
    const existing = grouped.get(tableKey) ?? [];
    existing.push(draftCol);
    grouped.set(tableKey, existing);
  }
  const result = [];
  for (const [tableName, columns] of grouped.entries()) {
    result.push({
      id: createPolicyEntityId("tbl"),
      tableName,
      columns
    });
  }
  return result;
}
function detectDialectFromColumns(columns) {
  for (const col of columns) {
    const tbl = col.tableName.toLowerCase();
    const dtype = (col.dataType ?? "").toLowerCase();
    if (tbl.startsWith("dbo.") || dtype.includes("uniqueidentifier") || dtype.includes("nvarchar") || dtype.includes("datetime2")) {
      return "mssql";
    }
    if (dtype.includes("varchar2") || dtype.includes("nvarchar2") || dtype.includes("clob") || dtype.startsWith("raw(")) {
      return "oracle";
    }
    if (dtype === "objectid" || dtype === "bson" || col.columnName.includes(".")) {
      return "mongodb";
    }
    if (tbl.startsWith("public.") || dtype.includes("timestamptz") || dtype.includes("jsonb")) {
      return "postgres";
    }
  }
  return void 0;
}
function stripSqlIdentifierQuotes(raw) {
  const trimmed = raw.trim();
  if (!trimmed) return "";
  const segments = [];
  let current = "";
  let quoteChar = null;
  for (let i = 0; i < trimmed.length; i += 1) {
    const ch = trimmed[i];
    if (quoteChar === null) {
      if (ch === "." && current.length > 0) {
        segments.push(current.trim());
        current = "";
      } else if (ch === "[" || ch === '"' || ch === "`") {
        quoteChar = ch;
      } else {
        current += ch;
      }
    } else if (quoteChar === "[") {
      if (ch === "]") {
        if (trimmed[i + 1] === "]") {
          current += "]";
          i += 1;
        } else {
          quoteChar = null;
        }
      } else {
        current += ch;
      }
    } else {
      if (ch === quoteChar) {
        if (trimmed[i + 1] === quoteChar) {
          current += quoteChar;
          i += 1;
        } else {
          quoteChar = null;
        }
      } else {
        current += ch;
      }
    }
  }
  if (current.length > 0) {
    segments.push(current.trim());
  }
  return segments.join(".");
}
function normalizeJsonRecord(raw) {
  if (!raw || typeof raw !== "object") return null;
  const rec = raw;
  const tableName = stripSqlIdentifierQuotes(
    String(rec.tableName ?? rec.table_name ?? rec.table ?? "")
  );
  const columnName = stripSqlIdentifierQuotes(
    String(rec.columnName ?? rec.column_name ?? rec.column ?? "")
  );
  if (!tableName || !columnName) return null;
  const dataType = rec.dataType ?? rec.data_type ?? rec.type;
  const sensitivityHint = rec.sensitivityHint ?? rec.sensitivity_hint ?? rec.is_pii_hint ?? rec.piiHint ?? rec.information_type ?? rec.label;
  const foreignKeyGroup = rec.foreignKeyGroup ?? rec.foreign_key_group ?? rec.fk_target ?? rec.fkGroup;
  const rawJsonPaths = rec.jsonPaths ?? rec.json_paths ?? rec.paths;
  let jsonPaths;
  if (Array.isArray(rawJsonPaths)) {
    const cleaned = rawJsonPaths.map((p) => String(p).trim()).filter(Boolean);
    if (cleaned.length > 0) jsonPaths = cleaned;
  } else if (typeof rawJsonPaths === "string" && rawJsonPaths.trim()) {
    const cleaned = rawJsonPaths.split("|").map((p) => p.trim()).filter(Boolean);
    if (cleaned.length > 0) jsonPaths = cleaned;
  }
  return {
    tableName,
    columnName,
    dataType: dataType ? String(dataType).trim() : void 0,
    sensitivityHint: sensitivityHint ? String(sensitivityHint).trim() : void 0,
    foreignKeyGroup: foreignKeyGroup ? String(foreignKeyGroup).trim() : void 0,
    jsonPaths,
    when: typeof rec.when === "string" && rec.when.trim() ? rec.when.trim() : void 0,
    dateShift: rec.dateShift && typeof rec.dateShift === "object" ? rec.dateShift : void 0,
    numericJitter: rec.numericJitter && typeof rec.numericJitter === "object" ? rec.numericJitter : void 0
  };
}
function splitCsvLine(line, delimiter) {
  const fields = [];
  let current = "";
  let inQuotes = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') {
        current += '"';
        i += 1;
      } else {
        inQuotes = !inQuotes;
      }
    } else if (ch === delimiter && !inQuotes) {
      fields.push(current.trim());
      current = "";
    } else {
      current += ch;
    }
  }
  fields.push(current.trim());
  return fields;
}
function parseCsvMetadata(raw) {
  const lines = raw.split(/\r?\n/).map((line) => line.trim()).filter((line) => line.length > 0 && !line.startsWith("#"));
  if (lines.length === 0) return [];
  const delimiter = lines[0].includes(";") && !lines[0].includes(",") ? ";" : ",";
  const firstCells = splitCsvLine(lines[0], delimiter).map(
    (h) => h.toLowerCase().replace(/[^a-z0-9_]/g, "")
  );
  const hasHeader = firstCells.some((h) => h.includes("table")) && firstCells.some((h) => h.includes("col"));
  const idxTable = hasHeader ? firstCells.findIndex(
    (h) => h === "table" || h === "tablename" || h === "table_name"
  ) : 0;
  const idxCol = hasHeader ? firstCells.findIndex(
    (h) => h === "column" || h === "columnname" || h === "column_name"
  ) : 1;
  const idxType = hasHeader ? firstCells.findIndex(
    (h) => h === "type" || h === "datatype" || h === "data_type"
  ) : 2;
  const idxFk = hasHeader ? firstCells.findIndex(
    (h) => h === "fk_target" || h === "foreignkeygroup" || h === "foreign_key_group" || h === "fk_group" || h === "fk"
  ) : 4;
  const idxHint = hasHeader ? firstCells.findIndex(
    (h) => h === "is_pii_hint" || h === "sensitivityhint" || h === "sensitivity_hint" || h === "sensitivity" || h === "pii_hint" || h === "pii" || h === "hint"
  ) : 3;
  const idxPaths = hasHeader ? firstCells.findIndex(
    (h) => h === "jsonpaths" || h === "json_paths" || h === "paths"
  ) : 5;
  const startRow = hasHeader ? 1 : 0;
  const columns = [];
  for (let i = startRow; i < lines.length; i += 1) {
    const cells = splitCsvLine(lines[i], delimiter);
    const tableName = (cells[idxTable >= 0 ? idxTable : 0] ?? "").trim();
    const columnName = (cells[idxCol >= 0 ? idxCol : 1] ?? "").trim();
    if (!tableName || !columnName) continue;
    const dataType = idxType >= 0 ? (cells[idxType] ?? "").trim() : "";
    const foreignKeyGroup = idxFk >= 0 ? (cells[idxFk] ?? "").trim() : "";
    const sensitivityHint = idxHint >= 0 ? (cells[idxHint] ?? "").trim() : "";
    const rawPaths = idxPaths >= 0 ? (cells[idxPaths] ?? "").trim() : "";
    const jsonPaths = rawPaths ? rawPaths.split("|").map((p) => p.trim()).filter(Boolean) : void 0;
    columns.push({
      tableName,
      columnName,
      dataType: dataType || void 0,
      foreignKeyGroup: foreignKeyGroup || void 0,
      sensitivityHint: sensitivityHint || void 0,
      jsonPaths
    });
  }
  return columns;
}
function parseSqlDdlMetadata(raw) {
  const columns = [];
  const headerRegex = /CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([A-Za-z0-9_.\[\]"`]+)\s*\(/gi;
  let match;
  while ((match = headerRegex.exec(raw)) !== null) {
    const tableName = match[1].replace(/[\[\]"`]/g, "").trim();
    const openIdx = headerRegex.lastIndex - 1;
    let depth = 0;
    let closeIdx = -1;
    for (let i = openIdx; i < raw.length; i += 1) {
      const ch = raw[i];
      if (ch === "(") depth += 1;
      else if (ch === ")") {
        depth -= 1;
        if (depth === 0) {
          closeIdx = i;
          break;
        }
      }
    }
    if (closeIdx === -1) continue;
    const body = raw.slice(openIdx + 1, closeIdx);
    headerRegex.lastIndex = closeIdx + 1;
    const fkByColumn = /* @__PURE__ */ new Map();
    const fkConstraintRegex = /FOREIGN\s+KEY\s*\(([^)]+)\)\s*REFERENCES\s+([A-Za-z0-9_.\[\]"`]+)\s*\(([^)]+)\)/gi;
    let fkMatch;
    while ((fkMatch = fkConstraintRegex.exec(body)) !== null) {
      const localCol = fkMatch[1].replace(/[\[\]"`]/g, "").trim().toLowerCase();
      const refTable = fkMatch[2].replace(/[\[\]"`]/g, "").trim();
      const refCol = fkMatch[3].replace(/[\[\]"`]/g, "").trim();
      fkByColumn.set(localCol, `${refTable}.${refCol}`);
    }
    const lines = body.split(/\r?\n/);
    for (const line of lines) {
      const cleaned = line.replace(/--.*$/, "").trim().replace(/,$/, "");
      if (!cleaned || /^(CONSTRAINT|PRIMARY\s+KEY|FOREIGN\s+KEY|UNIQUE|CHECK|INDEX|KEY\s+)\b/i.test(
        cleaned
      )) {
        continue;
      }
      const colMatch = cleaned.match(
        /^([A-Za-z0-9_\[\]"`]+)\s+([A-Za-z0-9_]+(?:\s*\([^)]*\))?)/
      );
      if (!colMatch) continue;
      const columnName = colMatch[1].replace(/[\[\]"`]/g, "").trim();
      const dataType = colMatch[2].trim();
      const inlineRef = cleaned.match(
        /REFERENCES\s+([A-Za-z0-9_.\[\]"]+)\s*\(([^)]+)\)/i
      );
      let foreignKeyGroup = fkByColumn.get(columnName.toLowerCase());
      if (!foreignKeyGroup && inlineRef) {
        const refTable = inlineRef[1].replace(/[\[\]"]/g, "").trim();
        const refCol = inlineRef[2].replace(/[\[\]"]/g, "").trim();
        foreignKeyGroup = `${refTable}.${refCol}`;
      }
      columns.push({
        tableName,
        columnName,
        dataType,
        foreignKeyGroup
      });
    }
  }
  const referencedTargets = new Set(
    columns.map((c) => c.foreignKeyGroup).filter((g) => Boolean(g))
  );
  for (const col of columns) {
    const fullRef = `${col.tableName}.${col.columnName}`;
    for (const target of referencedTargets) {
      if (target.toLowerCase() === fullRef.toLowerCase()) {
        col.foreignKeyGroup = target;
      }
    }
  }
  return columns;
}
function parseSchemaMetadataInput(raw) {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { columns: [], format: "empty" };
  }
  if (trimmed.startsWith("[") || trimmed.startsWith("{")) {
    try {
      const parsed = JSON.parse(trimmed);
      const obj = !Array.isArray(parsed) && parsed && typeof parsed === "object" ? parsed : null;
      let rawColumnsList = [];
      if (Array.isArray(parsed)) {
        rawColumnsList = parsed;
      } else if (obj) {
        if (Array.isArray(obj.columns)) {
          rawColumnsList = obj.columns;
        } else if (typeof obj.columns === "string" && obj.columns.trim()) {
          const nested = JSON.parse(obj.columns);
          if (Array.isArray(nested)) {
            rawColumnsList = nested;
          }
        }
      }
      const columns = rawColumnsList.map(normalizeJsonRecord).filter((item) => item !== null);
      if (columns.length === 0) {
        const mongoCols = extractColumnsFromMongoJsonSchema(parsed);
        if (mongoCols.length > 0) {
          return {
            columns: mongoCols,
            detectedDialect: "mongodb",
            format: "json"
          };
        }
        return {
          columns: [],
          format: "json",
          error: "No valid table/column objects found in JSON payload."
        };
      }
      const explicitDialect = obj?.dialect === "mssql" || obj?.dialect === "postgres" || obj?.dialect === "mysql" || obj?.dialect === "oracle" || obj?.dialect === "mongodb" ? obj.dialect : obj?.dialect === "mariadb" ? "mysql" : void 0;
      const emailDomain = typeof obj?.emailDomain === "string" && obj.emailDomain.trim() ? obj.emailDomain.trim() : void 0;
      const strictPiiGuard = typeof obj?.strictPiiGuard === "boolean" ? obj.strictPiiGuard : void 0;
      const hmacSecretEnv = typeof obj?.hmacSecretEnv === "string" && obj.hmacSecretEnv.trim() ? obj.hmacSecretEnv.trim() : void 0;
      return {
        columns,
        detectedDialect: explicitDialect ?? detectDialectFromColumns(columns),
        emailDomain,
        strictPiiGuard,
        hmacSecretEnv,
        format: "json"
      };
    } catch {
      return {
        columns: [],
        format: "json",
        error: "Malformed JSON metadata payload."
      };
    }
  }
  if (/CREATE\s+TABLE\b/i.test(trimmed)) {
    const columns = parseSqlDdlMetadata(trimmed);
    if (columns.length > 0) {
      const detectedDialect = /\b(?:VARCHAR2|NVARCHAR2|CLOB|SYSTIMESTAMP)\b/i.test(trimmed) ? "oracle" : /`[^`]+`/.test(trimmed) || /\bAUTO_INCREMENT\b/i.test(trimmed) ? "mysql" : detectDialectFromColumns(columns);
      return {
        columns,
        detectedDialect,
        format: "sql"
      };
    }
  }
  const csvCols = parseCsvMetadata(trimmed);
  if (csvCols.length > 0) {
    return {
      columns: csvCols,
      detectedDialect: detectDialectFromColumns(csvCols),
      format: "csv"
    };
  }
  return {
    columns: [],
    format: "csv",
    error: "Could not detect valid JSON, CSV, or SQL CREATE TABLE metadata."
  };
}
function parseSchemaImportText(rawText) {
  const trimmed = rawText.trim();
  if (!trimmed) {
    throw new Error("EMPTY_INPUT");
  }
  if (!trimmed.startsWith("{") && !trimmed.startsWith("[") && !/CREATE\s+TABLE\b/i.test(trimmed)) {
    const nonCommentLines = trimmed.split(/\r?\n/).map((l) => l.trim()).filter((l) => l.length > 0 && !l.startsWith("#"));
    if (nonCommentLines.length === 0) {
      throw new Error("EMPTY_CSV");
    }
  }
  const result = parseSchemaMetadataInput(trimmed);
  if (result.error || result.format === "empty") {
    throw new Error(result.error ?? "EMPTY_INPUT");
  }
  return {
    dialect: result.detectedDialect,
    emailDomain: result.emailDomain,
    strictPiiGuard: result.strictPiiGuard,
    hmacSecretEnv: result.hmacSecretEnv,
    format: result.format,
    columns: result.columns
  };
}
function escapeYamlDoubleQuoted(raw) {
  return raw.replace(/[\r\n]/g, "").trim().replace(/\\/g, "\\\\").replace(/"/g, '\\"');
}
function formatYamlKey(rawKey) {
  const sanitized = rawKey.replace(/[\r\n]/g, "").trim();
  if (/^[A-Za-z0-9_.-]+$/.test(sanitized)) {
    return sanitized;
  }
  return `"${escapeYamlDoubleQuoted(sanitized)}"`;
}
function sanitizeYamlComment(value) {
  return value.replace(/[\r\n]+/g, " ").trim();
}
function renderStrategyBlockLines(params) {
  const {
    indent,
    strategy,
    safeDomain,
    reviewComment,
    whenExpr,
    dateShift,
    numericJitter,
    jsonPaths,
    includeReviewComments,
    emptyJsonPathsComment
  } = params;
  const lines = [`${indent}strategy: ${strategy}${reviewComment}`];
  if (strategy === "hmac_email") {
    lines.push(`${indent}domain: "${safeDomain}"`);
  } else if (strategy === "date_shift") {
    const ds = dateShift ?? {};
    if (ds.shiftGroup?.trim()) {
      lines.push(
        `${indent}shift_group: "${escapeYamlDoubleQuoted(ds.shiftGroup.trim())}"`
      );
    }
    if (typeof ds.minDays === "number") {
      lines.push(`${indent}min_days: ${ds.minDays}`);
    }
    if (typeof ds.maxDays === "number") {
      lines.push(`${indent}max_days: ${ds.maxDays}`);
    }
    if (typeof ds.preserveTimeOfDay === "boolean") {
      lines.push(`${indent}preserve_time_of_day: ${ds.preserveTimeOfDay}`);
    }
  } else if (strategy === "numeric_jitter") {
    const nj = numericJitter ?? { mode: "percent", percentRange: 10 };
    lines.push(`${indent}mode: ${nj.mode}`);
    if (nj.mode === "percent" && typeof nj.percentRange === "number") {
      lines.push(`${indent}percent_range: ${nj.percentRange}`);
    }
    if (nj.mode === "fixed" && typeof nj.fixedDelta === "number") {
      lines.push(`${indent}fixed_delta: ${nj.fixedDelta}`);
    }
    if (typeof nj.minValue === "number") {
      lines.push(`${indent}min_value: ${nj.minValue}`);
    }
    if (typeof nj.decimals === "number") {
      lines.push(`${indent}decimals: ${nj.decimals}`);
    }
  } else if (strategy === "json_mask") {
    lines.push(`${indent}paths:`);
    const activePaths = (jsonPaths ?? []).filter(
      (p) => p.path.trim().length > 0
    );
    if (activePaths.length === 0) {
      lines.push(
        `${indent}  ${emptyJsonPathsComment ?? "# Add at least one JSON path (e.g. customer.email)"}`
      );
    } else {
      for (const pRule of activePaths) {
        const safePath = escapeYamlDoubleQuoted(pRule.path.trim());
        const pReview = includeReviewComments && pRule.needsReview ? ` # REVIEW_REQUIRED: ${sanitizeYamlComment(
          pRule.reviewReason ?? "Verify path"
        )}` : "";
        if (pRule.strategy === "hmac_email") {
          lines.push(
            `${indent}  "${safePath}": { strategy: hmac_email, domain: "${safeDomain}" }${pReview}`
          );
        } else {
          lines.push(
            `${indent}  "${safePath}": { strategy: ${pRule.strategy} }${pReview}`
          );
        }
      }
    }
  }
  if (whenExpr && whenExpr.trim().length > 0) {
    lines.push(`${indent}when: "${escapeYamlDoubleQuoted(whenExpr.trim())}"`);
  }
  return lines;
}
function renderColumnYamlLines(col, options) {
  const { safeDomain, includeReviewComments, emptyJsonPathsComment } = options;
  const key = formatYamlKey(col.columnName);
  const rawReason = col.reviewReason ?? ("reason" in col && typeof col.reason === "string" ? col.reason : void 0) ?? "Verify before rollout";
  const reviewSuffix = includeReviewComments && col.needsReview ? ` # REVIEW_REQUIRED: ${sanitizeYamlComment(rawReason)}` : "";
  const hasComplexConfig = col.strategy === "json_mask" || col.strategy === "date_shift" || col.strategy === "numeric_jitter" || Boolean(col.when && col.when.trim().length > 0);
  if (hasComplexConfig) {
    return [
      `      ${key}:`,
      ...renderStrategyBlockLines({
        indent: "        ",
        strategy: col.strategy,
        safeDomain,
        reviewComment: reviewSuffix,
        whenExpr: col.when,
        dateShift: col.dateShift,
        numericJitter: col.numericJitter,
        jsonPaths: col.jsonPaths,
        includeReviewComments,
        emptyJsonPathsComment
      })
    ];
  }
  if (col.strategy === "hmac_email") {
    return [
      `      ${key}: { strategy: hmac_email, domain: "${safeDomain}" }${reviewSuffix}`
    ];
  }
  return [`      ${key}: { strategy: ${col.strategy} }${reviewSuffix}`];
}
function buildMaskingYaml(options) {
  const {
    dialect,
    strictPiiGuard,
    hmacSecretEnv = "PGVEIL_HMAC_SECRET",
    hmacKeyId,
    stagingEmailDomain,
    subsettingEnabled = false,
    subsettingRatio = 15,
    includeReviewComments = true,
    tables,
    emptyTablesComment,
    emptyColumnsComment,
    emptyJsonPathsComment,
    trailingNewline = false
  } = options;
  const safeSecretEnv = hmacSecretEnv.replace(/[\r\n]/g, "").trim() || "PGVEIL_HMAC_SECRET";
  const safeDomain = escapeYamlDoubleQuoted(stagingEmailDomain) || "staging.example.eu";
  const lines = [
    `version: "1"`,
    `dialect: ${dialect}`,
    `strict_pii_guard: ${strictPiiGuard ? "true" : "false"}`,
    ``,
    `crypto:`,
    `  hmac_secret_env: ${safeSecretEnv}`
  ];
  if (hmacKeyId && hmacKeyId.trim().length > 0) {
    lines.push(
      `  hmac_key_id: "${escapeYamlDoubleQuoted(hmacKeyId.trim())}"`
    );
  }
  if (subsettingEnabled) {
    const rootTable = dialect === "mssql" ? "dbo.Orders" : "public.orders";
    const whereClause = dialect === "mssql" ? "CreatedAt >= DATEADD(day, -90, SYSUTCDATETIME())" : "created_at >= NOW() - INTERVAL '90 days'";
    lines.push(
      ``,
      `subsetting:`,
      `  enabled: true`,
      `  roots:`,
      `    - table: ${rootTable}`,
      `      where: "${whereClause}"`,
      `      sample_ratio: ${(subsettingRatio / 100).toFixed(2)}`
    );
  }
  lines.push(``, `tables:`);
  const validTables = tables.filter((tbl) => tbl.tableName.trim().length > 0);
  if (validTables.length === 0) {
    if (emptyTablesComment) {
      lines.push(`  ${emptyTablesComment}`);
    }
    const output2 = lines.join("\n");
    return trailingNewline ? `${output2}
` : output2;
  }
  for (const table of validTables) {
    lines.push(`  ${formatYamlKey(table.tableName)}:`);
    lines.push(`    columns:`);
    const validCols = table.columns.filter(
      (col) => col.columnName.trim().length > 0
    );
    if (validCols.length === 0) {
      if (emptyColumnsComment) {
        lines.push(`      ${emptyColumnsComment}`);
      }
      continue;
    }
    for (const col of validCols) {
      lines.push(
        ...renderColumnYamlLines(col, {
          safeDomain,
          includeReviewComments,
          emptyJsonPathsComment
        })
      );
    }
  }
  const output = lines.join("\n");
  return trailingNewline ? `${output}
` : output;
}

// src/utils/maskingPolicyValidator.ts
var DATE_LIKE_TYPE_PATTERN = /\b(date|time|timestamp|timestamptz|datetime|datetime2|datetimeoffset|smalldatetime)\b/i;
var NUMERIC_LIKE_TYPE_PATTERN = /\b(int|int2|int4|int8|smallint|tinyint|bigint|numeric|decimal|real|float|double|money|smallmoney)\b/i;
var UNSAFE_SQL_PATTERN = /\b(drop|delete|truncate|alter|create|insert|update|grant|revoke|exec|execute|xp_cmdshell|union)\b|;|--|\/\*/i;
var SQL_KEYWORDS_AND_LITERALS = /* @__PURE__ */ new Set([
  "and",
  "or",
  "not",
  "null",
  "is",
  "like",
  "ilike",
  "in",
  "true",
  "false",
  "between",
  "case",
  "when",
  "then",
  "else",
  "end"
]);
function extractReferencedIdentifiers(expr) {
  const withoutLiterals = expr.replace(/'(?:''|[^'])*'/g, " ").replace(/"(?:""|[^"])*"/g, " ");
  const matches = withoutLiterals.match(/\b[a-zA-Z_][a-zA-Z0-9_]*\b/g) ?? [];
  return matches.filter((token) => {
    const lower = token.toLowerCase();
    if (SQL_KEYWORDS_AND_LITERALS.has(lower)) return false;
    if (/^\d+(\.\d+)?$/.test(token)) return false;
    return true;
  });
}
function validateWhenExpression(params) {
  const { whenExpr, tableName, columnName, path: path2, knownColumns, issues } = params;
  const trimmed = whenExpr.trim();
  if (!trimmed) {
    issues.push({
      code: "WHEN_EMPTY_EXPRESSION",
      severity: "error",
      tableName,
      columnName,
      path: path2,
      message: `Clauza 'when' este goal\u0103 pe ${tableName}.${columnName}${path2 ? ` (${path2})` : ""}.`
    });
    return;
  }
  if (UNSAFE_SQL_PATTERN.test(trimmed)) {
    issues.push({
      code: "WHEN_UNSAFE_SQL_TOKEN",
      severity: "error",
      tableName,
      columnName,
      path: path2,
      message: `Clauza 'when' pe ${tableName}.${columnName}${path2 ? ` (${path2})` : ""} con\u021Bine construc\u021Bii SQL nepermise: "${trimmed}".`
    });
  }
  if (knownColumns && knownColumns.size > 0) {
    const refs = extractReferencedIdentifiers(trimmed);
    for (const ref of refs) {
      if (!knownColumns.has(ref.toLowerCase())) {
        issues.push({
          code: "WHEN_UNKNOWN_COLUMN",
          severity: "warning",
          tableName,
          columnName,
          path: path2,
          message: `Coloana "${ref}" din expresia 'when' pe ${tableName}.${columnName}${path2 ? ` (${path2})` : ""} nu a fost g\u0103sit\u0103 \xEEn metadatele tabelului.`
        });
      }
    }
  }
}
function validateDateShiftConfig(params) {
  const { config, tableName, columnName, path: path2, dataType, issues } = params;
  const cfg = config ?? {};
  if (!path2 && dataType && !DATE_LIKE_TYPE_PATTERN.test(dataType)) {
    issues.push({
      code: "DATE_SHIFT_INCOMPATIBLE_TYPE",
      severity: "error",
      tableName,
      columnName,
      path: path2,
      message: `Strategia 'date_shift' pe ${tableName}.${columnName} nu este compatibil\u0103 cu tipul "${dataType}".`
    });
  }
  if (typeof cfg.minDays === "number" && typeof cfg.maxDays === "number" && cfg.minDays > cfg.maxDays) {
    issues.push({
      code: "DATE_SHIFT_INVALID_RANGE",
      severity: "error",
      tableName,
      columnName,
      path: path2,
      message: `Interval invalid 'date_shift' pe ${tableName}.${columnName}${path2 ? ` (${path2})` : ""}: minDays (${cfg.minDays}) > maxDays (${cfg.maxDays}).`
    });
  }
  const maxAbsDays = Math.max(
    Math.abs(cfg.minDays ?? 0),
    Math.abs(cfg.maxDays ?? 0)
  );
  if (maxAbsDays > 36500) {
    issues.push({
      code: "DATE_SHIFT_EXTREME_WINDOW",
      severity: "warning",
      tableName,
      columnName,
      path: path2,
      message: `Deplasarea 'date_shift' pe ${tableName}.${columnName}${path2 ? ` (${path2})` : ""} dep\u0103\u0219e\u0219te 100 de ani (${maxAbsDays} zile).`
    });
  }
}
function validateNumericJitterConfig(params) {
  const { config, tableName, columnName, path: path2, dataType, issues } = params;
  if (!path2 && dataType && !NUMERIC_LIKE_TYPE_PATTERN.test(dataType)) {
    issues.push({
      code: "NUMERIC_JITTER_INCOMPATIBLE_TYPE",
      severity: "error",
      tableName,
      columnName,
      path: path2,
      message: `Strategia 'numeric_jitter' pe ${tableName}.${columnName} nu este compatibil\u0103 cu tipul "${dataType}".`
    });
  }
  if (!config) {
    issues.push({
      code: "NUMERIC_JITTER_MISSING_DELTA",
      severity: "error",
      tableName,
      columnName,
      path: path2,
      message: `Lipse\u0219te configura\u021Bia 'numericJitter' pentru ${tableName}.${columnName}${path2 ? ` (${path2})` : ""}.`
    });
    return;
  }
  if (config.mode === "percent") {
    if (typeof config.percentRange !== "number" || config.percentRange <= 0) {
      issues.push({
        code: "NUMERIC_JITTER_MISSING_DELTA",
        severity: "error",
        tableName,
        columnName,
        path: path2,
        message: `Pentru 'numeric_jitter' (mode: "percent") pe ${tableName}.${columnName}${path2 ? ` (${path2})` : ""}, percentRange trebuie s\u0103 fie > 0.`
      });
    } else if (config.percentRange > 100) {
      issues.push({
        code: "NUMERIC_JITTER_INVALID_BOUNDS",
        severity: "warning",
        tableName,
        columnName,
        path: path2,
        message: `percentRange (${config.percentRange}%) pe ${tableName}.${columnName}${path2 ? ` (${path2})` : ""} dep\u0103\u0219e\u0219te 100%.`
      });
    }
  } else if (config.mode === "fixed") {
    if (typeof config.fixedDelta !== "number" || config.fixedDelta <= 0) {
      issues.push({
        code: "NUMERIC_JITTER_MISSING_DELTA",
        severity: "error",
        tableName,
        columnName,
        path: path2,
        message: `Pentru 'numeric_jitter' (mode: "fixed") pe ${tableName}.${columnName}${path2 ? ` (${path2})` : ""}, fixedDelta trebuie s\u0103 fie > 0.`
      });
    }
  }
  if (typeof config.decimals === "number" && config.decimals < 0) {
    issues.push({
      code: "NUMERIC_JITTER_INVALID_BOUNDS",
      severity: "error",
      tableName,
      columnName,
      path: path2,
      message: `Valoarea 'decimals' (${config.decimals}) pe ${tableName}.${columnName}${path2 ? ` (${path2})` : ""} nu poate fi negativ\u0103.`
    });
  }
}
function validateMaskingPolicyRules(options) {
  const { tables, schemaColumnsByTable = {} } = options;
  const issues = [];
  const shiftGroupRanges = /* @__PURE__ */ new Map();
  const recordRule = (params) => {
    const {
      tableName,
      columnName,
      path: path2,
      strategy,
      when,
      dateShift,
      numericJitter,
      dataType,
      knownColumns
    } = params;
    if (strategy === "date_shift") {
      validateDateShiftConfig({
        config: dateShift,
        tableName,
        columnName,
        path: path2,
        dataType,
        issues
      });
      const groupName = dateShift?.shiftGroup?.trim();
      if (groupName) {
        const list = shiftGroupRanges.get(groupName) ?? [];
        list.push({
          tableName,
          columnName,
          path: path2,
          minDays: dateShift?.minDays,
          maxDays: dateShift?.maxDays
        });
        shiftGroupRanges.set(groupName, list);
      }
    }
    if (strategy === "numeric_jitter") {
      validateNumericJitterConfig({
        config: numericJitter,
        tableName,
        columnName,
        path: path2,
        dataType,
        issues
      });
    }
    if (typeof when === "string") {
      validateWhenExpression({
        whenExpr: when,
        tableName,
        columnName,
        path: path2,
        knownColumns,
        issues
      });
    }
  };
  const normalizedSchemaColumns = /* @__PURE__ */ new Map();
  for (const [rawTableKey, cols] of Object.entries(schemaColumnsByTable)) {
    normalizedSchemaColumns.set(rawTableKey.trim().toLowerCase(), cols);
  }
  for (const table of tables) {
    const tableKey = table.tableName.trim().toLowerCase();
    const schemaCols = normalizedSchemaColumns.get(tableKey) ?? [];
    const dataTypeByCol = /* @__PURE__ */ new Map();
    const schemaColNames = /* @__PURE__ */ new Set();
    const knownColumns = /* @__PURE__ */ new Set();
    for (const sc of schemaCols) {
      const cLower = sc.columnName.trim().toLowerCase();
      schemaColNames.add(cLower);
      knownColumns.add(cLower);
      if (sc.dataType) {
        dataTypeByCol.set(cLower, sc.dataType);
      }
    }
    for (const col of table.columns) {
      const colLower = col.columnName.trim().toLowerCase();
      if (colLower) knownColumns.add(colLower);
    }
    for (const col of table.columns) {
      const colLower = col.columnName.trim().toLowerCase();
      if (schemaColNames.size > 0 && colLower && !schemaColNames.has(colLower)) {
        issues.push({
          code: "POLICY_COLUMN_NOT_IN_SCHEMA",
          severity: "warning",
          tableName: table.tableName,
          columnName: col.columnName,
          message: `Coloana "${col.columnName}" din politica ${table.tableName} nu a fost g\u0103sit\u0103 \xEEn schema tabelului.`
        });
      }
      recordRule({
        tableName: table.tableName,
        columnName: col.columnName,
        strategy: col.strategy,
        when: col.when,
        dateShift: col.dateShift,
        numericJitter: col.numericJitter,
        dataType: dataTypeByCol.get(colLower),
        knownColumns
      });
      if (col.strategy === "json_mask") {
        const paths = col.jsonPaths ?? [];
        if (paths.length === 0) {
          issues.push({
            code: "JSON_MASK_NO_PATHS",
            severity: "warning",
            tableName: table.tableName,
            columnName: col.columnName,
            message: `Coloana 'json_mask' pe ${table.tableName}.${col.columnName} nu are nicio cale JSON definit\u0103 \xEEn jsonPaths.`
          });
        } else {
          const seenPaths = /* @__PURE__ */ new Set();
          for (const jp of paths) {
            const trimmedPath = jp.path.trim();
            if (!trimmedPath) {
              issues.push({
                code: "JSON_PATH_EMPTY",
                severity: "error",
                tableName: table.tableName,
                columnName: col.columnName,
                path: jp.path,
                message: `Exist\u0103 o cale JSON goal\u0103 \xEEn jsonPaths pe ${table.tableName}.${col.columnName}.`
              });
              continue;
            }
            const normalizedPath = trimmedPath.toLowerCase();
            if (seenPaths.has(normalizedPath)) {
              issues.push({
                code: "JSON_PATH_DUPLICATE",
                severity: "error",
                tableName: table.tableName,
                columnName: col.columnName,
                path: trimmedPath,
                message: `Calea JSON "${trimmedPath}" este duplicat\u0103 pe ${table.tableName}.${col.columnName}.`
              });
            } else {
              seenPaths.add(normalizedPath);
            }
            recordRule({
              tableName: table.tableName,
              columnName: col.columnName,
              path: trimmedPath,
              strategy: jp.strategy,
              when: jp.when,
              dateShift: jp.dateShift,
              numericJitter: jp.numericJitter,
              knownColumns
            });
          }
        }
      }
    }
  }
  for (const [groupName, members] of shiftGroupRanges.entries()) {
    if (members.length < 2) continue;
    const reference = members[0];
    for (let i = 1; i < members.length; i += 1) {
      const current = members[i];
      if (current.minDays !== reference.minDays || current.maxDays !== reference.maxDays) {
        issues.push({
          code: "DATE_SHIFT_GROUP_MISMATCH",
          severity: "warning",
          tableName: current.tableName,
          columnName: current.columnName,
          path: current.path,
          message: `Coloana ${current.tableName}.${current.columnName}${current.path ? ` (${current.path})` : ""} are intervalul [${current.minDays ?? "?"}, ${current.maxDays ?? "?"}] diferit de [${reference.minDays ?? "?"}, ${reference.maxDays ?? "?"}] \xEEn shift_group "${groupName}".`
        });
      }
    }
  }
  const errors = issues.filter((i) => i.severity === "error");
  const warnings = issues.filter((i) => i.severity === "warning");
  return {
    valid: errors.length === 0,
    errors,
    warnings,
    issues
  };
}

// src/utils/sqlDdlToMaskingYaml.ts
var CONSTRAINT_STARTERS = [
  "CONSTRAINT ",
  "PRIMARY KEY",
  "FOREIGN KEY",
  "UNIQUE ",
  "UNIQUE(",
  "CHECK ",
  "CHECK(",
  "EXCLUDE ",
  "INDEX ",
  "KEY "
];
function stripSqlComments(rawSql) {
  const withoutBlockComments = rawSql.replace(/\/\*[\s\S]*?\*\//g, " ");
  return withoutBlockComments.split(/\r?\n/).map((line) => line.replace(/--.*$/, "")).join("\n");
}
function unquoteIdentifier(rawIdent) {
  return rawIdent.trim().replace(/^\[|\]$/g, "").replace(/^"|"$/g, "").replace(/^`|`$/g, "").trim();
}
function normalizeQualifiedTableName(rawTable, dialect) {
  const parts = rawTable.split(".").map((part) => unquoteIdentifier(part)).filter(Boolean);
  if (parts.length >= 2) {
    return `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  }
  const defaultSchema = dialect === "mssql" ? "dbo" : dialect === "mysql" ? "app" : "public";
  return `${defaultSchema}.${parts[0] || "unknown_table"}`;
}
function splitTopLevelCommas(body) {
  const chunks = [];
  let current = "";
  let depth = 0;
  let inSingleQuote = false;
  let inDoubleQuote = false;
  for (let i = 0; i < body.length; i += 1) {
    const ch = body[i];
    const prev = i > 0 ? body[i - 1] : "";
    if (ch === "'" && !inDoubleQuote && prev !== "\\") {
      inSingleQuote = !inSingleQuote;
      current += ch;
      continue;
    }
    if (ch === '"' && !inSingleQuote && prev !== "\\") {
      inDoubleQuote = !inDoubleQuote;
      current += ch;
      continue;
    }
    if (!inSingleQuote && !inDoubleQuote) {
      if (ch === "(") {
        depth += 1;
      } else if (ch === ")") {
        depth = Math.max(0, depth - 1);
      } else if (ch === "," && depth === 0) {
        chunks.push(current.trim());
        current = "";
        continue;
      }
    }
    current += ch;
  }
  if (current.trim().length > 0) {
    chunks.push(current.trim());
  }
  return chunks;
}
function classifySqlColumnPii(columnName, dataType) {
  const col = columnName.toLowerCase();
  const type = dataType.toLowerCase();
  if (col === "ssn" || col === "cnp" || col.includes("national_id") || col.includes("nationalid") || col.includes("tax_id") || col.includes("taxid") || col.includes("passport") || col.includes("driver_license") || col.includes("driverlicense") || col === "nin" || col.endsWith("_nin")) {
    return {
      piiCategory: "ssn",
      strategy: "redact",
      confidence: "high",
      reason: "Government or tax ID column match"
    };
  }
  if (col === "id" || col.endsWith("_id") || col.endsWith("id") && (type.includes("int") || type.includes("uuid") || type.includes("uniqueidentifier") || col === "customerid" || col === "userid" || col === "invoiceid" || col === "tenantid")) {
    return {
      piiCategory: "identifier",
      strategy: "keep",
      confidence: "high",
      reason: "Primary or foreign key identifier"
    };
  }
  if (col.includes("email") || col === "mail" || col.endsWith("_mail") || col.endsWith("emailaddress")) {
    return {
      piiCategory: "email",
      strategy: "hmac_email",
      confidence: "high",
      reason: "Email column name match"
    };
  }
  if (col.includes("phone") || col.includes("mobile") || col.includes("tel") || col.endsWith("phonenumber")) {
    return {
      piiCategory: "phone",
      strategy: "synthetic_phone",
      confidence: "high",
      reason: "Phone/mobile column name match"
    };
  }
  if (col.includes("iban") || col.includes("bic") || col.includes("swift") || col.includes("card_number") || col.includes("cardnumber") || col.includes("cc_")) {
    return {
      piiCategory: "iban",
      strategy: "redact",
      confidence: "high",
      reason: "Payment or bank account identifier"
    };
  }
  if (col.includes("address") || col.includes("street") || col.includes("postal") || col.includes("zip") || col.includes("city")) {
    return {
      piiCategory: "address",
      strategy: "synthetic_text",
      confidence: "medium",
      reason: "Address/location column match"
    };
  }
  if (col.includes("name") || col.includes("surname") || col.includes("firstname") || col.includes("lastname") || col.includes("first_name") || col.includes("last_name")) {
    return {
      piiCategory: "name",
      strategy: "synthetic_text",
      confidence: "medium",
      reason: "Personal name column match"
    };
  }
  if (col.includes("amount") || col.includes("price") || col.includes("salary") || col.includes("balance") || col.includes("total") || type.includes("numeric") || type.includes("decimal") || type.includes("money")) {
    return {
      piiCategory: "financial",
      strategy: "numeric_jitter",
      confidence: "medium",
      reason: "Numeric/financial amount column"
    };
  }
  if (type.includes("date") || type.includes("time") || col.endsWith("_at") || col.endsWith("_date")) {
    return {
      piiCategory: "date",
      strategy: "date_shift",
      confidence: "low",
      reason: "Timestamp or date column"
    };
  }
  return {
    piiCategory: "other",
    strategy: "keep",
    confidence: "low",
    reason: "No PII heuristic matched; defaulted to keep"
  };
}
function parseSqlDdlToTables(rawSql, dialect) {
  const cleaned = stripSqlComments(rawSql);
  const createTableRegex = /CREATE\s+(?:TEMP(?:ORARY)?\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([^\s(]+)\s*\(/gi;
  const tables = [];
  let match;
  while ((match = createTableRegex.exec(cleaned)) !== null) {
    const rawTableName = match[1];
    const openParenIndex = match.index + match[0].length - 1;
    let depth = 0;
    let closeParenIndex = -1;
    let inSingleQuote = false;
    let inDoubleQuote = false;
    for (let i = openParenIndex; i < cleaned.length; i += 1) {
      const ch = cleaned[i];
      const prev = i > 0 ? cleaned[i - 1] : "";
      if (ch === "'" && !inDoubleQuote && prev !== "\\") {
        inSingleQuote = !inSingleQuote;
        continue;
      }
      if (ch === '"' && !inSingleQuote && prev !== "\\") {
        inDoubleQuote = !inDoubleQuote;
        continue;
      }
      if (!inSingleQuote && !inDoubleQuote) {
        if (ch === "(") {
          depth += 1;
        } else if (ch === ")") {
          depth -= 1;
          if (depth === 0) {
            closeParenIndex = i;
            break;
          }
        }
      }
    }
    if (closeParenIndex === -1) {
      continue;
    }
    const bodyContent = cleaned.slice(openParenIndex + 1, closeParenIndex);
    const items = splitTopLevelCommas(bodyContent);
    const columns = [];
    for (const item of items) {
      const trimmed = item.trim();
      if (!trimmed) {
        continue;
      }
      const upper = trimmed.toUpperCase();
      if (CONSTRAINT_STARTERS.some((prefix) => upper.startsWith(prefix))) {
        continue;
      }
      const tokenMatch = trimmed.match(
        /^(\[[^\]]+\]|"[^"]+"|`[^`]+`|[A-Za-z_][A-Za-z0-9_$]*)\s+([\s\S]+)$/
      );
      if (!tokenMatch) {
        continue;
      }
      const colName = unquoteIdentifier(tokenMatch[1]);
      const restDef = tokenMatch[2].trim();
      const beforeConstraints = restDef.replace(
        /\s+(?:NOT\s+NULL|NULL|PRIMARY\s+KEY|UNIQUE|DEFAULT\s+[\s\S]*|REFERENCES\s+[\s\S]*|CONSTRAINT\s+[\s\S]*|CHECK\s*\([\s\S]*|IDENTITY\s*\([^)]*\)|GENERATED\s+[\s\S]*|COLLATE\s+[\s\S]*)$/i,
        ""
      ).trim();
      const typeMatch = beforeConstraints.match(
        /^([A-Za-z0-9_]+(?:\s+(?:varying|precision|with\s+time\s+zone|without\s+time\s+zone))?(?:\s*\([^)]*\))?(?:\s+(?:with|without)\s+time\s+zone)?)/i
      );
      const cleanType = (typeMatch ? typeMatch[1] : beforeConstraints.split(/\s+/)[0] || "text").trim();
      const classification = classifySqlColumnPii(colName, cleanType);
      columns.push({
        name: colName,
        dataType: cleanType || "text",
        piiCategory: classification.piiCategory,
        strategy: classification.strategy,
        confidence: classification.confidence,
        reason: classification.reason
      });
    }
    tables.push({
      tableName: normalizeQualifiedTableName(rawTableName, dialect),
      columns
    });
  }
  return tables;
}

// src/utils/piiSchemaScanner.ts
function unquoteIdent(val) {
  return val.trim().replace(/^\[|\]$/g, "").replace(/^"|"$/g, "").replace(/^`|`$/g, "").trim();
}
function normalizeTable(raw, dialect) {
  const parts = raw.split(".").map((p) => unquoteIdent(p)).filter(Boolean);
  if (parts.length >= 2) {
    return `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  }
  const defaultSchema = dialect === "mssql" ? "dbo" : dialect === "oracle" ? "APP" : dialect === "mysql" || dialect === "mongodb" ? "app" : "public";
  return `${defaultSchema}.${parts[0] || "unknown_table"}`;
}
function isCsvHeaderRow(col0, col1) {
  const a = col0.toLowerCase();
  const b = col1.toLowerCase();
  return (a === "table_name" || a === "tablename" || a === "table") && (b === "column_name" || b === "columnname" || b === "column");
}
function parseSchemaInput(rawText, dialect) {
  const trimmed = rawText.trim();
  if (!trimmed) {
    return [];
  }
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      const parsed = JSON.parse(trimmed);
      const list = Array.isArray(parsed) ? parsed : typeof parsed === "object" && parsed !== null && Array.isArray(parsed.columns) ? parsed.columns : [];
      const results = [];
      for (const item of list) {
        if (typeof item !== "object" || item === null) {
          continue;
        }
        const rec = item;
        const tbl = typeof rec.tableName === "string" ? rec.tableName : typeof rec.table_name === "string" ? rec.table_name : "";
        const col = typeof rec.columnName === "string" ? rec.columnName : typeof rec.column_name === "string" ? rec.column_name : "";
        const dtype = typeof rec.dataType === "string" ? rec.dataType : typeof rec.data_type === "string" ? rec.data_type : "text";
        if (tbl && col) {
          results.push({
            tableName: normalizeTable(tbl, dialect),
            columnName: unquoteIdent(col),
            dataType: dtype
          });
        }
      }
      if (results.length > 0) {
        return results;
      }
      const mongoCols = extractColumnsFromMongoJsonSchema(parsed);
      if (mongoCols.length > 0) {
        return mongoCols;
      }
    } catch {
    }
  }
  const looksLikeMixedDottedOrCsv = /^\s*(?!CREATE\b)[A-Za-z0-9_[\]"`]+\.[A-Za-z0-9_[\]"`]+\.[A-Za-z0-9_[\]"`]+/im.test(
    trimmed
  ) || /^\s*[A-Za-z0-9_[\]"`.-]+,[A-Za-z0-9_[\]"`_-]+,[A-Za-z0-9_(\s,)]+\s*$/m.test(
    trimmed
  );
  if (!looksLikeMixedDottedOrCsv && /CREATE\s+(?:TEMP(?:ORARY)?\s+)?TABLE\b/i.test(trimmed)) {
    const ddlTables = parseSqlDdlToTables(trimmed, dialect);
    if (ddlTables.length > 0) {
      const ddlCols = ddlTables.flatMap(
        (tbl) => tbl.columns.map((col) => ({
          tableName: tbl.tableName,
          columnName: col.name,
          dataType: col.dataType
        }))
      );
      if (ddlCols.length > 0) {
        return ddlCols;
      }
    }
  }
  const lines = trimmed.split(/\r?\n/);
  const rows = [];
  for (const line of lines) {
    const clean = line.replace(/--.*$/, "").trim();
    if (!clean || clean.startsWith("CREATE TABLE") || clean === ");" || clean === ")" || /^(CONSTRAINT|PRIMARY KEY|FOREIGN KEY|UNIQUE|CHECK|INDEX)\b/i.test(clean)) {
      continue;
    }
    const withoutTrailingComma = clean.replace(/,\s*$/, "");
    if (withoutTrailingComma.includes(",")) {
      const csvParts = withoutTrailingComma.split(",").map((p) => unquoteIdent(p));
      if (csvParts.length >= 2 && csvParts[0] && csvParts[1]) {
        if (isCsvHeaderRow(csvParts[0], csvParts[1])) {
          continue;
        }
        rows.push({
          tableName: normalizeTable(csvParts[0], dialect),
          columnName: csvParts[1],
          dataType: csvParts.slice(2).join(",").trim() || "text"
        });
        continue;
      }
    }
    const dotMatch = withoutTrailingComma.match(
      /^([A-Za-z0-9_[\]"`]+(?:\.[A-Za-z0-9_[\]"`]+){1,2})(?:\s+(.+))?$/
    );
    if (dotMatch) {
      const fullPath = dotMatch[1];
      const dtype = (dotMatch[2] || "text").trim();
      const segs = fullPath.split(".").map((s) => unquoteIdent(s)).filter(Boolean);
      if (segs.length >= 2) {
        const colName = segs[segs.length - 1];
        const tblName = normalizeTable(segs.slice(0, -1).join("."), dialect);
        rows.push({
          tableName: tblName,
          columnName: colName,
          dataType: dtype
        });
      }
    }
  }
  return rows;
}
function scanColumnForPii(col) {
  const nameLower = col.columnName.toLowerCase();
  const typeLower = (col.dataType || "text").toLowerCase();
  if (nameLower.includes("password") || nameLower.includes("passwd") || nameLower.includes("secret") || nameLower.includes("token") || nameLower.includes("api_key") || nameLower.includes("private_key") || nameLower.includes("salt")) {
    return {
      ...col,
      dataType: col.dataType || "text",
      riskLevel: "high",
      riskScore: 95,
      category: "credential",
      recommendedStrategy: "redact",
      reason: "Authentication secret, hash, or token field"
    };
  }
  if (nameLower === "ssn" || nameLower === "cnp" || nameLower.includes("national_id") || nameLower.includes("nationalid") || nameLower.includes("tax_id") || nameLower.includes("taxid") || nameLower.includes("passport") || nameLower.includes("iban") || nameLower.includes("card_number") || nameLower.includes("cardnumber") || nameLower.includes("cvv")) {
    return {
      ...col,
      dataType: col.dataType || "text",
      riskLevel: "high",
      riskScore: 90,
      category: nameLower.includes("iban") || nameLower.includes("card") || nameLower.includes("cvv") ? "financial" : "identifier_gov",
      recommendedStrategy: "redact",
      reason: "High-sensitivity identity or financial account identifier"
    };
  }
  if (nameLower.includes("email") || nameLower === "mail" || nameLower.endsWith("_mail") || nameLower.endsWith("emailaddress")) {
    return {
      ...col,
      dataType: col.dataType || "varchar(255)",
      riskLevel: "high",
      riskScore: 85,
      category: "email",
      recommendedStrategy: "hmac_email",
      reason: "Direct personal contact email address"
    };
  }
  if (nameLower.includes("phone") || nameLower.includes("mobile") || nameLower.includes("tel") || nameLower.endsWith("phonenumber")) {
    return {
      ...col,
      dataType: col.dataType || "varchar(32)",
      riskLevel: "medium",
      riskScore: 70,
      category: "phone",
      recommendedStrategy: "synthetic_phone",
      reason: "Personal phone or mobile number"
    };
  }
  if (nameLower.includes("name") || nameLower.includes("surname") || nameLower.includes("first_name") || nameLower.includes("last_name") || nameLower.includes("address") || nameLower.includes("street") || nameLower.includes("postal") || nameLower.includes("zip")) {
    return {
      ...col,
      dataType: col.dataType || "text",
      riskLevel: "medium",
      riskScore: 65,
      category: nameLower.includes("address") || nameLower.includes("street") || nameLower.includes("postal") || nameLower.includes("zip") ? "address" : "name",
      recommendedStrategy: "synthetic_text",
      reason: "Personal name or physical address attribute"
    };
  }
  if (nameLower.includes("amount") || nameLower.includes("salary") || nameLower.includes("balance") || nameLower.includes("price") || typeLower.includes("numeric") || typeLower.includes("decimal") || typeLower.includes("money")) {
    return {
      ...col,
      dataType: col.dataType || "numeric(12,2)",
      riskLevel: "medium",
      riskScore: 55,
      category: "financial",
      recommendedStrategy: "numeric_jitter",
      reason: "Financial or numeric metric potentially sensitive in staging"
    };
  }
  if (nameLower === "id" || nameLower.endsWith("_id") || nameLower.endsWith("id") && (typeLower.includes("int") || typeLower.includes("uuid") || typeLower.includes("uniqueidentifier"))) {
    return {
      ...col,
      dataType: col.dataType || "bigint",
      riskLevel: "low",
      riskScore: 15,
      category: "identifier",
      recommendedStrategy: "keep",
      reason: "Key identifier; preserve for relational joins unless non-public"
    };
  }
  return {
    ...col,
    dataType: col.dataType || "text",
    riskLevel: "low",
    riskScore: 10,
    category: "other",
    recommendedStrategy: "keep",
    reason: "No direct PII pattern matched"
  };
}
function summarizeTableRisks(findings) {
  const map = /* @__PURE__ */ new Map();
  for (const f of findings) {
    const existing = map.get(f.tableName) ?? [];
    existing.push(f);
    map.set(f.tableName, existing);
  }
  const list = [];
  for (const [tableName, cols] of map.entries()) {
    const highRiskCount = cols.filter((c) => c.riskLevel === "high").length;
    const mediumRiskCount = cols.filter((c) => c.riskLevel === "medium").length;
    const lowRiskCount = cols.filter((c) => c.riskLevel === "low").length;
    const maxRiskLevel = highRiskCount > 0 ? "high" : mediumRiskCount > 0 ? "medium" : "low";
    const riskScore = Math.min(
      100,
      highRiskCount * 35 + mediumRiskCount * 15 + lowRiskCount * 2
    );
    list.push({
      tableName,
      totalColumns: cols.length,
      highRiskCount,
      mediumRiskCount,
      lowRiskCount,
      maxRiskLevel,
      riskScore
    });
  }
  return list.sort((a, b) => b.riskScore - a.riskScore);
}
function buildMarkdownRiskReport(findings, tableSummaries) {
  const highCount = findings.filter((f) => f.riskLevel === "high").length;
  const mediumCount = findings.filter((f) => f.riskLevel === "medium").length;
  const lowCount = findings.filter((f) => f.riskLevel === "low").length;
  const summaryLines = [
    `# PII Schema Risk Report`,
    ``,
    `- **Total columns scanned:** ${findings.length}`,
    `- **High risk:** ${highCount}`,
    `- **Medium risk:** ${mediumCount}`,
    `- **Low risk:** ${lowCount}`,
    ``,
    `## Table Risk Summary`,
    ``,
    `| Table | High Risk | Medium Risk | Low Risk | Max Risk | Score |`,
    `| :--- | :---: | :---: | :---: | :---: | :---: |`,
    ...tableSummaries.map(
      (t) => `| \`${t.tableName}\` | ${t.highRiskCount} | ${t.mediumRiskCount} | ${t.lowRiskCount} | **${t.maxRiskLevel.toUpperCase()}** | ${t.riskScore} |`
    ),
    ``,
    `## Flagged Columns (High & Medium Risk)`,
    ``,
    ...findings.filter((f) => f.riskLevel !== "low").map(
      (f) => `- **\`${f.tableName}.${f.columnName}\`** (${f.dataType}) \u2014 **${f.riskLevel.toUpperCase()}** [${f.category}] \u2192 \`${f.recommendedStrategy}\`: ${f.reason}`
    )
  ];
  return `${summaryLines.join("\n")}
`;
}
function buildJsonRiskReport(findings, tableSummaries, dialect) {
  const payload = {
    tool: "pgveil-pii-schema-scanner",
    dialect,
    summary: {
      totalColumns: findings.length,
      highRiskCount: findings.filter((f) => f.riskLevel === "high").length,
      mediumRiskCount: findings.filter((f) => f.riskLevel === "medium").length,
      lowRiskCount: findings.filter((f) => f.riskLevel === "low").length
    },
    tables: tableSummaries,
    findings
  };
  return `${JSON.stringify(payload, null, 2)}
`;
}

// src/utils/schemaDiffPolicy.ts
function normalizeKey(value) {
  return stripSqlIdentifierQuotes(value).toLowerCase();
}
function formatYamlKey2(rawKey) {
  const sanitized = rawKey.replace(/[\r\n]/g, "").trim();
  if (/^[A-Za-z0-9_.-]+$/.test(sanitized)) {
    return sanitized;
  }
  return `"${escapeYamlDoubleQuoted(sanitized)}"`;
}
function unquoteScalar(raw) {
  const trimmed = raw.trim();
  if (trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2) {
    return trimmed.slice(1, -1).replace(/\\"/g, '"').replace(/\\\\/g, "\\");
  }
  if (trimmed.startsWith("'") && trimmed.endsWith("'") && trimmed.length >= 2) {
    return trimmed.slice(1, -1).replace(/''/g, "'");
  }
  return trimmed;
}
function parseNumberScalar(raw) {
  const cleaned = raw.trim();
  if (!cleaned) return void 0;
  const num = Number(cleaned);
  return Number.isFinite(num) ? num : void 0;
}
function parseBooleanScalar(raw) {
  const lower = raw.trim().toLowerCase();
  if (lower === "true") return true;
  if (lower === "false") return false;
  return void 0;
}
function inferCategoryFromStrategy(strategy) {
  switch (strategy) {
    case "hmac_email":
      return "email";
    case "preserve_format_ro_cnp":
      return "ro_cnp";
    case "preserve_format_iban":
      return "iban";
    case "synthetic_full_name":
      return "full_name";
    case "preserve_format_phone":
      return "phone";
    case "hmac_uuid":
      return "uuid_id";
    case "date_shift":
      return "date_value";
    case "numeric_jitter":
      return "numeric_value";
    case "json_mask":
      return "json_payload";
    default:
      return "custom";
  }
}
function stripInlineYamlComment(rawLine) {
  return rawLine.replace(
    /(?:"(?:\\.|[^"\\])*"|'(?:''|[^'])*')|(?:^|\s)#.*$/g,
    (m) => m.startsWith('"') || m.startsWith("'") ? m : ""
  ).replace(/\s+$/, "");
}
function applyRuleProperty(target, key, rawVal, allowJsonMask) {
  if (key === "strategy") {
    const strat = unquoteScalar(rawVal).toLowerCase();
    if (allowJsonMask || strat !== "json_mask") {
      target.strategy = strat;
      target.piiCategory = inferCategoryFromStrategy(strat);
    }
  } else if (key === "when") {
    target.when = unquoteScalar(rawVal);
  } else if (key === "shift_group") {
    const ds = target.dateShift ?? {};
    ds.shiftGroup = unquoteScalar(rawVal);
    target.dateShift = ds;
  } else if (key === "min_days") {
    const ds = target.dateShift ?? {};
    ds.minDays = parseNumberScalar(rawVal);
    target.dateShift = ds;
  } else if (key === "max_days") {
    const ds = target.dateShift ?? {};
    ds.maxDays = parseNumberScalar(rawVal);
    target.dateShift = ds;
  } else if (key === "preserve_time_of_day") {
    const ds = target.dateShift ?? {};
    ds.preserveTimeOfDay = parseBooleanScalar(rawVal);
    target.dateShift = ds;
  } else if (key === "mode") {
    const nj = target.numericJitter ?? {
      mode: "percent"
    };
    const modeVal = unquoteScalar(rawVal).toLowerCase();
    nj.mode = modeVal === "fixed" ? "fixed" : "percent";
    target.numericJitter = nj;
  } else if (key === "percent_range") {
    const nj = target.numericJitter ?? {
      mode: "percent"
    };
    nj.percentRange = parseNumberScalar(rawVal);
    target.numericJitter = nj;
  } else if (key === "fixed_delta") {
    const nj = target.numericJitter ?? {
      mode: "fixed"
    };
    nj.fixedDelta = parseNumberScalar(rawVal);
    target.numericJitter = nj;
  } else if (key === "min_value") {
    const nj = target.numericJitter ?? {
      mode: "percent"
    };
    nj.minValue = parseNumberScalar(rawVal);
    target.numericJitter = nj;
  } else if (key === "decimals") {
    const nj = target.numericJitter ?? {
      mode: "percent"
    };
    nj.decimals = parseNumberScalar(rawVal);
    target.numericJitter = nj;
  }
}
function parseInlineObjectProperties(body, target, allowJsonMask) {
  let domain;
  const pairRegex = /\b([a-zA-Z0-9_]+)\s*:\s*("(?:\\.|[^"\\])*"|'(?:''|[^'])*'|[^,}]+)/g;
  for (const m of body.matchAll(pairRegex)) {
    const key = m[1].trim().toLowerCase();
    const rawVal = m[2].trim();
    if (key === "domain") {
      domain = unquoteScalar(rawVal);
    } else {
      applyRuleProperty(target, key, rawVal, allowJsonMask);
    }
  }
  return { domain };
}
function parseInlineJsonPathLine(trimmedLine, fallbackDomain) {
  const match = trimmedLine.match(
    /^("(?:\\.|[^"\\])*"|'(?:''|[^'])*'|[A-Za-z0-9_$.[\]-]+)\s*:\s*(.*)$/
  );
  if (!match) return null;
  const cleanPath = unquoteScalar(match[1]).trim();
  if (!cleanPath) return null;
  const rhs = match[2].trim();
  const rule = {
    id: createPolicyEntityId("jpath"),
    path: cleanPath,
    piiCategory: "custom",
    strategy: "nullify",
    needsReview: false
  };
  if (rhs.startsWith("{") && rhs.endsWith("}")) {
    const { domain } = parseInlineObjectProperties(
      rhs.slice(1, -1),
      rule,
      false
    );
    const resolvedDomain = domain ?? fallbackDomain;
    if (rule.strategy === "hmac_email" && resolvedDomain) {
      rule.reviewReason = `domain=${resolvedDomain}`;
    }
    return { rule, isBlockHeader: false };
  }
  if (rhs === "") {
    return { rule, isBlockHeader: true };
  }
  return null;
}
function parseExistingMaskingYaml(yamlText) {
  let dialect = "postgres";
  let emailDomain;
  let hmacKeyId;
  const tables = [];
  let currentTable = null;
  let currentColumn = null;
  let currentJsonPath = null;
  let inTablesBlock = false;
  let inColumnsBlock = false;
  let inJsonPathsBlock = false;
  const finalizeCurrentJsonPath = () => {
    if (!currentJsonPath) return;
    if (currentJsonPath.strategy === "date_shift" && !currentJsonPath.dateShift) {
      currentJsonPath.dateShift = {};
    }
    if (currentJsonPath.strategy === "numeric_jitter" && !currentJsonPath.numericJitter) {
      currentJsonPath.numericJitter = { mode: "percent" };
    }
    currentJsonPath = null;
  };
  const finalizeCurrentColumn = () => {
    finalizeCurrentJsonPath();
    if (!currentTable || !currentColumn) return;
    if (currentColumn.strategy === "date_shift" && !currentColumn.dateShift) {
      currentColumn.dateShift = {};
    }
    if (currentColumn.strategy === "numeric_jitter" && !currentColumn.numericJitter) {
      currentColumn.numericJitter = { mode: "percent" };
    }
    if (currentColumn.strategy === "json_mask" && !currentColumn.jsonPaths) {
      currentColumn.jsonPaths = [];
    }
    currentTable.columns.push(currentColumn);
    currentColumn = null;
    inJsonPathsBlock = false;
  };
  const lines = yamlText.split(/\r?\n/);
  for (const rawLine of lines) {
    const withoutComment = stripInlineYamlComment(rawLine);
    const trimmed = withoutComment.trim();
    if (!trimmed) continue;
    if (!/^\s/.test(withoutComment) && trimmed.startsWith("dialect:")) {
      const val = unquoteScalar(trimmed.slice("dialect:".length));
      if (val === "mssql" || val === "postgres" || val === "mysql" || val === "oracle" || val === "mongodb") {
        dialect = val;
      } else if (val === "mariadb") {
        dialect = "mysql";
      }
      continue;
    }
    if (!inTablesBlock && trimmed.startsWith("email_domain:")) {
      const val = unquoteScalar(trimmed.slice("email_domain:".length)).trim();
      if (val) {
        emailDomain = val;
      }
      continue;
    }
    if (!inTablesBlock && trimmed.startsWith("hmac_key_id:")) {
      const val = unquoteScalar(trimmed.slice("hmac_key_id:".length)).trim();
      if (val) {
        hmacKeyId = val;
      }
      continue;
    }
    const domainMatch = trimmed.match(
      /\bdomain:\s*("(?:\\.|[^"\\])*"|'(?:''|[^'])*'|[A-Za-z0-9.-]+)/
    );
    if (domainMatch) {
      const candidateDomain = unquoteScalar(domainMatch[1]).trim();
      if (candidateDomain) {
        emailDomain = candidateDomain;
      }
    }
    if (/^tables:\s*$/.test(trimmed)) {
      inTablesBlock = true;
      inColumnsBlock = false;
      inJsonPathsBlock = false;
      currentTable = null;
      currentColumn = null;
      currentJsonPath = null;
      continue;
    }
    if (!inTablesBlock) continue;
    if (!/^\s/.test(withoutComment) && /^[a-zA-Z0-9_-]+:/.test(trimmed)) {
      finalizeCurrentColumn();
      break;
    }
    const tableMatch = withoutComment.match(
      /^ {2}(?:"((?:\\.|[^"\\])*)"|'((?:''|[^'])*)'|([A-Za-z0-9_.-]+)):\s*$/
    );
    if (tableMatch) {
      finalizeCurrentColumn();
      const rawTableName = tableMatch[1] !== void 0 ? unquoteScalar(`"${tableMatch[1]}"`) : tableMatch[2] !== void 0 ? unquoteScalar(`'${tableMatch[2]}'`) : tableMatch[3] ?? "";
      currentTable = {
        id: createPolicyEntityId("tbl"),
        tableName: rawTableName.trim(),
        columns: []
      };
      tables.push(currentTable);
      inColumnsBlock = false;
      inJsonPathsBlock = false;
      continue;
    }
    if (currentTable && /^ {4}columns:\s*$/.test(withoutComment)) {
      finalizeCurrentColumn();
      inColumnsBlock = true;
      inJsonPathsBlock = false;
      continue;
    }
    if (currentTable && /^ {4}[A-Za-z0-9_-]+:/.test(withoutComment)) {
      finalizeCurrentColumn();
      inColumnsBlock = false;
      inJsonPathsBlock = false;
      continue;
    }
    if (!currentTable || !inColumnsBlock) continue;
    const colMatch = withoutComment.match(
      /^ {6}(?:"((?:\\.|[^"\\])*)"|'((?:''|[^'])*)'|([A-Za-z0-9_$.-]+))\s*:\s*(.*)$/
    );
    if (colMatch) {
      finalizeCurrentColumn();
      const colName = (colMatch[1] !== void 0 ? unquoteScalar(`"${colMatch[1]}"`) : colMatch[2] !== void 0 ? unquoteScalar(`'${colMatch[2]}'`) : colMatch[3] ?? "").trim();
      const rhs = (colMatch[4] ?? "").trim();
      const nextCol = {
        id: createPolicyEntityId("col"),
        columnName: colName,
        piiCategory: "custom",
        strategy: "nullify",
        needsReview: false
      };
      if (rhs.startsWith("{") && rhs.endsWith("}")) {
        parseInlineObjectProperties(rhs.slice(1, -1), nextCol, true);
      }
      currentColumn = nextCol;
      inJsonPathsBlock = false;
      continue;
    }
    if (!currentColumn) continue;
    if (/^ {8}paths:\s*$/.test(withoutComment)) {
      finalizeCurrentJsonPath();
      inJsonPathsBlock = true;
      currentColumn.strategy = "json_mask";
      currentColumn.piiCategory = "json_payload";
      currentColumn.jsonPaths = currentColumn.jsonPaths ?? [];
      continue;
    }
    if (inJsonPathsBlock && currentJsonPath && /^ {12}/.test(withoutComment)) {
      const jpPropMatch = withoutComment.match(
        /^ {12}([a-zA-Z0-9_]+)\s*:\s*(.+)$/
      );
      if (jpPropMatch) {
        applyRuleProperty(
          currentJsonPath,
          jpPropMatch[1].trim().toLowerCase(),
          jpPropMatch[2].trim(),
          false
        );
      }
      continue;
    }
    if (inJsonPathsBlock && /^ {10}\S/.test(withoutComment)) {
      finalizeCurrentJsonPath();
      const parsed = parseInlineJsonPathLine(
        trimmed,
        emailDomain ?? "staging.example.eu"
      );
      if (parsed) {
        currentColumn.jsonPaths = currentColumn.jsonPaths ?? [];
        currentColumn.jsonPaths.push(parsed.rule);
        if (parsed.isBlockHeader) {
          currentJsonPath = parsed.rule;
        }
      }
      continue;
    }
    const propMatch = withoutComment.match(/^ {8}([a-zA-Z0-9_]+)\s*:\s*(.+)$/);
    if (propMatch) {
      finalizeCurrentJsonPath();
      inJsonPathsBlock = false;
      applyRuleProperty(
        currentColumn,
        propMatch[1].trim().toLowerCase(),
        propMatch[2].trim(),
        true
      );
    }
  }
  finalizeCurrentColumn();
  return { dialect, emailDomain, hmacKeyId, tables };
}
function renderMissingPolicySnippet(missingTables, stagingEmailDomain = "staging.example.eu", includeReviewComments = true) {
  if (missingTables.length === 0) {
    return "# Nicio coloan\u0103 nou\u0103 lips\u0103 din masking.yaml.\n";
  }
  const safeDomain = escapeYamlDoubleQuoted(stagingEmailDomain) || "staging.example.eu";
  const lines = [
    "# Snippet generat automat de `pgveil diff-schema` (de ad\u0103ugat sub `tables:`):"
  ];
  for (const tbl of missingTables) {
    lines.push(`  ${formatYamlKey2(tbl.tableName)}:`);
    lines.push(`    columns:`);
    for (const col of tbl.columns) {
      lines.push(
        ...renderColumnYamlLines(col, {
          safeDomain,
          includeReviewComments
        })
      );
    }
  }
  return `${lines.join("\n")}
`;
}
function diffSchemaAgainstPolicy(options) {
  const {
    policyTables,
    schemaColumns,
    stagingEmailDomain = "staging.example.eu",
    includeReviewComments = true
  } = options;
  const existingStrategyByTableCol = /* @__PURE__ */ new Map();
  for (const tbl of policyTables) {
    const tKey = normalizeKey(tbl.tableName);
    if (!tKey) continue;
    const colMap = existingStrategyByTableCol.get(tKey) ?? /* @__PURE__ */ new Map();
    for (const col of tbl.columns) {
      const cKey = normalizeKey(col.columnName);
      if (cKey) colMap.set(cKey, col.strategy);
    }
    existingStrategyByTableCol.set(tKey, colMap);
  }
  const normalizedSchemaColumns = schemaColumns.map(
    (item) => ({
      ...item,
      tableName: stripSqlIdentifierQuotes(item.tableName),
      columnName: stripSqlIdentifierQuotes(item.columnName)
    })
  );
  const existingFkStrategy = /* @__PURE__ */ new Map();
  for (const item of normalizedSchemaColumns) {
    const fkGroup = item.foreignKeyGroup?.trim();
    if (!fkGroup) continue;
    const existingStrat = existingStrategyByTableCol.get(normalizeKey(item.tableName))?.get(normalizeKey(item.columnName));
    if (existingStrat && !existingFkStrategy.has(fkGroup)) {
      existingFkStrategy.set(fkGroup, existingStrat);
    }
  }
  const fullDrafts = generatePolicyDraftFromSchema(normalizedSchemaColumns);
  const fkGroupByTableCol = /* @__PURE__ */ new Map();
  for (const item of normalizedSchemaColumns) {
    const fkGroup = item.foreignKeyGroup?.trim();
    if (!fkGroup) continue;
    fkGroupByTableCol.set(
      `${normalizeKey(item.tableName)}::${normalizeKey(item.columnName)}`,
      fkGroup
    );
  }
  const missingTables = [];
  const missingColumns = [];
  for (const tbl of fullDrafts) {
    const tKey = normalizeKey(tbl.tableName);
    const mappedCols = existingStrategyByTableCol.get(tKey);
    const unmappedCols = [];
    for (const col of tbl.columns) {
      const cKey = normalizeKey(col.columnName);
      if (mappedCols?.has(cKey)) {
        continue;
      }
      const fkGroup = fkGroupByTableCol.get(`${tKey}::${cKey}`);
      const policyOverride = fkGroup ? existingFkStrategy.get(fkGroup) : void 0;
      const resolvedStrategy = policyOverride ?? col.strategy;
      const resolvedCol = {
        ...col,
        strategy: resolvedStrategy
      };
      unmappedCols.push(resolvedCol);
      missingColumns.push({
        tableName: tbl.tableName,
        columnName: resolvedCol.columnName,
        piiCategory: resolvedCol.piiCategory,
        strategy: resolvedCol.strategy,
        needsReview: Boolean(resolvedCol.needsReview),
        reason: resolvedCol.reviewReason ?? ""
      });
    }
    if (unmappedCols.length > 0) {
      missingTables.push({
        id: tbl.id,
        tableName: tbl.tableName,
        columns: unmappedCols
      });
    }
  }
  const yamlSnippet = renderMissingPolicySnippet(
    missingTables,
    stagingEmailDomain,
    includeReviewComments
  );
  return {
    missingCount: missingColumns.length,
    missingTablesCount: missingTables.length,
    missingColumns,
    missingTables,
    yamlSnippet
  };
}

// src/utils/sarifFormatter.ts
var SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json";
var PGVEIL_INFO_URI = "https://pgveil.com/en/docs/ci-cd/github-actions";
function simpleFingerprint(parts) {
  let hash = 2166136261;
  const joined = parts.join("::");
  for (let i = 0; i < joined.length; i += 1) {
    hash ^= joined.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return `pgv_${(hash >>> 0).toString(16).padStart(8, "0")}`;
}
function buildScanSarifReport(findings, options) {
  const artifactUri = options.artifactUri || "schema.sql";
  const toolVersion = options.toolVersion || "1.1.0";
  const actionable = findings.filter((f) => f.riskLevel === "high" || f.riskLevel === "medium");
  return {
    $schema: SARIF_SCHEMA_URI,
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "pgveil-strict-pii-guard",
            informationUri: PGVEIL_INFO_URI,
            version: toolVersion,
            rules: [
              {
                id: "PGVEIL001",
                name: "HighRiskPiiColumnDetected",
                shortDescription: {
                  text: "High-risk GDPR/DORA PII column detected in database schema"
                },
                helpUri: "https://pgveil.com/en/docs/masking-yaml",
                properties: {
                  tags: ["security", "privacy", "gdpr", "dora", "pii"],
                  precision: "high",
                  "security-severity": "8.5"
                }
              },
              {
                id: "PGVEIL002",
                name: "MediumRiskPiiColumnDetected",
                shortDescription: {
                  text: "Medium-risk indirect PII / financial column detected in database schema"
                },
                helpUri: "https://pgveil.com/en/docs/masking-yaml",
                properties: {
                  tags: ["security", "privacy", "gdpr", "pii"],
                  precision: "medium",
                  "security-severity": "5.5"
                }
              }
            ]
          }
        },
        results: actionable.map((f, index) => {
          const isHigh = f.riskLevel === "high";
          return {
            ruleId: isHigh ? "PGVEIL001" : "PGVEIL002",
            level: isHigh ? "error" : "warning",
            message: {
              text: `[${options.dialect}] ${f.tableName}.${f.columnName} (${f.dataType}) classified as ${f.riskLevel.toUpperCase()} PII (${f.category}). Recommended deterministic strategy: ${f.recommendedStrategy}.`
            },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: artifactUri },
                  region: { startLine: index + 1 }
                }
              }
            ],
            partialFingerprints: {
              primaryLocationLineHash: simpleFingerprint([
                options.dialect,
                f.tableName,
                f.columnName,
                f.category
              ])
            }
          };
        })
      }
    ]
  };
}
function buildSchemaDiffSarifReport(diff, options = {}) {
  const artifactUri = options.policyUri || "masking.yaml";
  const toolVersion = options.toolVersion || "1.1.0";
  const results = [];
  let lineCounter = 1;
  for (const col of diff.missingColumns) {
    const isHigh = col.piiCategory === "email" || col.piiCategory === "ro_cnp" || col.piiCategory === "iban" || col.piiCategory === "phone" || col.piiCategory === "full_name";
    results.push({
      ruleId: isHigh ? "PGVEIL010" : "PGVEIL011",
      level: isHigh ? "error" : "warning",
      message: {
        text: `StrictPIIGuard Schema Drift (exit code 10): Unmapped column '${col.tableName}.${col.columnName}' (${col.piiCategory}) is missing from ${artifactUri}. Add strategy '${col.strategy}'.`
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: artifactUri },
            region: { startLine: lineCounter }
          }
        }
      ],
      partialFingerprints: {
        primaryLocationLineHash: simpleFingerprint([
          "drift",
          col.tableName,
          col.columnName
        ])
      }
    });
    lineCounter += 1;
  }
  return {
    $schema: SARIF_SCHEMA_URI,
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "pgveil-strict-pii-guard",
            informationUri: PGVEIL_INFO_URI,
            version: toolVersion,
            rules: [
              {
                id: "PGVEIL010",
                name: "StrictPiiGuardUnmappedHighRiskColumn",
                shortDescription: {
                  text: "High-risk PII column missing from masking.yaml (StrictPIIGuard exit code 10)"
                },
                helpUri: "https://pgveil.com/en/docs/schema-diff-and-drift",
                properties: {
                  tags: ["security", "privacy", "gdpr", "dora", "schema-drift"],
                  precision: "very-high",
                  "security-severity": "9.0"
                }
              },
              {
                id: "PGVEIL011",
                name: "StrictPiiGuardUnmappedColumn",
                shortDescription: {
                  text: "Unmapped database column missing from masking.yaml"
                },
                helpUri: "https://pgveil.com/en/docs/schema-diff-and-drift",
                properties: {
                  tags: ["security", "privacy", "schema-drift"],
                  precision: "high",
                  "security-severity": "6.5"
                }
              },
              {
                id: "PGVEIL012",
                name: "StrictPiiGuardUnmappedTable",
                shortDescription: {
                  text: "New database table missing from masking.yaml"
                },
                helpUri: "https://pgveil.com/en/docs/schema-diff-and-drift",
                properties: {
                  tags: ["security", "privacy", "gdpr", "schema-drift"],
                  precision: "very-high",
                  "security-severity": "8.5"
                }
              }
            ]
          }
        },
        results
      }
    ]
  };
}
function buildPrCommentMarkdown(diff, policyPath = "masking.yaml") {
  const passed = diff.missingColumns.length === 0 && diff.missingTables.length === 0;
  if (passed) {
    return [
      "### :shield: pgveil StrictPIIGuard \u2014 PASSED (`exit code 0`)",
      "",
      `All schema tables and columns are covered by \`${policyPath}\`. Zero unmapped PII drift detected.`
    ].join("\n");
  }
  const lines = [
    "### :no_entry: pgveil StrictPIIGuard \u2014 BLOCKED (`exit code 10`)",
    "",
    `Detected **${diff.missingColumns.length}** unmapped column(s) across **${diff.missingTablesCount}** table(s) missing from \`${policyPath}\`.`,
    "",
    "| Table | Column | PII Category | Suggested Strategy | Review |",
    "| :--- | :--- | :--- | :--- | :--- |",
    ...diff.missingColumns.map(
      (c) => `| \`${c.tableName}\` | \`${c.columnName}\` | \`${c.piiCategory}\` | \`${c.strategy}\` | ${c.needsReview ? "Required" : "Auto"} |`
    ),
    "",
    "<details><summary>Copy-paste remediation YAML snippet</summary>",
    "",
    "```yaml",
    diff.yamlSnippet.trim(),
    "```",
    "</details>"
  ];
  return lines.join("\n");
}

// src/utils/tonicMigratorTypes.ts
var PGVEIL_SCHEMA_HEADER_COMMENT = "# yaml-language-server: $schema=https://pgveil.com/schemas/masking.schema.json";

// src/utils/tonicMigrator.ts
function detectDialectFromTonic(rawDbType, fallback) {
  if (typeof rawDbType !== "string") return fallback;
  const normalized = rawDbType.toLowerCase().replace(/[^a-z0-9]/g, "");
  if (normalized.includes("sqlserver") || normalized.includes("mssql") || normalized.includes("azuresql")) {
    return "mssql";
  }
  if (normalized.includes("mysql") || normalized.includes("mariadb")) {
    return "mysql";
  }
  if (normalized.includes("oracle")) {
    return "oracle";
  }
  if (normalized.includes("mongo")) {
    return "mongodb";
  }
  if (normalized.includes("postgres") || normalized.includes("pg")) {
    return "postgres";
  }
  return fallback;
}
function defaultSchemaForDialect(dialect) {
  switch (dialect) {
    case "mssql":
      return "dbo";
    case "mysql":
      return "app";
    case "oracle":
      return "APP";
    case "mongodb":
      return "app";
    default:
      return "public";
  }
}
function normalizeQualifiedTable(schema, table, dialect) {
  const cleanedTable = table.trim().replace(/^["`[]|["`\]]$/g, "");
  if (cleanedTable.includes(".")) {
    return cleanedTable;
  }
  const cleanedSchema = schema?.trim().replace(/^["`[]|["`\]]$/g, "");
  return `${cleanedSchema || defaultSchemaForDialect(dialect)}.${cleanedTable}`;
}
function extractGeneratorName(rawGen) {
  if (typeof rawGen === "string") {
    return { name: rawGen.trim() };
  }
  if (typeof rawGen === "object" && rawGen !== null) {
    const obj = rawGen;
    const nameCandidate = typeof obj.id === "string" ? obj.id : typeof obj.name === "string" ? obj.name : typeof obj.type === "string" ? obj.type : typeof obj.generator === "string" ? obj.generator : "Passthrough";
    const rawPaths = Array.isArray(obj.jsonPaths) ? obj.jsonPaths : Array.isArray(obj.paths) ? obj.paths : Array.isArray(obj.pathExpressions) ? obj.pathExpressions : void 0;
    const jsonPaths = rawPaths ? rawPaths.filter((p) => typeof p === "string" && p.trim().length > 0) : void 0;
    const constantValue = typeof obj.constantValue === "string" ? obj.constantValue : typeof obj.value === "string" ? obj.value : void 0;
    const isConsistent = typeof obj.isConsistent === "boolean" ? obj.isConsistent : typeof obj.consistent === "boolean" ? obj.consistent : void 0;
    return { name: nameCandidate.trim(), jsonPaths, constantValue, isConsistent };
  }
  return { name: "Passthrough" };
}
function mapTonicGeneratorToPgveil(entry, emailDomain) {
  const g = entry.generatorName.toLowerCase().replace(/[^a-z0-9]/g, "");
  const colLower = entry.columnName.toLowerCase();
  if (g === "passthrough" || g === "preservedestination" || g === "none" || g === "keep") {
    return { strategy: "keep" };
  }
  if (g.includes("email")) {
    return {
      strategy: "hmac_email",
      params: { domain: emailDomain },
      notes: "Deterministic HMAC email preserving referential joins across tables."
    };
  }
  if (g === "uuid" || g === "guid" || g.includes("uniqueidentifier")) {
    return {
      strategy: "hmac_uuid",
      notes: "Deterministic RFC 4122 HMAC UUID."
    };
  }
  if (g.includes("creditcard") || g === "pan" || g === "cardnumber") {
    return {
      strategy: "preserve_format_luhn",
      notes: "Format-preserving Luhn-valid synthetic PAN (zero raw card digits)."
    };
  }
  if (g.includes("iban") || g.includes("bankaccount") || colLower.includes("iban")) {
    return {
      strategy: "preserve_format_iban",
      params: { country_prefix: "RO" },
      notes: "ISO 13616 Mod-97 valid deterministic IBAN."
    };
  }
  if (g === "ssn" || g.includes("nationalid") || g.includes("sin") || g.includes("cnp") || colLower.includes("cnp")) {
    if (colLower.includes("cnp")) {
      return {
        strategy: "preserve_format_ro_cnp",
        notes: "Valid Romanian CNP checksum with deterministic HMAC derivation."
      };
    }
    return {
      strategy: "redact",
      notes: "Converted government ID generator to fail-safe redaction (upgrade to preserve_format_ro_cnp if RO CNP)."
    };
  }
  if (g.includes("phone") || g.includes("telephone") || g.includes("mobile")) {
    return {
      strategy: "synthetic_phone",
      notes: "Format-preserving synthetic phone number."
    };
  }
  if (g === "name" || g.includes("firstname") || g.includes("lastname") || g.includes("fullname") || g.includes("companyname") || g.includes("address") || g.includes("street") || g.includes("city") || g.includes("zip") || g.includes("postcode")) {
    return {
      strategy: "synthetic_text",
      notes: `Mapped Tonic '${entry.generatorName}' to deterministic synthetic_text.`
    };
  }
  if (g.includes("ipaddress") || g === "ip" || g === "ipv4" || g === "ipv6") {
    return {
      strategy: "hmac_ip",
      notes: "Deterministic RFC 5737 / private range IP pseudonymization."
    };
  }
  if (g.includes("date") || g.includes("timestamp") || g.includes("timestep") || g.includes("birth")) {
    return {
      strategy: "date_shift",
      params: { min_days: -45, max_days: 45 },
      notes: "Bounded deterministic date shift preserving chronological intervals."
    };
  }
  if (g.includes("continuous") || g.includes("noise") || g.includes("integer") || g.includes("numeric") || g.includes("gaussian") || g.includes("algebraic")) {
    return {
      strategy: "numeric_jitter",
      params: { percent: 10 },
      notes: "Bounded +/-10% numeric jitter preserving aggregation distribution."
    };
  }
  if (g.includes("jsonmask") || g.includes("json") || g.includes("xmlmask")) {
    const paths = entry.jsonPaths && entry.jsonPaths.length > 0 ? entry.jsonPaths : ["$.email", "$.iban", "$.phone"];
    return {
      strategy: "json_mask",
      params: { paths },
      notes: "Surgical JSONPath masking preserving non-PII JSON structure."
    };
  }
  if (g.includes("constant") || g.includes("null") || g.includes("redact") || g.includes("scramble") || g.includes("character") || g.includes("regex")) {
    return {
      strategy: "redact",
      notes: `Converted Tonic '${entry.generatorName}' to deterministic redaction.`
    };
  }
  if (g.includes("categorical") || g.includes("custom") || g.includes("conditional") || g.includes("ai")) {
    return {
      strategy: "synthetic_text",
      warning: {
        severity: "warning",
        tableName: entry.tableName,
        columnName: entry.columnName,
        tonicGenerator: entry.generatorName,
        message: `Tonic '${entry.generatorName}' mapped to deterministic 'synthetic_text'. Review optional 'when' clause or custom lookup before production sync.`
      }
    };
  }
  return {
    strategy: "redact",
    warning: {
      severity: "warning",
      tableName: entry.tableName,
      columnName: entry.columnName,
      tonicGenerator: entry.generatorName,
      message: `Unrecognized Tonic generator '${entry.generatorName}' defaulted fail-closed to 'redact' for zero PII leakage.`
    }
  };
}
function escapeYamlScalar(value) {
  return JSON.stringify(value);
}
function migrateTonicWorkspaceToPgveil(rawJsonText, options = {}) {
  const trimmed = rawJsonText.trim();
  if (!trimmed) {
    throw new Error("Tonic workspace JSON input is empty.");
  }
  let parsed;
  try {
    parsed = JSON.parse(trimmed);
  } catch (err) {
    throw new Error(
      `Invalid Tonic workspace JSON: ${err instanceof Error ? err.message : "parse error"}`
    );
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error("Expected a Tonic workspace JSON object.");
  }
  const root = parsed;
  const workspaceName = typeof root.workspaceName === "string" ? root.workspaceName : typeof root.name === "string" ? root.name : "tonic-migrated-workspace";
  const dialect = options.dialect ?? detectDialectFromTonic(root.databaseType ?? root.dialect, "postgres");
  const emailDomain = options.emailDomain?.trim() || "anon.staging.eu";
  const hmacSecretEnv = options.hmacSecretEnv?.trim() || "PGVEIL_HMAC_SECRET";
  const rawEntries = [];
  const truncatedTables = [];
  if (typeof root.tableModes === "object" && root.tableModes !== null && !Array.isArray(root.tableModes)) {
    for (const [tblKey, modeVal] of Object.entries(root.tableModes)) {
      if (typeof modeVal === "string" && modeVal.toLowerCase() === "truncate") {
        truncatedTables.push(normalizeQualifiedTable(void 0, tblKey, dialect));
      }
    }
  }
  if (Array.isArray(root.columnOverrides)) {
    for (const item of root.columnOverrides) {
      if (typeof item !== "object" || item === null) continue;
      const rec = item;
      const tableRaw = typeof rec.table === "string" ? rec.table : typeof rec.tableName === "string" ? rec.tableName : "";
      const colRaw = typeof rec.column === "string" ? rec.column : typeof rec.columnName === "string" ? rec.columnName : "";
      if (!tableRaw || !colRaw) continue;
      const schemaRaw = typeof rec.schema === "string" ? rec.schema : void 0;
      const gen = extractGeneratorName(rec.generator ?? rec.generatorId ?? rec.preset);
      const topPaths = Array.isArray(rec.jsonPaths) ? rec.jsonPaths.filter((p) => typeof p === "string") : void 0;
      rawEntries.push({
        tableName: normalizeQualifiedTable(schemaRaw, tableRaw, dialect),
        columnName: colRaw.trim(),
        generatorName: gen.name,
        jsonPaths: topPaths ?? gen.jsonPaths,
        constantValue: gen.constantValue,
        isConsistent: typeof rec.consistent === "boolean" ? rec.consistent : gen.isConsistent
      });
    }
  }
  if (Array.isArray(root.tables)) {
    for (const tbl of root.tables) {
      if (typeof tbl !== "object" || tbl === null) continue;
      const tblObj = tbl;
      const nameRaw = typeof tblObj.name === "string" ? tblObj.name : typeof tblObj.tableName === "string" ? tblObj.tableName : "";
      if (!nameRaw) continue;
      const schemaRaw = typeof tblObj.schema === "string" ? tblObj.schema : void 0;
      const qualifiedTable = normalizeQualifiedTable(schemaRaw, nameRaw, dialect);
      const mode = typeof tblObj.mode === "string" ? tblObj.mode : void 0;
      if (mode?.toLowerCase() === "truncate") {
        if (!truncatedTables.includes(qualifiedTable)) {
          truncatedTables.push(qualifiedTable);
        }
        continue;
      }
      if (Array.isArray(tblObj.columns)) {
        for (const col of tblObj.columns) {
          if (typeof col !== "object" || col === null) continue;
          const colObj = col;
          const colName = typeof colObj.name === "string" ? colObj.name : typeof colObj.columnName === "string" ? colObj.columnName : "";
          if (!colName) continue;
          const gen = extractGeneratorName(colObj.generator ?? colObj.generatorId);
          rawEntries.push({
            tableName: qualifiedTable,
            columnName: colName.trim(),
            generatorName: gen.name,
            jsonPaths: gen.jsonPaths,
            constantValue: gen.constantValue,
            isConsistent: gen.isConsistent,
            tableMode: mode
          });
        }
      }
    }
  }
  if (rawEntries.length === 0 && truncatedTables.length === 0) {
    throw new Error(
      "No Tonic table modes or column generators found. Expected 'columnOverrides' or 'tables[].columns[]'."
    );
  }
  const mappedColumns = [];
  const warnings = [];
  const byTable = /* @__PURE__ */ new Map();
  for (const entry of rawEntries) {
    const mapped = mapTonicGeneratorToPgveil(entry, emailDomain);
    const record = {
      tableName: entry.tableName,
      columnName: entry.columnName,
      tonicGenerator: entry.generatorName,
      pgveilStrategy: mapped.strategy,
      params: mapped.params,
      notes: mapped.notes
    };
    mappedColumns.push(record);
    if (mapped.warning) {
      warnings.push(mapped.warning);
    }
    const existing = byTable.get(entry.tableName) ?? [];
    existing.push(record);
    byTable.set(entry.tableName, existing);
  }
  for (const truncTable of truncatedTables) {
    warnings.push({
      severity: "info",
      tableName: truncTable,
      tonicGenerator: "TableMode:Truncate",
      message: `Table '${truncTable}' marked Truncate in Tonic -> configured with mode: truncate in pgveil masking.yaml.`
    });
  }
  const rawSubsetting = typeof root.subsetting === "object" && root.subsetting !== null ? root.subsetting : null;
  const yamlLines = [];
  if (options.includeSchemaHeader !== false) {
    yamlLines.push(PGVEIL_SCHEMA_HEADER_COMMENT);
  }
  yamlLines.push(`# Migrated from Tonic.ai workspace: ${workspaceName}`);
  yamlLines.push(`version: "1.0"`);
  yamlLines.push(`dialect: ${escapeYamlScalar(dialect)}`);
  yamlLines.push(`hmac_secret_env: ${escapeYamlScalar(hmacSecretEnv)}`);
  yamlLines.push("");
  yamlLines.push("strict_pii_guard:");
  yamlLines.push(`  mode: "fail_closed" # Exit code 10 on unmapped new PII columns (upgrade over Tonic workspace drift)`);
  yamlLines.push("  honor_db_sensitivity_labels: true");
  yamlLines.push("");
  if (rawSubsetting && rawSubsetting.enabled !== false) {
    const pct = typeof rawSubsetting.targetPercentage === "number" ? Math.max(0.01, Math.min(1, rawSubsetting.targetPercentage / 100)) : 0.15;
    const rootTable = typeof rawSubsetting.targetTable === "string" ? normalizeQualifiedTable(void 0, rawSubsetting.targetTable, dialect) : [...byTable.keys()][0] ?? `${defaultSchemaForDialect(dialect)}.orders`;
    const whereClause = typeof rawSubsetting.whereClause === "string" && rawSubsetting.whereClause.trim() ? rawSubsetting.whereClause.trim() : "created_at >= NOW() - INTERVAL '90 days'";
    yamlLines.push("subsetting:");
    yamlLines.push(`  target_ratio: ${pct.toFixed(2)}`);
    yamlLines.push("  roots:");
    yamlLines.push(`    - table: ${escapeYamlScalar(rootTable)}`);
    yamlLines.push(`      where: ${escapeYamlScalar(whereClause)}`);
    yamlLines.push("");
  }
  yamlLines.push("tables:");
  for (const [tableName, cols] of byTable.entries()) {
    yamlLines.push(`  ${tableName}:`);
    yamlLines.push("    columns:");
    for (const col of cols) {
      if (!col.params || Object.keys(col.params).length === 0) {
        yamlLines.push(
          `      ${col.columnName}: { strategy: ${escapeYamlScalar(col.pgveilStrategy)} } # Tonic: ${col.tonicGenerator}`
        );
      } else if (Array.isArray(col.params.paths)) {
        yamlLines.push(`      ${col.columnName}: # Tonic: ${col.tonicGenerator}`);
        yamlLines.push(`        strategy: ${escapeYamlScalar(col.pgveilStrategy)}`);
        yamlLines.push("        paths:");
        for (const p of col.params.paths) {
          yamlLines.push(`          - ${escapeYamlScalar(p)}`);
        }
      } else {
        const inlineParams = Object.entries(col.params).map(([k, v]) => `${k}: ${typeof v === "string" ? escapeYamlScalar(v) : String(v)}`).join(", ");
        yamlLines.push(
          `      ${col.columnName}: { strategy: ${escapeYamlScalar(col.pgveilStrategy)}, ${inlineParams} } # Tonic: ${col.tonicGenerator}`
        );
      }
    }
  }
  for (const truncTable of truncatedTables) {
    if (!byTable.has(truncTable)) {
      yamlLines.push(`  ${truncTable}:`);
      yamlLines.push(`    mode: "truncate" # Tonic: TableMode=Truncate`);
    }
  }
  const maskingYaml = `${yamlLines.join("\n")}
`;
  const cliCommand = [
    "# 1. Offline StrictPIIGuard validation (zero DB credentials required)",
    "npx @pgveil/policy validate masking.yaml --schema ./schema.sql",
    "",
    "# 2. Dry-run inside your VPC (exit code 10 if any PII column was missed in Tonic)",
    `pgveil sync --source "$PGVEIL_SOURCE_DSN" --policy masking.yaml --dialect ${dialect} --dry-run`
  ].join("\n");
  const summaryLines = [
    `# Tonic.ai \u2192 pgveil Migration Report (${workspaceName})`,
    "",
    `- **Detected Dialect:** \`${dialect}\``,
    `- **Tables Migrated:** ${byTable.size + truncatedTables.filter((t) => !byTable.has(t)).length}`,
    `- **Columns Converted:** ${mappedColumns.length}`,
    `- **StrictPIIGuard Mode:** \`fail_closed\` (exit code 10 enabled)`,
    `- **Warnings / Review Notes:** ${warnings.length}`,
    "",
    "| Table | Column | Tonic Generator | pgveil Strategy |",
    "| :--- | :--- | :--- | :--- |",
    ...mappedColumns.map(
      (c) => `| \`${c.tableName}\` | \`${c.columnName}\` | \`${c.tonicGenerator}\` | \`${c.pgveilStrategy}\` |`
    )
  ];
  return {
    workspaceName,
    dialect,
    tablesCount: byTable.size + truncatedTables.filter((t) => !byTable.has(t)).length,
    columnsMappedCount: mappedColumns.length,
    strictGuardEnabled: true,
    mappedColumns,
    warnings,
    maskingYaml,
    cliCommand,
    markdownSummary: summaryLines.join("\n")
  };
}

// src/utils/textualPiiEngine.ts
var ALL_TEXTUAL_ENTITIES = [
  "secret",
  "email",
  "iban",
  "pan",
  "cnp",
  "vat",
  "phone",
  "ipv4"
];
var ENTITY_PRIORITY = {
  secret: 100,
  email: 90,
  iban: 85,
  cnp: 82,
  pan: 80,
  vat: 70,
  phone: 60,
  ipv4: 50
};
var SEPA_IBAN_LENGTHS = {
  RO: 24,
  DE: 22,
  FR: 27,
  NL: 18,
  IT: 27,
  ES: 24,
  AT: 20,
  BE: 16,
  PL: 28,
  PT: 25,
  SE: 24,
  IE: 22
};
var CNP_WEIGHTS = [2, 7, 9, 1, 4, 6, 3, 5, 8, 2, 7, 9];
var FIRST_NAMES = [
  "andrei",
  "elena",
  "mihai",
  "ioana",
  "radu",
  "diana",
  "vlad",
  "laura",
  "stefan",
  "claire",
  "markus",
  "sofia",
  "lukas",
  "anna",
  "marek",
  "giulia"
];
var LAST_NAMES = [
  "popescu",
  "ionescu",
  "dumitru",
  "stoica",
  "marin",
  "rusu",
  "weber",
  "dubois",
  "garcia",
  "rossi",
  "silva",
  "de-vries",
  "kowalski",
  "muller",
  "moreau",
  "conti"
];
function fnvHashHex(seed, input) {
  let h1 = 3735928559 ^ seed.length;
  let h2 = 1103547991 ^ input.length;
  const combined = `${seed}::${input}`;
  for (let i = 0; i < combined.length; i += 1) {
    const ch = combined.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  h1 = Math.imul(h1 ^ h1 >>> 16, 2246822507) ^ Math.imul(h2 ^ h2 >>> 13, 3266489909);
  h2 = Math.imul(h2 ^ h2 >>> 16, 2246822507) ^ Math.imul(h1 ^ h1 >>> 13, 3266489909);
  let h3 = 2654435769;
  for (let i = combined.length - 1; i >= 0; i -= 1) {
    h3 = Math.imul(h3 ^ combined.charCodeAt(i), 2246822519);
  }
  const p1 = (h1 >>> 0).toString(16).padStart(8, "0");
  const p2 = (h2 >>> 0).toString(16).padStart(8, "0");
  const p3 = (h3 >>> 0).toString(16).padStart(8, "0");
  const p4 = ((h1 ^ h2 ^ h3) >>> 0).toString(16).padStart(8, "0");
  return `${p1}${p2}${p3}${p4}`;
}
function hashUint(seed, scope, value) {
  const hex = fnvHashHex(seed, `${scope}:${value}`);
  return parseInt(hex.slice(0, 8), 16) >>> 0;
}
function mod97String(alnum) {
  let remainder = 0;
  for (let i = 0; i < alnum.length; i += 1) {
    const code = alnum.charCodeAt(i);
    if (code >= 48 && code <= 57) {
      remainder = (remainder * 10 + (code - 48)) % 97;
    } else if (code >= 65 && code <= 90) {
      const val = code - 55;
      remainder = (remainder * 100 + val) % 97;
    } else {
      return -1;
    }
  }
  return remainder;
}
function isValidIban(raw) {
  const compact = raw.replace(/[\s-]/g, "").toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{10,30}$/.test(compact)) return false;
  const expectedLen = SEPA_IBAN_LENGTHS[compact.slice(0, 2)];
  if (expectedLen && compact.length !== expectedLen) return false;
  return mod97String(compact.slice(4) + compact.slice(0, 4)) === 1;
}
function generateValidIban(seed, countryCode, hint) {
  const cc = SEPA_IBAN_LENGTHS[countryCode.toUpperCase()] ? countryCode.toUpperCase() : "RO";
  const totalLen = SEPA_IBAN_LENGTHS[cc];
  const bbanLen = totalLen - 4;
  const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
  let bban = "";
  for (let i = 0; i < bbanLen; i += 1) {
    const idx = hashUint(seed, `iban:${cc}:${i}`, hint) % alphabet.length;
    bban += alphabet[idx];
  }
  const rem = mod97String(`${bban}${cc}00`);
  const check = String(98 - rem).padStart(2, "0");
  return `${cc}${check}${bban}`;
}
function computeLuhnCheckDigit(bodyWithoutCheck) {
  let sum = 0;
  let doubleNext = true;
  for (let i = bodyWithoutCheck.length - 1; i >= 0; i -= 1) {
    let d = bodyWithoutCheck.charCodeAt(i) - 48;
    if (doubleNext) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    doubleNext = !doubleNext;
  }
  return (10 - sum % 10) % 10;
}
function isValidLuhnPan(raw) {
  const digits = raw.replace(/\D/g, "");
  if (digits.length < 13 || digits.length > 19) return false;
  if (!/^[3456]/.test(digits)) return false;
  if (digits.length === 13 && !digits.startsWith("4")) return false;
  if (/^(\d)\1+$/.test(digits)) return false;
  return computeLuhnCheckDigit(digits.slice(0, -1)) === Number(digits[digits.length - 1]);
}
function generateValidPan(seed, rawPan, keepBin = 6) {
  const digits = rawPan.replace(/\D/g, "");
  const len = digits.length >= 13 && digits.length <= 19 ? digits.length : 16;
  const prefix = digits.slice(0, Math.min(keepBin, len - 1)).padEnd(Math.min(keepBin, len - 1), "4");
  let body = prefix;
  for (let i = prefix.length; i < len - 1; i += 1) {
    body += String(hashUint(seed, `pan:${i}`, digits) % 10);
  }
  return `${body}${computeLuhnCheckDigit(body)}`;
}
function computeRoCnpCheckDigit(first12) {
  let sum = 0;
  for (let i = 0; i < 12; i += 1) {
    sum += Number(first12[i]) * CNP_WEIGHTS[i];
  }
  const rem = sum % 11;
  return rem === 10 ? 1 : rem;
}
function isValidRoCnp(raw) {
  const s = raw.trim();
  if (!/^[1-8]\d{12}$/.test(s)) return false;
  const month = Number(s.slice(3, 5));
  const day = Number(s.slice(5, 7));
  if (month < 1 || month > 12 || day < 1 || day > 31) return false;
  return computeRoCnpCheckDigit(s.slice(0, 12)) === Number(s[12]);
}
function generateValidRoCnp(seed, rawCnp) {
  const prefix7 = /^[1-8]\d{12}$/.test(rawCnp) ? rawCnp.slice(0, 7) : "1900514";
  const county = String(1 + hashUint(seed, "cnp:jj", rawCnp) % 52).padStart(2, "0");
  const seq = String(1 + hashUint(seed, "cnp:nnn", rawCnp) % 999).padStart(3, "0");
  const first12 = `${prefix7}${county}${seq}`;
  return `${first12}${computeRoCnpCheckDigit(first12)}`;
}
function isValidIpv4(raw) {
  const parts = raw.split(".");
  if (parts.length !== 4) return false;
  return parts.every((p) => {
    if (!/^\d{1,3}$/.test(p)) return false;
    if (p.length > 1 && p.startsWith("0")) return false;
    const n = Number(p);
    return n >= 0 && n <= 255;
  });
}
function groupBy4(str, sep) {
  const chunks = [];
  for (let i = 0; i < str.length; i += 4) {
    chunks.push(str.slice(i, i + 4));
  }
  return chunks.join(sep);
}
function collectSpans(text, enabled) {
  const spans = [];
  const pushRegex = (entity, regex, validator) => {
    if (!enabled.has(entity)) return;
    for (const m of text.matchAll(regex)) {
      if (m.index === void 0) continue;
      const raw = m[0];
      if (!validator || validator(raw)) {
        spans.push({ entity, start: m.index, end: m.index + raw.length, raw });
      }
    }
  };
  pushRegex(
    "secret",
    /\b(?:eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|pgv_cli_[A-Za-z0-9_]{16,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,})\b/g
  );
  pushRegex("email", /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g);
  pushRegex(
    "iban",
    /\b[A-Z]{2}\d{2}(?:[ -]?[A-Z0-9]{4}){2,7}(?:[ -]?[A-Z0-9]{1,4})?\b/g,
    isValidIban
  );
  pushRegex("pan", /\b(?:\d[ -]?){13,19}\b/g, isValidLuhnPan);
  pushRegex("cnp", /\b[1-8]\d{12}\b/g, isValidRoCnp);
  pushRegex(
    "vat",
    /\b(?:RO\d{2,10}|DE\d{9}|FR[A-Z0-9]{2}\d{9}|NL\d{9}B\d{2}|PL\d{10}|IT\d{11}|ES[A-Z0-9]\d{7}[A-Z0-9]|PT\d{9})\b/g
  );
  pushRegex(
    "phone",
    /(?:\+\d{1,3}[\s.-]?(?:\(?\d{2,4}\)?[\s.-]?)?\d{2,4}[\s.-]?\d{2,4}(?:[\s.-]?\d{2,4})?|\b07\d{2}[\s.-]?\d{3}[\s.-]?\d{3}\b)/g,
    (raw) => {
      const digits = raw.replace(/\D/g, "");
      return digits.length >= 9 && digits.length <= 15;
    }
  );
  pushRegex("ipv4", /\b(?:\d{1,3}\.){3}\d{1,3}\b/g, isValidIpv4);
  return spans;
}
function resolveSpanOverlaps(candidates) {
  const ordered = [...candidates].sort((a, b) => {
    const prioDiff = ENTITY_PRIORITY[b.entity] - ENTITY_PRIORITY[a.entity];
    if (prioDiff !== 0) return prioDiff;
    const lenDiff = b.end - b.start - (a.end - a.start);
    if (lenDiff !== 0) return lenDiff;
    return a.start - b.start;
  });
  const accepted = [];
  for (const cand of ordered) {
    const overlaps = accepted.some((ex) => cand.start < ex.end && cand.end > ex.start);
    if (!overlaps) accepted.push(cand);
  }
  return accepted.sort((a, b) => a.start - b.start);
}
function replaceEntitySpan(span, mode, seed, emailDomain) {
  if (mode === "redact") {
    return `[${span.entity.toUpperCase()}_REDACTED]`;
  }
  const cleanDomain = emailDomain.trim().replace(/^@+/, "") || "masked.pgveil.local";
  switch (span.entity) {
    case "secret":
      return "[SECRET_REDACTED]";
    case "email": {
      const norm = span.raw.trim().toLowerCase();
      const first = FIRST_NAMES[hashUint(seed, "em:fn", norm) % FIRST_NAMES.length];
      const last = LAST_NAMES[hashUint(seed, "em:ln", norm) % LAST_NAMES.length];
      const num = String(hashUint(seed, "em:n", norm) % 1e5).padStart(5, "0");
      return `${first}.${last}.${num}@${cleanDomain}`;
    }
    case "iban": {
      const compact = span.raw.replace(/[\s-]/g, "").toUpperCase();
      const synth = generateValidIban(seed, compact.slice(0, 2), compact);
      if (span.raw.includes(" ")) return groupBy4(synth, " ");
      if (span.raw.includes("-")) return groupBy4(synth, "-");
      return synth;
    }
    case "pan": {
      const synth = generateValidPan(seed, span.raw, 6);
      if (span.raw.includes("-")) return groupBy4(synth, "-");
      if (span.raw.includes(" ")) return groupBy4(synth, " ");
      return synth;
    }
    case "cnp":
      return generateValidRoCnp(seed, span.raw);
    case "vat": {
      const cc = span.raw.slice(0, 2).toUpperCase();
      const num = 1e8 + hashUint(seed, "vat", span.raw) % 899999999;
      return `${cc}${num}`;
    }
    case "phone": {
      const digits = span.raw.replace(/\D/g, "");
      const h = hashUint(seed, "phone", digits);
      const pref = 72 + h % 7;
      const rest = String(hashUint(seed, "phone2", digits) % 1e7).padStart(7, "0");
      return `+40 ${pref}${rest[0]} ${rest.slice(1, 4)} ${rest.slice(4, 7)}`;
    }
    case "ipv4": {
      const lastOctet = 1 + hashUint(seed, "ipv4", span.raw) % 254;
      return `203.0.113.${lastOctet}`;
    }
  }
}
function emptyCounts() {
  return {
    secret: 0,
    email: 0,
    iban: 0,
    pan: 0,
    cnp: 0,
    vat: 0,
    phone: 0,
    ipv4: 0
  };
}
function maskPreview(raw) {
  if (raw.length <= 6) return "***";
  return `${raw.slice(0, 3)}\u2026${raw.slice(-3)}`;
}
function processPlainString(text, mode, seed, emailDomain, enabled, counts, detections) {
  if (!text) return text;
  const selected = resolveSpanOverlaps(collectSpans(text, enabled));
  if (selected.length === 0) return text;
  let out = "";
  let cursor = 0;
  for (const span of selected) {
    if (span.start < cursor) continue;
    out += text.slice(cursor, span.start);
    const repl = replaceEntitySpan(span, mode, seed, emailDomain);
    out += repl;
    counts[span.entity] += 1;
    detections.push({
      entity: span.entity,
      start: span.start,
      end: span.end,
      rawPreview: maskPreview(span.raw),
      replacement: repl
    });
    cursor = span.end;
  }
  out += text.slice(cursor);
  return out;
}
function processUnstructuredPii(options) {
  const counts = emptyCounts();
  const detections = [];
  const enabled = new Set(
    options.enabledEntities && options.enabledEntities.length > 0 ? options.enabledEntities : ALL_TEXTUAL_ENTITIES
  );
  const seed = options.seed.trim() || "pgveil-textual-demo";
  const domain = options.emailDomain.trim() || "anon.pgveil-staging.eu";
  let output = "";
  let isValidJson = false;
  if (options.format === "json") {
    try {
      const parsed = JSON.parse(options.input);
      isValidJson = true;
      const walk = (node) => {
        if (typeof node === "string") {
          return processPlainString(node, options.mode, seed, domain, enabled, counts, detections);
        }
        if (Array.isArray(node)) {
          return node.map(walk);
        }
        if (node && typeof node === "object") {
          const next = {};
          for (const [k, v] of Object.entries(node)) {
            next[k] = walk(v);
          }
          return next;
        }
        return node;
      };
      output = JSON.stringify(walk(parsed), null, 2);
    } catch {
      isValidJson = false;
      output = processPlainString(
        options.input,
        options.mode,
        seed,
        domain,
        enabled,
        counts,
        detections
      );
    }
  } else {
    output = processPlainString(
      options.input,
      options.mode,
      seed,
      domain,
      enabled,
      counts,
      detections
    );
  }
  const totalMatches = Object.values(counts).reduce((acc, n) => acc + n, 0);
  const strategy = options.format === "json" ? "jsonb_deep_pii" : options.mode === "redact" ? "text_pii_redact" : "text_pii_pseudonymize";
  const maskingYamlSnippet = `version: "1"
dialect: postgres # or mssql | mysql | snowflake | bigquery | clickhouse
strict_pii_guard: fail_closed
tables:
  public.support_tickets:
    columns:
      ${options.format === "json" ? "webhook_payload" : "customer_note"}:
        strategy: ${strategy}
        mode: ${options.mode}
        domain: "${domain}"`;
  const cliCommand = `pgveil redact-text --in input.${options.format === "json" ? "json" : "log"} --out clean.${options.format === "json" ? "json" : "log"} --format ${options.format} --mode ${options.mode} --email-domain "${domain}" --report-out pii-report.json`;
  return {
    output,
    totalMatches,
    counts,
    detections,
    isValidJson,
    maskingYamlSnippet,
    cliCommand
  };
}

// src/utils/flatFileMasker.ts
function fnvHex(seed, input) {
  let h1 = 3735928559 ^ seed.length;
  let h2 = 1103547991 ^ input.length;
  const combined = `${seed}::${input}`;
  for (let i = 0; i < combined.length; i += 1) {
    const ch = combined.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  h1 = Math.imul(h1 ^ h1 >>> 16, 2246822507) ^ Math.imul(h2 ^ h2 >>> 13, 3266489909);
  h2 = Math.imul(h2 ^ h2 >>> 16, 2246822507) ^ Math.imul(h1 ^ h1 >>> 13, 3266489909);
  return `${(h1 >>> 0).toString(16).padStart(8, "0")}${(h2 >>> 0).toString(16).padStart(8, "0")}`;
}
function inferColumnStrategy(colName) {
  const c = colName.toLowerCase();
  if (c.includes("email") || c.includes("mail")) return "hmac_email";
  if (c.includes("iban") || c.includes("bank_account")) return "preserve_format_iban";
  if (c.includes("card") || c.includes("pan")) return "preserve_format_luhn";
  if (c === "cnp" || c.includes("_cnp") || c.includes("national_id") || c.includes("ssn")) {
    return "preserve_format_ro_cnp";
  }
  if (c.includes("phone") || c.includes("mobile") || c.includes("tel")) return "synthetic_phone";
  if (c.includes("password") || c.includes("secret") || c.includes("token")) return "redact";
  if (c.includes("uuid") || c.includes("guid")) return "hmac_uuid";
  if (c.includes("name") || c.includes("address") || c.includes("street") || c.includes("surname")) {
    return "synthetic_text";
  }
  if (c.includes("salary") || c.includes("income") || c.includes("wage")) {
    return "numeric_jitter";
  }
  return "keep";
}
function deterministicMaskValue(raw, strategy, seed, emailDomain) {
  if (!raw || strategy === "keep") return raw;
  const h = fnvHex(seed, `${strategy}:${raw}`);
  switch (strategy) {
    case "hmac_email":
      return `u_${h.slice(0, 10)}@${emailDomain}`;
    case "hmac_uuid":
      return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(12, 15)}-a${h.slice(0, 3)}-${h.slice(4, 16).padEnd(12, "0")}`;
    case "preserve_format_iban": {
      const cc = /^[A-Z]{2}/.test(raw.toUpperCase()) ? raw.toUpperCase().slice(0, 2) : "RO";
      return generateValidIban(seed, cc, raw);
    }
    case "preserve_format_luhn": {
      const processed = processUnstructuredPii({
        input: raw,
        mode: "pseudonymize",
        format: "text",
        seed,
        emailDomain,
        enabledEntities: ["pan"]
      });
      return processed.totalMatches > 0 ? processed.output : `453201${h.slice(0, 10).replace(/[a-f]/g, "7")}`;
    }
    case "preserve_format_ro_cnp": {
      const digits = h.replace(/[a-f]/g, (c) => String((c.charCodeAt(0) - 87) % 10));
      const base12 = `1${digits.slice(0, 2)}0512${digits.slice(2, 7).padEnd(5, "3")}`;
      const weights = [2, 7, 9, 1, 4, 6, 3, 5, 8, 2, 7, 9];
      let sum = 0;
      for (let i = 0; i < 12; i += 1) {
        sum += Number(base12[i]) * weights[i];
      }
      const mod = sum % 11;
      const check = mod === 10 ? 1 : mod;
      return `${base12}${check}`;
    }
    case "synthetic_phone": {
      const digits = h.replace(/[a-f]/g, (c) => String((c.charCodeAt(0) - 87) % 10)).padEnd(9, "4");
      return `+407${digits.slice(0, 8)}`;
    }
    case "synthetic_text": {
      const firsts = ["Alex", "Mara", "Lucas", "Clara", "Mateo", "Nadia", "Oskar", "Sofia"];
      const lasts = ["Varga", "Keller", "Mercier", "Novak", "Conti", "Lind", "Silva", "Munteanu"];
      const idxA = parseInt(h.slice(0, 4), 16) % firsts.length;
      const idxB = parseInt(h.slice(4, 8), 16) % lasts.length;
      return `${firsts[idxA]} ${lasts[idxB]}`;
    }
    case "numeric_jitter": {
      const num = Number(raw);
      if (!Number.isFinite(num)) return raw;
      const factor = 0.92 + parseInt(h.slice(0, 4), 16) % 160 / 1e3;
      return (num * factor).toFixed(2);
    }
    case "redact":
      return "[REDACTED]";
    default:
      return raw;
  }
}
function parseCsvRecords(input) {
  const lines = [];
  let row = [];
  let field = "";
  let inQuotes = false;
  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i];
    if (inQuotes) {
      if (ch === '"') {
        if (input[i + 1] === '"') {
          field += '"';
          i += 1;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ",") {
      row.push(field);
      field = "";
    } else if (ch === "\n" || ch === "\r") {
      if (ch === "\r" && input[i + 1] === "\n") i += 1;
      row.push(field);
      field = "";
      if (row.some((cell) => cell.length > 0)) {
        lines.push(row);
      }
      row = [];
    } else {
      field += ch;
    }
  }
  if (field.length > 0 || row.length > 0) {
    row.push(field);
    if (row.some((cell) => cell.length > 0)) {
      lines.push(row);
    }
  }
  if (lines.length === 0) return { headers: [], rows: [] };
  const [headers, ...rows] = lines;
  return { headers: headers.map((h) => h.trim()), rows };
}
function escapeCsvCell(val) {
  if (/[",\r\n]/.test(val)) {
    return `"${val.replace(/"/g, '""')}"`;
  }
  return val;
}
function buildReport(format, headers, beforeRecords, afterRecords, strategies) {
  const columns = [];
  let piiColumnsMasked = 0;
  let totalRawLeaks = 0;
  let refPreservedCount = 0;
  let nullParityMatches = 0;
  for (const col of headers) {
    const strategy = strategies[col] ?? "keep";
    const piiDetected = strategy !== "keep";
    if (piiDetected) piiColumnsMasked += 1;
    const totalValues = beforeRecords.length;
    let nullsBefore = 0;
    let nullsAfter = 0;
    const distinctBeforeSet = /* @__PURE__ */ new Set();
    const distinctAfterSet = /* @__PURE__ */ new Set();
    let leaked = 0;
    for (let i = 0; i < totalValues; i += 1) {
      const raw = beforeRecords[i]?.[col];
      const masked = afterRecords[i]?.[col];
      const isNullBefore = raw === null || raw === void 0 || raw === "";
      const isNullAfter = masked === null || masked === void 0 || masked === "";
      if (isNullBefore) {
        nullsBefore += 1;
      } else {
        distinctBeforeSet.add(raw);
      }
      if (isNullAfter) {
        nullsAfter += 1;
      } else {
        distinctAfterSet.add(masked);
      }
      if (piiDetected && !isNullBefore && raw === masked) {
        leaked += 1;
      }
    }
    totalRawLeaks += leaked;
    const nullRateBefore = totalValues === 0 ? 0 : Number((nullsBefore / totalValues * 100).toFixed(2));
    const nullRateAfter = totalValues === 0 ? 0 : Number((nullsAfter / totalValues * 100).toFixed(2));
    const referentialPreserved = strategy === "redact" ? true : distinctBeforeSet.size === distinctAfterSet.size;
    if (referentialPreserved) refPreservedCount += 1;
    if (nullRateBefore === nullRateAfter) nullParityMatches += 1;
    columns.push({
      column: col,
      strategy,
      piiDetected,
      totalValues,
      nullRateBefore,
      nullRateAfter,
      distinctBefore: distinctBeforeSet.size,
      distinctAfter: distinctAfterSet.size,
      referentialPreserved,
      leakedRawValues: leaked
    });
  }
  const referentialIntegrityScore = headers.length === 0 ? 100 : Math.round(refPreservedCount / headers.length * 100);
  const nullParityScore = headers.length === 0 ? 100 : Math.round(nullParityMatches / headers.length * 100);
  const overallUtilityScore = Math.round((referentialIntegrityScore + nullParityScore) / 2);
  const doraCompliant = totalRawLeaks === 0 && beforeRecords.length === afterRecords.length;
  const mdLines = [
    `# pgveil Privacy & Utility Quality Report (${format.toUpperCase()})`,
    "",
    `- **Rows Processed:** ${beforeRecords.length} -> ${afterRecords.length} (100% row parity)`,
    `- **PII Columns Deterministically Masked:** ${piiColumnsMasked} / ${headers.length}`,
    `- **Raw PII Leakage:** ${totalRawLeaks} (${doraCompliant ? "PASS \u2014 0% PII leaked" : "FAIL"})`,
    `- **Referential Join Integrity:** ${referentialIntegrityScore}%`,
    `- **Null-Rate Parity:** ${nullParityScore}%`,
    `- **Overall Data Utility Score:** ${overallUtilityScore}/100`,
    "",
    "| Column | Strategy | Null% Before \u2192 After | Distinct Before \u2192 After | Raw Leaks |",
    "| :--- | :--- | :---: | :---: | :---: |",
    ...columns.map(
      (c) => `| \`${c.column}\` | \`${c.strategy}\` | ${c.nullRateBefore}% \u2192 ${c.nullRateAfter}% | ${c.distinctBefore} \u2192 ${c.distinctAfter} | ${c.leakedRawValues} |`
    )
  ];
  return {
    format,
    rowCountBefore: beforeRecords.length,
    rowCountAfter: afterRecords.length,
    columnsTotal: headers.length,
    piiColumnsMasked,
    rawPiiLeakCount: totalRawLeaks,
    referentialIntegrityScore,
    nullParityScore,
    overallUtilityScore,
    doraCompliant,
    columns,
    markdownReport: mdLines.join("\n")
  };
}
function maskFlatFileContent(options) {
  const seed = options.seed?.trim() || "pgveil-shared-hmac-seed";
  const emailDomain = options.emailDomain?.trim() || "anon.staging.eu";
  const trimmed = options.input.trim();
  if (!trimmed) {
    throw new Error("Flat-file input is empty.");
  }
  const strategies = {};
  const beforeRecords = [];
  const afterRecords = [];
  let headers = [];
  let output = "";
  if (options.format === "csv") {
    const parsed = parseCsvRecords(trimmed);
    if (parsed.headers.length === 0) {
      throw new Error("CSV input must include a header row.");
    }
    headers = parsed.headers;
    for (const h of headers) {
      strategies[h] = options.columnOverrides?.[h] ?? inferColumnStrategy(h);
    }
    const outLines = [headers.map(escapeCsvCell).join(",")];
    for (const row of parsed.rows) {
      const beforeRec = {};
      const afterRec = {};
      const maskedRow = [];
      for (let i = 0; i < headers.length; i += 1) {
        const col = headers[i];
        const rawVal = row[i] ?? "";
        beforeRec[col] = rawVal === "" ? null : rawVal;
        const maskedVal = rawVal === "" ? "" : deterministicMaskValue(rawVal, strategies[col], seed, emailDomain);
        afterRec[col] = maskedVal === "" ? null : maskedVal;
        maskedRow.push(escapeCsvCell(maskedVal));
      }
      beforeRecords.push(beforeRec);
      afterRecords.push(afterRec);
      outLines.push(maskedRow.join(","));
    }
    output = `${outLines.join("\n")}
`;
  } else {
    const rawLines = trimmed.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    const parsedObjs = [];
    const headerSet = /* @__PURE__ */ new Set();
    for (let idx = 0; idx < rawLines.length; idx += 1) {
      let obj;
      try {
        obj = JSON.parse(rawLines[idx]);
      } catch {
        throw new Error(`Invalid JSON on JSONL line ${idx + 1}.`);
      }
      if (typeof obj !== "object" || obj === null || Array.isArray(obj)) {
        throw new Error(`Expected JSON object on JSONL line ${idx + 1}.`);
      }
      const rec = obj;
      for (const k of Object.keys(rec)) headerSet.add(k);
      parsedObjs.push(rec);
    }
    headers = Array.from(headerSet);
    for (const h of headers) {
      strategies[h] = options.columnOverrides?.[h] ?? inferColumnStrategy(h);
    }
    const outLines = [];
    for (const rec of parsedObjs) {
      const beforeRec = {};
      const afterRec = {};
      const maskedObj = {};
      for (const h of headers) {
        const val = rec[h];
        if (val === null || val === void 0 || val === "") {
          beforeRec[h] = null;
          afterRec[h] = null;
          if (h in rec) maskedObj[h] = val;
          continue;
        }
        const strVal = String(val);
        beforeRec[h] = strVal;
        const strat = strategies[h];
        if (strat === "keep") {
          afterRec[h] = strVal;
          maskedObj[h] = val;
        } else if (strat === "numeric_jitter" && typeof val === "number") {
          const maskedStr = deterministicMaskValue(strVal, strat, seed, emailDomain);
          afterRec[h] = maskedStr;
          maskedObj[h] = Number(maskedStr);
        } else {
          const maskedStr = deterministicMaskValue(strVal, strat, seed, emailDomain);
          afterRec[h] = maskedStr;
          maskedObj[h] = maskedStr;
        }
      }
      beforeRecords.push(beforeRec);
      afterRecords.push(afterRec);
      outLines.push(JSON.stringify(maskedObj));
    }
    output = `${outLines.join("\n")}
`;
  }
  const report = buildReport(options.format, headers, beforeRecords, afterRecords, strategies);
  const ext = options.format === "csv" ? "csv" : "jsonl";
  const cliCommand = [
    `# Cross-DB consistent flat-file masking (matches PostgreSQL / SQL Server / Oracle HMAC seed)`,
    `npx @pgveil/policy mask-file ./exports/customers.${ext} \\`,
    `  --format ${options.format} \\`,
    `  --seed "$PGVEIL_HMAC_SECRET" \\`,
    `  --domain ${emailDomain} \\`,
    `  --out ./staging/customers.masked.${ext} \\`,
    `  --report-out ./artifacts/privacy-utility-report.json`
  ].join("\n");
  return {
    format: options.format,
    output,
    report,
    cliCommand
  };
}

// packages/policy-cli/src/index.ts
var PGVEIL_SCHEMA_HEADER = "# yaml-language-server: $schema=https://pgveil.com/schemas/masking.schema.json";
var PGVEIL_POLICY_VERSION = "1.1.0";
function scanSchemaPii(rawSchemaText, options = {}) {
  const dialect = options.dialect ?? "postgres";
  const columns = parseSchemaInput(rawSchemaText, dialect);
  const findings = columns.map((col) => scanColumnForPii(col));
  const tables = summarizeTableRisks(findings);
  const highRiskCount = findings.filter((f) => f.riskLevel === "high").length;
  const mediumRiskCount = findings.filter((f) => f.riskLevel === "medium").length;
  const lowRiskCount = findings.filter((f) => f.riskLevel === "low").length;
  const report = options.format === "sarif" ? JSON.stringify(
    buildScanSarifReport(findings, {
      dialect,
      artifactUri: options.artifactUri,
      toolVersion: PGVEIL_POLICY_VERSION
    }),
    null,
    2
  ) : options.format === "json" ? buildJsonRiskReport(findings, tables, dialect) : buildMarkdownRiskReport(findings, tables);
  const exitCode2 = options.failOnHigh && highRiskCount > 0 ? 10 : 0;
  return {
    dialect,
    findings,
    tables,
    highRiskCount,
    mediumRiskCount,
    lowRiskCount,
    report,
    exitCode: exitCode2
  };
}
function generateMaskingPolicy(rawSchemaText, options = {}) {
  const parsed = parseSchemaImportText(rawSchemaText);
  if (parsed.columns.length === 0) {
    throw new Error("No schema columns detected in input (expected SQL DDL, schema-export.json, or CSV).");
  }
  const dialect = options.dialect ?? parsed.dialect ?? "postgres";
  const emailDomain = options.emailDomain ?? parsed.emailDomain ?? "anon.staging.eu";
  const hmacSecretEnv = options.hmacSecretEnv ?? parsed.hmacSecretEnv ?? "PGVEIL_HMAC_SECRET";
  const tables = generatePolicyDraftFromSchema(parsed.columns);
  const bodyYaml = buildMaskingYaml({
    dialect,
    strictPiiGuard: true,
    hmacSecretEnv,
    stagingEmailDomain: emailDomain,
    includeReviewComments: options.includeReviewComments ?? true,
    tables,
    trailingNewline: true
  });
  const yaml = options.includeSchemaHeader === false ? bodyYaml : `${PGVEIL_SCHEMA_HEADER}
${bodyYaml}`;
  let columnsCount = 0;
  let reviewRequiredCount = 0;
  for (const tbl of tables) {
    columnsCount += tbl.columns.length;
    for (const col of tbl.columns) {
      if (col.needsReview) reviewRequiredCount += 1;
    }
  }
  return {
    dialect,
    yaml,
    tables,
    columnsCount,
    reviewRequiredCount
  };
}
function validateMaskingPolicy(policyYaml, rawSchemaText) {
  const parsedPolicy = parseExistingMaskingYaml(policyYaml);
  const schemaColumnsByTable = {};
  if (rawSchemaText?.trim()) {
    const parsedSchema = parseSchemaImportText(rawSchemaText);
    for (const col of parsedSchema.columns) {
      const key = col.tableName.trim().toLowerCase();
      if (!key) continue;
      schemaColumnsByTable[key] = schemaColumnsByTable[key] ?? [];
      schemaColumnsByTable[key].push({
        columnName: col.columnName,
        dataType: col.dataType
      });
    }
  }
  const validation = validateMaskingPolicyRules({
    tables: parsedPolicy.tables,
    schemaColumnsByTable
  });
  return {
    valid: validation.valid,
    tablesCount: parsedPolicy.tables.length,
    validation,
    exitCode: validation.valid ? 0 : 1
  };
}
function diffSchemaPolicy(policyYaml, rawSchemaText, options = {}) {
  const parsedPolicy = parseExistingMaskingYaml(policyYaml);
  const parsedSchema = parseSchemaImportText(rawSchemaText);
  if (parsedSchema.columns.length === 0) {
    throw new Error("No schema columns found in --schema input.");
  }
  const diff = diffSchemaAgainstPolicy({
    policyTables: parsedPolicy.tables,
    schemaColumns: parsedSchema.columns,
    stagingEmailDomain: options.emailDomain ?? parsedPolicy.emailDomain ?? parsedSchema.emailDomain ?? "anon.staging.eu",
    includeReviewComments: options.includeReviewComments ?? true
  });
  const exitCode2 = options.failOnMissing && diff.missingCount > 0 ? 10 : 0;
  return { ...diff, exitCode: exitCode2 };
}
var DEFAULT_IO = {
  stdout: (line) => process.stdout.write(line.endsWith("\n") ? line : `${line}
`),
  stderr: (line) => process.stderr.write(line.endsWith("\n") ? line : `${line}
`),
  readFile: (filePath) => fs.readFile(path.resolve(filePath), "utf8"),
  writeFile: async (filePath, content) => {
    const resolved = path.resolve(filePath);
    await fs.mkdir(path.dirname(resolved), { recursive: true });
    await fs.writeFile(resolved, content, "utf8");
  }
};
var CLI_HELP = `pgveil-policy v${PGVEIL_POLICY_VERSION} \u2014 Zero-dependency PII schema scanner, Tonic.ai migrator, flat-file masker & StrictPIIGuard gate

Usage:
  npx @pgveil/policy scan <schema.sql|schema.json> [--dialect postgres|mssql|mysql|oracle|mongodb] [--format markdown|json|sarif] [--fail-on-high] [--out report]
  npx @pgveil/policy init <schema.sql|schema.json> [--dialect postgres|mssql|mysql|oracle|mongodb] [--domain anon.staging.eu] [--out masking.yaml]
  npx @pgveil/policy validate <masking.yaml> [--schema schema.sql|schema-export.json]
  npx @pgveil/policy diff --policy <masking.yaml> --schema <schema.sql|schema-export.json> [--format yaml|sarif|pr-comment] [--sarif-out drift.sarif] [--pr-comment-out pr-comment.md] [--domain anon.staging.eu] [--out missing.yaml] [--fail-on-missing]
  npx @pgveil/policy import-tonic <workspace.json> [--dialect postgres|mssql|mysql|oracle|mongodb] [--domain anon.staging.eu] [--out masking.yaml]
  npx @pgveil/policy mask-file <input.csv|input.jsonl> [--format csv|jsonl] [--seed <hmac-seed>] [--domain anon.staging.eu] [--out masked.csv] [--report-out quality-report.json]

Exit codes:
  0   Passed (valid policy / zero unmapped PII drift)
  1   Syntax or configuration error
  10  StrictPIIGuard gate blocked (--fail-on-high or --fail-on-missing detected unmapped PII)
`;
function parseDialectFlag(raw) {
  if (!raw) return void 0;
  const v = raw.toLowerCase();
  if (v === "postgres" || v === "postgresql" || v === "pg") return "postgres";
  if (v === "mssql" || v === "sqlserver") return "mssql";
  if (v === "mysql" || v === "mariadb") return "mysql";
  if (v === "oracle") return "oracle";
  if (v === "mongodb" || v === "mongo") return "mongodb";
  return void 0;
}
function readFlag(args, flag) {
  const idx = args.indexOf(flag);
  if (idx >= 0 && idx + 1 < args.length) {
    return args[idx + 1];
  }
  return void 0;
}
function firstPositional(args) {
  for (let i = 0; i < args.length; i += 1) {
    const token = args[i];
    if (token.startsWith("--")) {
      if (token === "--dialect" || token === "--format" || token === "--domain" || token === "--out" || token === "--policy" || token === "--schema" || token === "--sarif-out" || token === "--pr-comment-out" || token === "--seed" || token === "--report-out") {
        i += 1;
      }
      continue;
    }
    return token;
  }
  return void 0;
}
async function runPolicyCli(argv, io = DEFAULT_IO) {
  const [command, ...rest] = argv;
  if (!command || command === "--help" || command === "-h" || command === "help") {
    io.stdout(CLI_HELP);
    return 0;
  }
  if (command === "--version" || command === "-v") {
    io.stdout(PGVEIL_POLICY_VERSION);
    return 0;
  }
  try {
    if (command === "scan") {
      const target = firstPositional(rest) ?? readFlag(rest, "--schema");
      if (!target) {
        io.stderr("Missing schema file path. Usage: pgveil-policy scan <schema.sql>");
        return 1;
      }
      const raw = await io.readFile(target);
      const dialect = parseDialectFlag(readFlag(rest, "--dialect")) ?? "postgres";
      const rawFmt = readFlag(rest, "--format");
      const format = rawFmt === "sarif" ? "sarif" : rawFmt === "json" ? "json" : "markdown";
      const failOnHigh = rest.includes("--fail-on-high");
      const outPath = readFlag(rest, "--out");
      const res = scanSchemaPii(raw, { dialect, format, failOnHigh, artifactUri: target });
      if (outPath) {
        await io.writeFile(outPath, res.report);
      } else {
        io.stdout(res.report);
      }
      if (res.exitCode === 10) {
        io.stderr(
          `[StrictPIIGuard] Blocked (exit 10): ${res.highRiskCount} high-risk PII column(s) detected.`
        );
      }
      return res.exitCode;
    }
    if (command === "init") {
      const target = firstPositional(rest) ?? readFlag(rest, "--schema");
      if (!target) {
        io.stderr("Missing schema file path. Usage: pgveil-policy init <schema.sql> [--out masking.yaml]");
        return 1;
      }
      const raw = await io.readFile(target);
      const dialect = parseDialectFlag(readFlag(rest, "--dialect"));
      const emailDomain = readFlag(rest, "--domain");
      const outPath = readFlag(rest, "--out");
      const res = generateMaskingPolicy(raw, {
        dialect,
        emailDomain,
        includeReviewComments: !rest.includes("--no-review-comments")
      });
      if (outPath) {
        await io.writeFile(outPath, res.yaml);
        io.stderr(
          `[pgveil-policy] Wrote ${outPath} (${res.tables.length} tables, ${res.columnsCount} columns, ${res.reviewRequiredCount} review markers).`
        );
      } else {
        io.stdout(res.yaml);
      }
      return 0;
    }
    if (command === "validate") {
      const policyPath = firstPositional(rest) ?? readFlag(rest, "--policy") ?? "./masking.yaml";
      const schemaPath = readFlag(rest, "--schema");
      const policyRaw = await io.readFile(policyPath);
      const schemaRaw = schemaPath ? await io.readFile(schemaPath) : void 0;
      const res = validateMaskingPolicy(policyRaw, schemaRaw);
      for (const issue of res.validation.issues) {
        io.stderr(
          `[${issue.severity.toUpperCase()}] ${issue.code} (${issue.tableName}.${issue.columnName}): ${issue.message}`
        );
      }
      if (res.valid) {
        io.stdout(
          `OK: ${policyPath} is valid (${res.tablesCount} tables, ${res.validation.warnings.length} warnings).`
        );
      }
      return res.exitCode;
    }
    if (command === "diff") {
      const policyPath = readFlag(rest, "--policy") ?? "./masking.yaml";
      const schemaPath = readFlag(rest, "--schema") ?? firstPositional(rest);
      if (!schemaPath) {
        io.stderr("Missing --schema path. Usage: pgveil-policy diff --policy masking.yaml --schema schema.sql");
        return 1;
      }
      const outPath = readFlag(rest, "--out");
      const sarifOutPath = readFlag(rest, "--sarif-out");
      const prCommentOutPath = readFlag(rest, "--pr-comment-out");
      const diffFormat = readFlag(rest, "--format") ?? "yaml";
      const emailDomain = readFlag(rest, "--domain");
      const failOnMissing = rest.includes("--fail-on-missing");
      const [policyRaw, schemaRaw] = await Promise.all([
        io.readFile(policyPath),
        io.readFile(schemaPath)
      ]);
      const res = diffSchemaPolicy(policyRaw, schemaRaw, {
        emailDomain,
        failOnMissing,
        includeReviewComments: !rest.includes("--no-review-comments")
      });
      const sarifJson = JSON.stringify(
        buildSchemaDiffSarifReport(res, {
          policyUri: policyPath,
          schemaUri: schemaPath,
          toolVersion: PGVEIL_POLICY_VERSION
        }),
        null,
        2
      );
      const prCommentMd = buildPrCommentMarkdown(res, policyPath);
      if (sarifOutPath) {
        await io.writeFile(sarifOutPath, sarifJson);
      }
      if (prCommentOutPath) {
        await io.writeFile(prCommentOutPath, prCommentMd);
      }
      if (outPath && res.missingCount > 0) {
        await io.writeFile(outPath, res.yamlSnippet);
      }
      if (diffFormat === "sarif") {
        io.stdout(sarifJson);
      } else if (diffFormat === "pr-comment") {
        io.stdout(prCommentMd);
      } else {
        io.stdout(res.yamlSnippet);
      }
      if (res.exitCode === 10) {
        io.stderr(
          `[StrictPIIGuard] Schema drift blocked (exit 10): ${res.missingCount} unmapped column(s) across ${res.missingTablesCount} table(s).`
        );
      }
      return res.exitCode;
    }
    if (command === "import-tonic") {
      const target = firstPositional(rest);
      if (!target) {
        io.stderr("Missing Tonic workspace JSON path. Usage: pgveil-policy import-tonic <workspace.json> [--out masking.yaml]");
        return 1;
      }
      const raw = await io.readFile(target);
      const dialect = parseDialectFlag(readFlag(rest, "--dialect"));
      const emailDomain = readFlag(rest, "--domain");
      const outPath = readFlag(rest, "--out");
      const migrated = migrateTonicWorkspaceToPgveil(raw, { dialect, emailDomain });
      if (outPath) {
        await io.writeFile(outPath, migrated.maskingYaml);
        io.stderr(
          `[pgveil-policy] Migrated Tonic workspace '${migrated.workspaceName}' -> ${outPath} (${migrated.tablesCount} tables, ${migrated.columnsMappedCount} columns, ${migrated.warnings.length} warnings).`
        );
      } else {
        io.stdout(migrated.maskingYaml);
      }
      return 0;
    }
    if (command === "mask-file") {
      const target = firstPositional(rest);
      if (!target) {
        io.stderr("Missing flat-file path. Usage: pgveil-policy mask-file <input.csv|input.jsonl> [--format csv|jsonl] [--out masked.csv]");
        return 1;
      }
      const raw = await io.readFile(target);
      const fmtFlag = readFlag(rest, "--format");
      const format = fmtFlag === "jsonl" || fmtFlag === "ndjson" || target.endsWith(".jsonl") || target.endsWith(".ndjson") ? "jsonl" : "csv";
      const seed = readFlag(rest, "--seed") ?? process.env.PGVEIL_HMAC_SECRET ?? "pgveil-shared-hmac-seed";
      const emailDomain = readFlag(rest, "--domain") ?? "anon.staging.eu";
      const outPath = readFlag(rest, "--out");
      const reportOutPath = readFlag(rest, "--report-out");
      const masked = maskFlatFileContent({
        input: raw,
        format,
        seed,
        emailDomain
      });
      if (reportOutPath) {
        await io.writeFile(reportOutPath, JSON.stringify(masked.report, null, 2));
      }
      if (outPath) {
        await io.writeFile(outPath, masked.output);
        io.stderr(
          `[pgveil-policy] Masked ${masked.report.rowCountAfter} ${format.toUpperCase()} rows -> ${outPath} (Utility ${masked.report.overallUtilityScore}/100, Raw PII leaks: ${masked.report.rawPiiLeakCount}).`
        );
      } else {
        io.stdout(masked.output);
      }
      return masked.report.doraCompliant ? 0 : 10;
    }
    io.stderr(`Unknown command "${command}". Run "pgveil-policy --help" for usage.`);
    return 1;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    io.stderr(`[pgveil-policy] Error: ${msg}`);
    return 1;
  }
}

// packages/policy-cli/src/cli.ts
var exitCode = await runPolicyCli(process.argv.slice(2));
if (exitCode !== 0) {
  process.exitCode = exitCode;
}
