//! 100% Pure-Rust read-only SQLite 3 B-tree file reader (`SQLite format 3\0`).
//!
//! Zero C/C++ dependencies (`no rusqlite`, `no libsqlite3-sys`). Parses the 100-byte SQLite 3
//! database header, varints, serial types, table-interior (`0x05`) and table-leaf (`0x0D`) B-tree
//! pages (including overflow chains), `sqlite_master` schema column definitions, and evaluates
//! strictly read-only `SELECT` queries while failing closed (`SQLITE_WRITE_FORBIDDEN`) on any
//! write/DDL statement.

use std::collections::HashSet;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{CoreError, CoreResult};

const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SqliteValue {
    Null,
    Integer(i64),
    Real(f64),
    Text(String),
    Blob(Vec<u8>),
}

impl SqliteValue {
    pub fn display_string(&self) -> String {
        match self {
            Self::Null => String::new(),
            Self::Integer(v) => v.to_string(),
            Self::Real(v) => v.to_string(),
            Self::Text(s) => s.clone(),
            Self::Blob(b) => format!("<blob:{} bytes>", b.len()),
        }
    }

    pub fn to_json(&self) -> Value {
        match self {
            Self::Null => Value::Null,
            Self::Integer(v) => Value::Number((*v).into()),
            Self::Real(v) => serde_json::Number::from_f64(*v)
                .map(Value::Number)
                .unwrap_or(Value::Null),
            Self::Text(s) => Value::String(s.clone()),
            Self::Blob(b) => Value::String(format!("<blob:{} bytes>", b.len())),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SqliteQueryResult {
    pub table: String,
    pub columns: Vec<String>,
    pub rows: Vec<Vec<SqliteValue>>,
    pub row_count: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TextEncoding {
    Utf8,
    Utf16Le,
    Utf16Be,
}

#[derive(Debug, Clone)]
struct DbHeader {
    page_size: usize,
    usable_size: usize,
    encoding: TextEncoding,
}

#[derive(Debug, Clone)]
struct TableColumn {
    name: String,
    is_integer_primary_key: bool,
    /// Rows written before the column was added do not store its value, which is this default.
    has_default: bool,
}

#[derive(Debug, Clone)]
struct TableSchema {
    name: String,
    root_page: u32,
    columns: Vec<TableColumn>,
}

#[derive(Debug, Clone)]
enum WhereOp {
    Eq(String),
    Ne(String),
    IsNull,
    IsNotNull,
}

#[derive(Debug, Clone)]
struct WhereClause {
    column: String,
    op: WhereOp,
}

#[derive(Debug, Clone)]
enum SelectProjection {
    All,
    CountAll,
    Columns(Vec<String>),
}

#[derive(Debug, Clone)]
pub struct ParsedSelectQuery {
    projection: SelectProjection,
    table: String,
    wheres: Vec<WhereClause>,
    limit: Option<usize>,
}

/// Validate that `sql` is a strictly read-only single `SELECT` query, rejecting any write/DDL
/// keyword (`INSERT`, `UPDATE`, `DELETE`, `DROP`, `ALTER`, `CREATE`, `ATTACH`, `PRAGMA`, etc.)
/// with `SQLITE_WRITE_FORBIDDEN`.
pub fn validate_readonly_select_sql(sql: &str) -> CoreResult<ParsedSelectQuery> {
    let trimmed = sql.trim();
    if trimmed.is_empty() {
        return Err(CoreError::coded(
            "INVALID_SQL",
            "SQL query must not be empty.",
        ));
    }

    let without_trailing_semi = trimmed.strip_suffix(';').unwrap_or(trimmed).trim();
    if contains_unquoted_semicolon_or_comment(without_trailing_semi) {
        return Err(CoreError::policy(
            "SQLITE_WRITE_FORBIDDEN",
            "Multi-statement SQL and SQL comments are forbidden in read-only SQLite evaluator.",
        ));
    }

    let tokens = tokenize_sql(without_trailing_semi)?;
    if tokens.is_empty() {
        return Err(CoreError::coded(
            "INVALID_SQL",
            "SQL query must not be empty.",
        ));
    }

    for tok in &tokens {
        if let SqlTok::Word(w) = tok {
            let up = w.to_ascii_uppercase();
            if matches!(
                up.as_str(),
                "INSERT"
                    | "UPDATE"
                    | "DELETE"
                    | "DROP"
                    | "ALTER"
                    | "CREATE"
                    | "ATTACH"
                    | "DETACH"
                    | "PRAGMA"
                    | "VACUUM"
                    | "REPLACE"
                    | "REINDEX"
                    | "BEGIN"
                    | "COMMIT"
                    | "ROLLBACK"
                    | "SAVEPOINT"
                    | "RELEASE"
                    | "EXEC"
                    | "EXECUTE"
            ) {
                return Err(CoreError::policy(
                    "SQLITE_WRITE_FORBIDDEN",
                    format!(
                        "Write or DDL SQL keyword '{up}' is forbidden in read-only SQLite evaluator."
                    ),
                ));
            }
        }
    }

    let mut pos = 0usize;
    match tokens.get(pos) {
        Some(SqlTok::Word(w)) if w.eq_ignore_ascii_case("SELECT") => {
            pos += 1;
        }
        _ => {
            return Err(CoreError::policy(
                "SQLITE_WRITE_FORBIDDEN",
                "Only read-only SELECT queries are permitted.",
            ));
        }
    }

    let from_idx = tokens[pos..]
        .iter()
        .position(|t| matches!(t, SqlTok::Word(w) if w.eq_ignore_ascii_case("FROM")))
        .map(|rel| pos + rel)
        .ok_or_else(|| {
            CoreError::coded("INVALID_SQL", "SELECT query must include FROM <table>.")
        })?;

    let proj_tokens = &tokens[pos..from_idx];
    let projection = parse_projection(proj_tokens)?;
    pos = from_idx + 1;

    let table = match tokens.get(pos) {
        Some(SqlTok::Word(w)) | Some(SqlTok::Ident(w)) => {
            pos += 1;
            w.clone()
        }
        _ => {
            return Err(CoreError::coded(
                "INVALID_SQL",
                "Expected table name after FROM.",
            ));
        }
    };

    let mut wheres = Vec::new();
    if matches!(tokens.get(pos), Some(SqlTok::Word(w)) if w.eq_ignore_ascii_case("WHERE")) {
        pos += 1;
        loop {
            let col = match tokens.get(pos) {
                Some(SqlTok::Word(w)) | Some(SqlTok::Ident(w)) => {
                    pos += 1;
                    w.clone()
                }
                _ => {
                    return Err(CoreError::coded(
                        "INVALID_SQL",
                        "Expected column name in WHERE clause.",
                    ));
                }
            };
            let op = match tokens.get(pos) {
                Some(SqlTok::Eq) => {
                    pos += 1;
                    let lit = parse_sql_literal(tokens.get(pos))?;
                    pos += 1;
                    WhereOp::Eq(lit)
                }
                Some(SqlTok::Ne) => {
                    pos += 1;
                    let lit = parse_sql_literal(tokens.get(pos))?;
                    pos += 1;
                    WhereOp::Ne(lit)
                }
                Some(SqlTok::Word(w)) if w.eq_ignore_ascii_case("IS") => {
                    pos += 1;
                    if matches!(tokens.get(pos), Some(SqlTok::Word(n)) if n.eq_ignore_ascii_case("NOT"))
                    {
                        pos += 1;
                        if !matches!(tokens.get(pos), Some(SqlTok::Word(nu)) if nu.eq_ignore_ascii_case("NULL"))
                        {
                            return Err(CoreError::coded(
                                "INVALID_SQL",
                                "Expected NULL after IS NOT.",
                            ));
                        }
                        pos += 1;
                        WhereOp::IsNotNull
                    } else if matches!(tokens.get(pos), Some(SqlTok::Word(nu)) if nu.eq_ignore_ascii_case("NULL"))
                    {
                        pos += 1;
                        WhereOp::IsNull
                    } else {
                        return Err(CoreError::coded("INVALID_SQL", "Expected NULL after IS."));
                    }
                }
                _ => {
                    return Err(CoreError::coded(
                        "INVALID_SQL",
                        format!("Unsupported WHERE operator near column '{col}'."),
                    ));
                }
            };
            wheres.push(WhereClause { column: col, op });
            if matches!(tokens.get(pos), Some(SqlTok::Word(w)) if w.eq_ignore_ascii_case("AND")) {
                pos += 1;
                continue;
            }
            break;
        }
    }

    let mut limit = None;
    if matches!(tokens.get(pos), Some(SqlTok::Word(w)) if w.eq_ignore_ascii_case("LIMIT")) {
        pos += 1;
        let lim_str = parse_sql_literal(tokens.get(pos))?;
        pos += 1;
        let parsed = lim_str.parse::<usize>().map_err(|_| {
            CoreError::coded("INVALID_SQL", format!("Invalid LIMIT value '{lim_str}'."))
        })?;
        limit = Some(parsed);
    }

    if pos != tokens.len() {
        return Err(CoreError::coded(
            "INVALID_SQL",
            "Unsupported trailing SQL syntax (only SELECT ... FROM ... [WHERE ...] [LIMIT N] is supported).",
        ));
    }

    Ok(ParsedSelectQuery {
        projection,
        table,
        wheres,
        limit,
    })
}

fn parse_projection(tokens: &[SqlTok]) -> CoreResult<SelectProjection> {
    if tokens.is_empty() {
        return Err(CoreError::coded(
            "INVALID_SQL",
            "SELECT requires column list or *.",
        ));
    }
    if tokens.len() == 1 && matches!(tokens[0], SqlTok::Star) {
        return Ok(SelectProjection::All);
    }
    if tokens.len() == 4
        && matches!(&tokens[0], SqlTok::Word(w) if w.eq_ignore_ascii_case("COUNT"))
        && matches!(tokens[1], SqlTok::LParen)
        && matches!(tokens[2], SqlTok::Star)
        && matches!(tokens[3], SqlTok::RParen)
    {
        return Ok(SelectProjection::CountAll);
    }

    let mut cols = Vec::new();
    let mut expect_col = true;
    for tok in tokens {
        if expect_col {
            match tok {
                SqlTok::Word(w) | SqlTok::Ident(w) => {
                    cols.push(w.clone());
                    expect_col = false;
                }
                _ => {
                    return Err(CoreError::coded(
                        "INVALID_SQL",
                        "Invalid column name in SELECT projection.",
                    ));
                }
            }
        } else if matches!(tok, SqlTok::Comma) {
            expect_col = true;
        } else {
            return Err(CoreError::coded(
                "INVALID_SQL",
                "Expected comma between SELECT columns.",
            ));
        }
    }
    if expect_col || cols.is_empty() {
        return Err(CoreError::coded(
            "INVALID_SQL",
            "Trailing comma or empty column list in SELECT.",
        ));
    }
    Ok(SelectProjection::Columns(cols))
}

fn parse_sql_literal(tok: Option<&SqlTok>) -> CoreResult<String> {
    match tok {
        Some(SqlTok::Str(s)) | Some(SqlTok::Word(s)) => Ok(s.clone()),
        _ => Err(CoreError::coded(
            "INVALID_SQL",
            "Expected literal value in WHERE/LIMIT clause.",
        )),
    }
}

#[derive(Debug, Clone)]
enum SqlTok {
    Word(String),
    Ident(String),
    Str(String),
    Star,
    Comma,
    LParen,
    RParen,
    Eq,
    Ne,
}

fn contains_unquoted_semicolon_or_comment(sql: &str) -> bool {
    let bytes = sql.as_bytes();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
        } else if in_double {
            if b == b'"' {
                in_double = false;
            }
        } else if b == b'\'' {
            in_single = true;
        } else if b == b'"' {
            in_double = true;
        } else if b == b';'
            || (b == b'-' && bytes.get(i + 1) == Some(&b'-'))
            || (b == b'/' && bytes.get(i + 1) == Some(&b'*'))
        {
            return true;
        }
        i += 1;
    }
    false
}

fn tokenize_sql(sql: &str) -> CoreResult<Vec<SqlTok>> {
    let mut out = Vec::new();
    let chars: Vec<(usize, char)> = sql.char_indices().collect();
    let mut i = 0usize;
    while i < chars.len() {
        let (byte_idx, ch) = chars[i];
        if ch.is_whitespace() {
            i += 1;
            continue;
        }
        match ch {
            '*' => {
                out.push(SqlTok::Star);
                i += 1;
            }
            ',' => {
                out.push(SqlTok::Comma);
                i += 1;
            }
            '(' => {
                out.push(SqlTok::LParen);
                i += 1;
            }
            ')' => {
                out.push(SqlTok::RParen);
                i += 1;
            }
            '=' => {
                out.push(SqlTok::Eq);
                i += 1;
            }
            '!' if chars.get(i + 1).is_some_and(|(_, c)| *c == '=') => {
                out.push(SqlTok::Ne);
                i += 2;
            }
            '<' if chars.get(i + 1).is_some_and(|(_, c)| *c == '>') => {
                out.push(SqlTok::Ne);
                i += 2;
            }
            '\'' => {
                i += 1;
                let mut val = String::new();
                let mut closed = false;
                while i < chars.len() {
                    let c = chars[i].1;
                    if c == '\'' {
                        if chars.get(i + 1).is_some_and(|(_, nc)| *nc == '\'') {
                            val.push('\'');
                            i += 2;
                            continue;
                        }
                        closed = true;
                        i += 1;
                        break;
                    }
                    val.push(c);
                    i += 1;
                }
                if !closed {
                    return Err(CoreError::coded(
                        "INVALID_SQL",
                        "Unterminated SQL string literal.",
                    ));
                }
                out.push(SqlTok::Str(val));
            }
            '"' | '`' => {
                let quote = ch;
                i += 1;
                let mut val = String::new();
                let mut closed = false;
                while i < chars.len() {
                    let c = chars[i].1;
                    if c == quote {
                        closed = true;
                        i += 1;
                        break;
                    }
                    val.push(c);
                    i += 1;
                }
                if !closed {
                    return Err(CoreError::coded(
                        "INVALID_SQL",
                        "Unterminated SQL identifier.",
                    ));
                }
                out.push(SqlTok::Ident(val));
            }
            c if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') => {
                let start = byte_idx;
                let mut end = byte_idx + c.len_utf8();
                i += 1;
                while i < chars.len() {
                    let (bi, nc) = chars[i];
                    if nc.is_ascii_alphanumeric() || matches!(nc, '_' | '-' | '.') {
                        end = bi + nc.len_utf8();
                        i += 1;
                    } else {
                        break;
                    }
                }
                out.push(SqlTok::Word(sql[start..end].to_string()));
            }
            other => {
                return Err(CoreError::coded(
                    "INVALID_SQL",
                    format!("Unsupported SQL token character '{other}'."),
                ));
            }
        }
    }
    Ok(out)
}

/// Evaluate a read-only SQL `SELECT` query against raw SQLite 3 database file bytes.
pub fn query_sqlite_bytes(db_bytes: &[u8], sql: &str) -> CoreResult<SqliteQueryResult> {
    let parsed = validate_readonly_select_sql(sql)?;
    let header = parse_db_header(db_bytes)?;

    let master_rows = read_table_rows(db_bytes, &header, 1)?;
    let schema = find_table_schema(&master_rows, &parsed.table)?;

    let projected: Vec<usize> = match &parsed.projection {
        SelectProjection::All => (0..schema.columns.len()).collect(),
        SelectProjection::CountAll => Vec::new(),
        SelectProjection::Columns(names) => names
            .iter()
            .map(|name| column_index(&schema, name))
            .collect::<CoreResult<_>>()?,
    };
    let filtered: Vec<usize> = parsed
        .wheres
        .iter()
        .map(|w| column_index(&schema, &w.column))
        .collect::<CoreResult<_>>()?;

    let raw_rows = read_table_rows(db_bytes, &header, schema.root_page)?;
    // LIMIT applies to the rows of the answer. A count is one row over all matches.
    let limit = parsed.limit.unwrap_or(usize::MAX);
    let max_matches = match parsed.projection {
        SelectProjection::CountAll => usize::MAX,
        _ => limit,
    };
    let mut matching_rows: Vec<Vec<SqliteValue>> = Vec::new();
    for (rowid, mut vals) in raw_rows {
        if matching_rows.len() >= max_matches {
            break;
        }
        if vals.len() > schema.columns.len() {
            return Err(unsupported_schema(&schema.name, "its rows store more values than it has columns"));
        }
        let stored = vals.len();
        vals.resize(schema.columns.len(), SqliteValue::Null);
        // SQLite `INTEGER PRIMARY KEY` stores NULL in the record and aliases `rowid`.
        for (idx, col) in schema.columns.iter().enumerate() {
            if col.is_integer_primary_key && matches!(vals.get(idx), Some(SqliteValue::Null)) {
                if let Some(slot) = vals.get_mut(idx) {
                    *slot = SqliteValue::Integer(rowid);
                }
            }
        }
        let is_unread = |idx: usize| idx >= stored && schema.columns[idx].has_default;
        // One condition that fails leaves the row out, whatever the values that are not read.
        if parsed
            .wheres
            .iter()
            .zip(&filtered)
            .any(|(w, &idx)| !is_unread(idx) && !value_matches(&vals[idx], &w.op))
        {
            continue;
        }
        if let Some(&idx) = projected.iter().chain(&filtered).find(|&&idx| is_unread(idx)) {
            return Err(unsupported_schema(
                &schema.name,
                &format!(
                    "a row is older than column '{}' and has its default value, which is not read",
                    schema.columns[idx].name
                ),
            ));
        }
        matching_rows.push(vals);
    }

    match parsed.projection {
        SelectProjection::CountAll => {
            let mut rows = vec![vec![SqliteValue::Integer(matching_rows.len() as i64)]];
            rows.truncate(limit);
            Ok(SqliteQueryResult {
                table: schema.name,
                columns: vec!["COUNT(*)".to_string()],
                row_count: rows.len(),
                rows,
            })
        }
        SelectProjection::All => {
            let row_count = matching_rows.len();
            Ok(SqliteQueryResult {
                table: schema.name,
                columns: schema.columns.into_iter().map(|c| c.name).collect(),
                rows: matching_rows,
                row_count,
            })
        }
        SelectProjection::Columns(columns) => {
            let rows: Vec<Vec<SqliteValue>> = matching_rows
                .into_iter()
                .map(|row| projected.iter().map(|&idx| row[idx].clone()).collect())
                .collect();
            let row_count = rows.len();
            Ok(SqliteQueryResult {
                table: schema.name,
                columns,
                rows,
                row_count,
            })
        }
    }
}

fn column_index(schema: &TableSchema, name: &str) -> CoreResult<usize> {
    schema
        .columns
        .iter()
        .position(|c| c.name.eq_ignore_ascii_case(name))
        .ok_or_else(|| {
            CoreError::coded(
                "SQLITE_COLUMN_NOT_FOUND",
                format!("Column '{name}' not found in table '{}'.", schema.name),
            )
        })
}

/// Read a local SQLite 3 file (e.g., `0600` pulled DB) and evaluate a read-only `SELECT` query.
///
/// When a companion `<path>-wal` write-ahead log exists, all valid committed WAL transactions
/// are replayed in memory before executing the query so Room/Android WAL-mode databases return
/// up-to-date committed rows.
pub fn query_sqlite_file(path: &Path, sql: &str) -> CoreResult<SqliteQueryResult> {
    let parsed = validate_readonly_select_sql(sql)?;
    let _ = parsed;
    let bytes = std::fs::read(path)?;
    let mut wal_os = path.as_os_str().to_os_string();
    wal_os.push("-wal");
    let wal_path = std::path::PathBuf::from(wal_os);
    if let Ok(wal_bytes) = std::fs::read(&wal_path) {
        if !wal_bytes.is_empty() {
            let merged = apply_wal_bytes(&bytes, &wal_bytes)?;
            return query_sqlite_bytes(&merged, sql);
        }
    }
    query_sqlite_bytes(&bytes, sql)
}

const WAL_MAGIC_LE: u32 = 0x377f_0682;
const WAL_MAGIC_BE: u32 = 0x377f_0683;
const WAL_FORMAT_VERSION: u32 = 3_007_000;
const WAL_HEADER_SIZE: usize = 32;
const WAL_FRAME_HEADER_SIZE: usize = 24;
const MAX_WAL_REPLAY_DB_BYTES: usize = 256 * 1024 * 1024;

fn wal_checksum(data: &[u8], mut s0: u32, mut s1: u32, big_endian: bool) -> (u32, u32) {
    for chunk in data.as_chunks::<8>().0 {
        let (x0, x1) = if big_endian {
            (
                u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]),
                u32::from_be_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]),
            )
        } else {
            (
                u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]),
                u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]),
            )
        };
        s0 = s0.wrapping_add(x0).wrapping_add(s1);
        s1 = s1.wrapping_add(x1).wrapping_add(s0);
    }
    (s0, s1)
}

/// Replay all valid, committed SQLite WAL frames from `wal_bytes` onto a copy of `db_bytes`.
///
/// Uncommitted trailing frames, stale frames with mismatched header salts, or truncated/corrupt
/// frames after the last valid commit are safely ignored per SQLite WAL recovery rules.
pub fn apply_wal_bytes(db_bytes: &[u8], wal_bytes: &[u8]) -> CoreResult<Vec<u8>> {
    let mut merged = db_bytes.to_vec();
    if wal_bytes.len() < WAL_HEADER_SIZE {
        return Ok(merged);
    }
    let magic = u32::from_be_bytes([wal_bytes[0], wal_bytes[1], wal_bytes[2], wal_bytes[3]]);
    let big_endian = match magic {
        WAL_MAGIC_LE => false,
        WAL_MAGIC_BE => true,
        _ => return Ok(merged),
    };
    let version = u32::from_be_bytes([wal_bytes[4], wal_bytes[5], wal_bytes[6], wal_bytes[7]]);
    if version != WAL_FORMAT_VERSION {
        return Ok(merged);
    }
    let wal_page_size =
        u32::from_be_bytes([wal_bytes[8], wal_bytes[9], wal_bytes[10], wal_bytes[11]]) as usize;
    if !(512..=65536).contains(&wal_page_size) || !wal_page_size.is_power_of_two() {
        return Ok(merged);
    }
    if db_bytes.len() >= 100 {
        let db_header = parse_db_header(db_bytes)?;
        if db_header.page_size != wal_page_size {
            return Ok(merged);
        }
    }
    let salt1 = u32::from_be_bytes([wal_bytes[16], wal_bytes[17], wal_bytes[18], wal_bytes[19]]);
    let salt2 = u32::from_be_bytes([wal_bytes[20], wal_bytes[21], wal_bytes[22], wal_bytes[23]]);
    let hdr_cksum1 =
        u32::from_be_bytes([wal_bytes[24], wal_bytes[25], wal_bytes[26], wal_bytes[27]]);
    let hdr_cksum2 =
        u32::from_be_bytes([wal_bytes[28], wal_bytes[29], wal_bytes[30], wal_bytes[31]]);
    let (mut s0, mut s1) = wal_checksum(&wal_bytes[0..24], 0, 0, big_endian);
    if s0 != hdr_cksum1 || s1 != hdr_cksum2 {
        return Ok(merged);
    }

    let frame_size = WAL_FRAME_HEADER_SIZE + wal_page_size;
    let mut offset = WAL_HEADER_SIZE;
    let mut pending_tx: Vec<(u32, &[u8])> = Vec::new();

    while offset + frame_size <= wal_bytes.len() {
        let fhdr = &wal_bytes[offset..offset + WAL_FRAME_HEADER_SIZE];
        let page_data = &wal_bytes[offset + WAL_FRAME_HEADER_SIZE..offset + frame_size];
        let page_no = u32::from_be_bytes([fhdr[0], fhdr[1], fhdr[2], fhdr[3]]);
        let db_size_after_commit = u32::from_be_bytes([fhdr[4], fhdr[5], fhdr[6], fhdr[7]]);
        let f_salt1 = u32::from_be_bytes([fhdr[8], fhdr[9], fhdr[10], fhdr[11]]);
        let f_salt2 = u32::from_be_bytes([fhdr[12], fhdr[13], fhdr[14], fhdr[15]]);
        let f_cksum1 = u32::from_be_bytes([fhdr[16], fhdr[17], fhdr[18], fhdr[19]]);
        let f_cksum2 = u32::from_be_bytes([fhdr[20], fhdr[21], fhdr[22], fhdr[23]]);

        if page_no == 0 || f_salt1 != salt1 || f_salt2 != salt2 {
            break;
        }
        let (c0, c1) = wal_checksum(&fhdr[0..8], s0, s1, big_endian);
        let (c0, c1) = wal_checksum(page_data, c0, c1, big_endian);
        if c0 != f_cksum1 || c1 != f_cksum2 {
            break;
        }
        s0 = c0;
        s1 = c1;

        pending_tx.push((page_no, page_data));
        if db_size_after_commit > 0 {
            let target_len = (db_size_after_commit as usize)
                .checked_mul(wal_page_size)
                .ok_or_else(|| CoreError::coded("SQLITE_INVALID_FILE", "WAL db_size overflow."))?;
            if target_len > MAX_WAL_REPLAY_DB_BYTES {
                return Err(CoreError::coded(
                    "SQLITE_INVALID_FILE",
                    format!("WAL commit size ({target_len} bytes) exceeds safety limit."),
                ));
            }
            for (pg, bytes) in pending_tx.drain(..) {
                let Some(start) = (pg as usize - 1).checked_mul(wal_page_size) else {
                    continue;
                };
                let Some(end) = start.checked_add(wal_page_size) else {
                    continue;
                };
                if end > MAX_WAL_REPLAY_DB_BYTES {
                    return Err(CoreError::coded(
                        "SQLITE_INVALID_FILE",
                        "WAL page offset exceeds safety limit.",
                    ));
                }
                if merged.len() < end {
                    merged.resize(end, 0);
                }
                merged[start..end].copy_from_slice(bytes);
            }
            merged.resize(target_len, 0);
        }
        offset += frame_size;
    }

    Ok(merged)
}

fn value_matches(val: &SqliteValue, op: &WhereOp) -> bool {
    match op {
        WhereOp::IsNull => matches!(val, SqliteValue::Null),
        WhereOp::IsNotNull => !matches!(val, SqliteValue::Null),
        WhereOp::Eq(expected) => value_equals_literal(val, expected),
        WhereOp::Ne(expected) => {
            !matches!(val, SqliteValue::Null) && !value_equals_literal(val, expected)
        }
    }
}

fn value_equals_literal(val: &SqliteValue, literal: &str) -> bool {
    match val {
        SqliteValue::Null => false,
        SqliteValue::Integer(v) => literal.parse::<i64>().is_ok_and(|n| n == *v),
        SqliteValue::Real(v) => literal.parse::<f64>().is_ok_and(|n| (n - *v).abs() < 1e-9),
        SqliteValue::Text(s) => s == literal,
        SqliteValue::Blob(_) => false,
    }
}

fn parse_db_header(bytes: &[u8]) -> CoreResult<DbHeader> {
    if bytes.len() < 100 || &bytes[0..16] != SQLITE_MAGIC {
        return Err(CoreError::coded(
            "SQLITE_INVALID_FILE",
            "File does not begin with valid 'SQLite format 3\\0' header.",
        ));
    }
    let raw_ps = u16::from_be_bytes([bytes[16], bytes[17]]);
    let page_size = if raw_ps == 1 {
        65536usize
    } else {
        usize::from(raw_ps)
    };
    if !(512..=65536).contains(&page_size) || !page_size.is_power_of_two() {
        return Err(CoreError::coded(
            "SQLITE_INVALID_FILE",
            format!("Invalid SQLite page size: {page_size}"),
        ));
    }
    let reserved = usize::from(bytes[20]);
    if reserved >= page_size.saturating_sub(35) {
        return Err(CoreError::coded(
            "SQLITE_INVALID_FILE",
            "Invalid SQLite reserved space per page.",
        ));
    }
    let usable_size = page_size - reserved;
    let enc_raw = u32::from_be_bytes([bytes[56], bytes[57], bytes[58], bytes[59]]);
    let encoding = match enc_raw {
        2 => TextEncoding::Utf16Le,
        3 => TextEncoding::Utf16Be,
        _ => TextEncoding::Utf8,
    };
    Ok(DbHeader {
        page_size,
        usable_size,
        encoding,
    })
}

fn page_slice<'a>(db: &'a [u8], header: &DbHeader, page_no: u32) -> CoreResult<&'a [u8]> {
    if page_no == 0 {
        return Err(CoreError::coded(
            "SQLITE_INVALID_FILE",
            "SQLite page numbers are 1-based; encountered page 0.",
        ));
    }
    let idx = (page_no as usize - 1) * header.page_size;
    let end = idx + header.page_size;
    db.get(idx..end).ok_or_else(|| {
        CoreError::coded(
            "SQLITE_INVALID_FILE",
            format!(
                "SQLite page {page_no} out of bounds (file len={}).",
                db.len()
            ),
        )
    })
}

fn read_table_rows(
    db: &[u8],
    header: &DbHeader,
    root_page: u32,
) -> CoreResult<Vec<(i64, Vec<SqliteValue>)>> {
    let mut rows = Vec::new();
    let mut visited = HashSet::new();
    collect_btree_table_rows(db, header, root_page, &mut visited, &mut rows)?;
    Ok(rows)
}

fn collect_btree_table_rows(
    db: &[u8],
    header: &DbHeader,
    page_no: u32,
    visited: &mut HashSet<u32>,
    out: &mut Vec<(i64, Vec<SqliteValue>)>,
) -> CoreResult<()> {
    if !visited.insert(page_no) {
        return Err(CoreError::coded(
            "SQLITE_INVALID_FILE",
            format!("Cycle detected in SQLite B-tree at page {page_no}."),
        ));
    }
    let page = page_slice(db, header, page_no)?;
    let hdr_off = if page_no == 1 { 100usize } else { 0usize };
    if hdr_off + 8 > page.len() {
        return Err(CoreError::coded(
            "SQLITE_INVALID_FILE",
            "Truncated SQLite B-tree page header.",
        ));
    }
    let page_type = page[hdr_off];
    let cell_count = usize::from(u16::from_be_bytes([page[hdr_off + 3], page[hdr_off + 4]]));

    match page_type {
        0x0D => {
            // Table Leaf B-tree page
            let ptr_base = hdr_off + 8;
            if ptr_base + cell_count * 2 > page.len() {
                return Err(CoreError::coded(
                    "SQLITE_INVALID_FILE",
                    "Truncated cell pointer array on table leaf page.",
                ));
            }
            for i in 0..cell_count {
                let cell_off = usize::from(u16::from_be_bytes([
                    page[ptr_base + i * 2],
                    page[ptr_base + i * 2 + 1],
                ]));
                if cell_off >= header.usable_size {
                    return Err(CoreError::coded(
                        "SQLITE_INVALID_FILE",
                        "SQLite cell offset out of page bounds.",
                    ));
                }
                let (payload_len_u64, n1) = read_varint(&page[cell_off..])?;
                let (rowid_u64, n2) = read_varint(&page[cell_off + n1..])?;
                let payload_len = payload_len_u64 as usize;
                let rowid = rowid_u64 as i64;
                let payload_start = cell_off + n1 + n2;
                let payload =
                    extract_table_leaf_payload(db, header, page, payload_start, payload_len)?;
                let vals = parse_record(&payload, header.encoding)?;
                out.push((rowid, vals));
            }
            Ok(())
        }
        0x05 => {
            // Table Interior B-tree page
            if hdr_off + 12 > page.len() {
                return Err(CoreError::coded(
                    "SQLITE_INVALID_FILE",
                    "Truncated SQLite interior page header.",
                ));
            }
            let right_child = u32::from_be_bytes([
                page[hdr_off + 8],
                page[hdr_off + 9],
                page[hdr_off + 10],
                page[hdr_off + 11],
            ]);
            let ptr_base = hdr_off + 12;
            if ptr_base + cell_count * 2 > page.len() {
                return Err(CoreError::coded(
                    "SQLITE_INVALID_FILE",
                    "Truncated cell pointer array on table interior page.",
                ));
            }
            for i in 0..cell_count {
                let cell_off = usize::from(u16::from_be_bytes([
                    page[ptr_base + i * 2],
                    page[ptr_base + i * 2 + 1],
                ]));
                if cell_off + 4 > page.len() {
                    return Err(CoreError::coded(
                        "SQLITE_INVALID_FILE",
                        "Truncated interior cell.",
                    ));
                }
                let left_child = u32::from_be_bytes([
                    page[cell_off],
                    page[cell_off + 1],
                    page[cell_off + 2],
                    page[cell_off + 3],
                ]);
                collect_btree_table_rows(db, header, left_child, visited, out)?;
            }
            collect_btree_table_rows(db, header, right_child, visited, out)
        }
        other => Err(CoreError::coded(
            "SQLITE_INVALID_FILE",
            format!("Unsupported SQLite B-tree page type 0x{other:02x} on page {page_no}."),
        )),
    }
}

fn extract_table_leaf_payload(
    db: &[u8],
    header: &DbHeader,
    page: &[u8],
    payload_start: usize,
    payload_len: usize,
) -> CoreResult<Vec<u8>> {
    let u = header.usable_size;
    let max_local = u.saturating_sub(35);
    let inline_len = if payload_len <= max_local {
        payload_len
    } else {
        let m = ((u.saturating_sub(12)) * 32 / 255).saturating_sub(23);
        let k = m + (payload_len - m).rem_euclid(u.saturating_sub(4).max(1));
        if k <= max_local { k } else { m }
    };

    if payload_start + inline_len > page.len() {
        return Err(CoreError::coded(
            "SQLITE_INVALID_FILE",
            "Truncated inline SQLite cell payload.",
        ));
    }

    let mut out = Vec::with_capacity(payload_len);
    out.extend_from_slice(&page[payload_start..payload_start + inline_len]);

    if inline_len < payload_len {
        if payload_start + inline_len + 4 > page.len() {
            return Err(CoreError::coded(
                "SQLITE_INVALID_FILE",
                "Missing SQLite overflow page pointer.",
            ));
        }
        let mut next_page = u32::from_be_bytes([
            page[payload_start + inline_len],
            page[payload_start + inline_len + 1],
            page[payload_start + inline_len + 2],
            page[payload_start + inline_len + 3],
        ]);
        let mut hops = 0usize;
        while out.len() < payload_len && next_page != 0 {
            hops += 1;
            if hops > 4096 {
                return Err(CoreError::coded(
                    "SQLITE_INVALID_FILE",
                    "SQLite overflow page chain exceeded safety bound.",
                ));
            }
            let ov_page = page_slice(db, header, next_page)?;
            let next = u32::from_be_bytes([ov_page[0], ov_page[1], ov_page[2], ov_page[3]]);
            let avail = header.usable_size.saturating_sub(4);
            let need = (payload_len - out.len()).min(avail);
            if 4 + need > ov_page.len() {
                return Err(CoreError::coded(
                    "SQLITE_INVALID_FILE",
                    "Truncated SQLite overflow page.",
                ));
            }
            out.extend_from_slice(&ov_page[4..4 + need]);
            next_page = next;
        }
        if out.len() < payload_len {
            return Err(CoreError::coded(
                "SQLITE_INVALID_FILE",
                "Premature end of SQLite overflow chain.",
            ));
        }
    }

    Ok(out)
}

fn read_varint(bytes: &[u8]) -> CoreResult<(u64, usize)> {
    let mut val = 0u64;
    for i in 0..8 {
        let b = *bytes
            .get(i)
            .ok_or_else(|| CoreError::coded("SQLITE_INVALID_FILE", "Truncated SQLite varint."))?;
        val = (val << 7) | u64::from(b & 0x7f);
        if b & 0x80 == 0 {
            return Ok((val, i + 1));
        }
    }
    let ninth = *bytes.get(8).ok_or_else(|| {
        CoreError::coded("SQLITE_INVALID_FILE", "Truncated 9-byte SQLite varint.")
    })?;
    val = (val << 8) | u64::from(ninth);
    Ok((val, 9))
}

fn parse_record(payload: &[u8], encoding: TextEncoding) -> CoreResult<Vec<SqliteValue>> {
    let (hdr_len_u64, mut hdr_pos) = read_varint(payload)?;
    let hdr_len = hdr_len_u64 as usize;
    if hdr_len > payload.len() {
        return Err(CoreError::coded(
            "SQLITE_INVALID_FILE",
            "SQLite record header length exceeds payload length.",
        ));
    }
    let mut serial_types = Vec::new();
    while hdr_pos < hdr_len {
        let (st, n) = read_varint(&payload[hdr_pos..hdr_len])?;
        serial_types.push(st);
        hdr_pos += n;
    }

    let mut data_pos = hdr_len;
    let mut values = Vec::with_capacity(serial_types.len());
    for st in serial_types {
        match st {
            0 | 10 | 11 => values.push(SqliteValue::Null),
            1 => {
                let b = *payload.get(data_pos).ok_or_else(|| {
                    CoreError::coded("SQLITE_INVALID_FILE", "Truncated i8 field.")
                })?;
                data_pos += 1;
                values.push(SqliteValue::Integer(i64::from(b as i8)));
            }
            2 => {
                let s = payload.get(data_pos..data_pos + 2).ok_or_else(|| {
                    CoreError::coded("SQLITE_INVALID_FILE", "Truncated i16 field.")
                })?;
                data_pos += 2;
                values.push(SqliteValue::Integer(i64::from(i16::from_be_bytes([
                    s[0], s[1],
                ]))));
            }
            3 => {
                let s = payload.get(data_pos..data_pos + 3).ok_or_else(|| {
                    CoreError::coded("SQLITE_INVALID_FILE", "Truncated i24 field.")
                })?;
                data_pos += 3;
                let sign = if s[0] & 0x80 != 0 { 0xff } else { 0x00 };
                values.push(SqliteValue::Integer(i64::from(i32::from_be_bytes([
                    sign, s[0], s[1], s[2],
                ]))));
            }
            4 => {
                let s = payload.get(data_pos..data_pos + 4).ok_or_else(|| {
                    CoreError::coded("SQLITE_INVALID_FILE", "Truncated i32 field.")
                })?;
                data_pos += 4;
                values.push(SqliteValue::Integer(i64::from(i32::from_be_bytes([
                    s[0], s[1], s[2], s[3],
                ]))));
            }
            5 => {
                let s = payload.get(data_pos..data_pos + 6).ok_or_else(|| {
                    CoreError::coded("SQLITE_INVALID_FILE", "Truncated i48 field.")
                })?;
                data_pos += 6;
                let sign = if s[0] & 0x80 != 0 { 0xff } else { 0x00 };
                values.push(SqliteValue::Integer(i64::from_be_bytes([
                    sign, sign, s[0], s[1], s[2], s[3], s[4], s[5],
                ])));
            }
            6 => {
                let s = payload.get(data_pos..data_pos + 8).ok_or_else(|| {
                    CoreError::coded("SQLITE_INVALID_FILE", "Truncated i64 field.")
                })?;
                data_pos += 8;
                values.push(SqliteValue::Integer(i64::from_be_bytes([
                    s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
                ])));
            }
            7 => {
                let s = payload.get(data_pos..data_pos + 8).ok_or_else(|| {
                    CoreError::coded("SQLITE_INVALID_FILE", "Truncated f64 field.")
                })?;
                data_pos += 8;
                values.push(SqliteValue::Real(f64::from_be_bytes([
                    s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
                ])));
            }
            8 => values.push(SqliteValue::Integer(0)),
            9 => values.push(SqliteValue::Integer(1)),
            n if n >= 12 && (n & 1) == 0 => {
                let len = ((n - 12) / 2) as usize;
                let s = payload.get(data_pos..data_pos + len).ok_or_else(|| {
                    CoreError::coded("SQLITE_INVALID_FILE", "Truncated BLOB field.")
                })?;
                data_pos += len;
                values.push(SqliteValue::Blob(s.to_vec()));
            }
            n => {
                let len = ((n - 13) / 2) as usize;
                let s = payload.get(data_pos..data_pos + len).ok_or_else(|| {
                    CoreError::coded("SQLITE_INVALID_FILE", "Truncated TEXT field.")
                })?;
                data_pos += len;
                let text = decode_sqlite_text(s, encoding);
                values.push(SqliteValue::Text(text));
            }
        }
    }
    Ok(values)
}

fn decode_sqlite_text(bytes: &[u8], encoding: TextEncoding) -> String {
    match encoding {
        TextEncoding::Utf8 => String::from_utf8_lossy(bytes).to_string(),
        TextEncoding::Utf16Le => {
            let units: Vec<u16> = (0..bytes.len() / 2)
                .map(|i| u16::from_le_bytes([bytes[i * 2], bytes[i * 2 + 1]]))
                .collect();
            String::from_utf16_lossy(&units)
        }
        TextEncoding::Utf16Be => {
            let units: Vec<u16> = (0..bytes.len() / 2)
                .map(|i| u16::from_be_bytes([bytes[i * 2], bytes[i * 2 + 1]]))
                .collect();
            String::from_utf16_lossy(&units)
        }
    }
}

fn find_table_schema(
    master_rows: &[(i64, Vec<SqliteValue>)],
    table_name: &str,
) -> CoreResult<TableSchema> {
    for (_, row) in master_rows {
        let obj_type = match row.first() {
            Some(SqliteValue::Text(s)) => s.as_str(),
            _ => continue,
        };
        let name = match row.get(1) {
            Some(SqliteValue::Text(s)) => s.as_str(),
            _ => continue,
        };
        if !obj_type.eq_ignore_ascii_case("table") || !name.eq_ignore_ascii_case(table_name) {
            continue;
        }
        let root_page = match row.get(3) {
            Some(SqliteValue::Integer(p)) if *p > 0 => *p as u32,
            _ => {
                return Err(CoreError::coded(
                    "SQLITE_INVALID_FILE",
                    format!("Table '{table_name}' has invalid rootpage in sqlite_master."),
                ));
            }
        };
        let create_sql = match row.get(4) {
            Some(SqliteValue::Text(s)) => s.as_str(),
            _ => "",
        };
        let columns = parse_create_table_columns(name, create_sql)?;
        return Ok(TableSchema {
            name: name.to_string(),
            root_page,
            columns,
        });
    }
    Err(CoreError::coded(
        "SQLITE_TABLE_NOT_FOUND",
        format!("Table '{table_name}' not found in sqlite_master."),
    ))
}

/// Token of a `CREATE TABLE` statement.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SchemaTok {
    /// Keyword, unquoted name or number.
    Word(String),
    /// Quoted name or string, without its quotes. Never a keyword.
    Quoted(String),
    LParen,
    RParen,
    Comma,
    Other,
}

impl SchemaTok {
    fn is(&self, keyword: &str) -> bool {
        matches!(self, Self::Word(w) if w.eq_ignore_ascii_case(keyword))
    }

    fn is_any(&self, keywords: &[&str]) -> bool {
        keywords.iter().any(|keyword| self.is(keyword))
    }

    fn name(&self) -> Option<&str> {
        match self {
            Self::Word(name) if !name.starts_with(|c: char| c.is_ascii_digit()) => Some(name),
            Self::Quoted(name) => Some(name),
            _ => None,
        }
    }
}

fn unsupported_schema(table: &str, reason: &str) -> CoreError {
    CoreError::coded(
        "SQLITE_UNSUPPORTED_SCHEMA",
        format!("Cannot tell the columns of table '{table}' apart: {reason}."),
    )
}

/// Split a `CREATE TABLE` statement into tokens, dropping comments. `None` when a quote or comment
/// is not closed.
fn tokenize_schema(sql: &str) -> Option<Vec<SchemaTok>> {
    let mut out = Vec::new();
    let mut rest = sql;
    while let Some(ch) = rest.chars().next() {
        let len = match ch {
            _ if rest.starts_with("--") => rest.find('\n').unwrap_or(rest.len()),
            _ if rest.starts_with("/*") => rest[2..].find("*/")? + 4,
            // White space to SQLite, though not to `is_ascii_whitespace` and `is_name_char`.
            '\x0b' | '\u{feff}' => ch.len_utf8(),
            '\'' | '"' | '`' | '[' => {
                let close = if ch == '[' { ']' } else { ch };
                let mut name = String::new();
                let mut end = 1;
                loop {
                    let run = rest[end..].find(close)?;
                    name.push_str(&rest[end..end + run]);
                    end += run + 1;
                    // A doubled quote stands for itself, except between brackets.
                    if ch == '[' || !rest[end..].starts_with(close) {
                        break;
                    }
                    name.push(close);
                    end += 1;
                }
                out.push(SchemaTok::Quoted(name));
                end
            }
            _ if is_name_char(ch) => {
                let end = rest.find(|c| !is_name_char(c)).unwrap_or(rest.len());
                out.push(SchemaTok::Word(rest[..end].to_string()));
                end
            }
            _ => {
                match ch {
                    '(' => out.push(SchemaTok::LParen),
                    ')' => out.push(SchemaTok::RParen),
                    ',' => out.push(SchemaTok::Comma),
                    _ if ch.is_ascii_whitespace() => {}
                    _ => out.push(SchemaTok::Other),
                }
                ch.len_utf8()
            }
        };
        rest = &rest[len..];
    }
    Some(out)
}

fn is_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '$') || !c.is_ascii()
}

/// Columns of a table in the order in which its rows store them. Every value is read by its
/// position, so a definition that is not understood is an error rather than a guess.
fn parse_create_table_columns(table: &str, sql: &str) -> CoreResult<Vec<TableColumn>> {
    let unsupported = |reason: &str| unsupported_schema(table, reason);
    let tokens =
        tokenize_schema(sql).ok_or_else(|| unsupported("a quote or comment is not closed"))?;
    let open = tokens
        .iter()
        .position(|t| *t == SchemaTok::LParen)
        .filter(|&open| {
            tokens[0].is("CREATE") && tokens[1..open].iter().any(|t| t.is("TABLE"))
        })
        .ok_or_else(|| unsupported("it is not a CREATE TABLE statement"))?;

    // Definitions between the outer parentheses. Nested ones are left out but for the `(`, which
    // tells `AS (…)`, and the list of a primary key.
    let mut defs: Vec<Vec<SchemaTok>> = vec![Vec::new()];
    let mut key_columns: Vec<String> = Vec::new();
    let mut key_list = false;
    let mut depth = 1usize;
    let mut close = None;
    for (i, tok) in tokens.iter().enumerate().skip(open + 1) {
        let before = &tokens[..i];
        match tok {
            SchemaTok::LParen => {
                depth += 1;
                if depth == 2 {
                    key_list = matches!(before, [.., primary, key] if primary.is("PRIMARY") && key.is("KEY"));
                } else if key_list {
                    return Err(unsupported("its primary key is unclear"));
                }
            }
            SchemaTok::RParen => {
                depth -= 1;
                if depth == 0 {
                    close = Some(i);
                    break;
                }
                continue;
            }
            SchemaTok::Comma if depth == 1 => {
                defs.push(Vec::new());
                continue;
            }
            _ => {}
        }
        if depth == 1 || (depth == 2 && *tok == SchemaTok::LParen) {
            if let Some(def) = defs.last_mut() {
                def.push(tok.clone());
            }
        } else if key_list
            && depth == 2
            && matches!(before.last(), Some(SchemaTok::LParen | SchemaTok::Comma))
        {
            let name = tok.name().ok_or_else(|| unsupported("its primary key is unclear"))?;
            key_columns.push(name.to_string());
        }
    }
    let close = close.ok_or_else(|| unsupported("a parenthesis is not closed"))?;
    if tokens[close + 1..].iter().any(|t| t.is("WITHOUT")) {
        return Err(unsupported("it is a WITHOUT ROWID table"));
    }

    let mut columns: Vec<TableColumn> = Vec::new();
    let mut integer_columns: Vec<Option<bool>> = Vec::new();
    let unclear_type = || unsupported("the type of its primary key is unclear");
    let mut in_constraints = false;
    for def in &defs {
        let first = def.first().ok_or_else(|| unsupported("a definition is empty"))?;
        if first.is_any(&["CONSTRAINT", "PRIMARY", "UNIQUE", "CHECK", "FOREIGN"]) {
            in_constraints = true;
            continue;
        }
        let name = first
            .name()
            .filter(|_| !in_constraints)
            .ok_or_else(|| unsupported("a definition is neither a column nor a constraint"))?;
        let rest = &def[1..];
        // Only the word right after `AS (…)` tells how a generated column is kept. Anywhere else
        // `stored` is a name.
        if rest.iter().enumerate().any(|(i, t)| {
            t.is("AS")
                && !matches!(&rest[i + 1..], [SchemaTok::LParen, kept, ..] if kept.is("STORED"))
        }) {
            return Err(unsupported("a VIRTUAL generated column is not stored in its rows"));
        }
        let type_len = rest
            .iter()
            .position(|t| {
                t.is_any(&[
                    "CONSTRAINT", "PRIMARY", "NOT", "NULL", "UNIQUE", "CHECK", "DEFAULT", "COLLATE",
                    "REFERENCES", "DEFERRABLE", "AS",
                ])
            })
            .unwrap_or(rest.len());
        let is_integer = match &rest[..type_len] {
            // SQLite takes the type name with or without quotes.
            [SchemaTok::Word(ty) | SchemaTok::Quoted(ty)] => Some(ty.eq_ignore_ascii_case("INTEGER")),
            // SQLite drops these two words from the type, but not if a comment is next to them.
            [.., generated, always] if generated.is("GENERATED") && always.is("ALWAYS") => None,
            _ => Some(false),
        };
        // SQLite does not alias `INTEGER PRIMARY KEY DESC`, but does so in a table constraint.
        let is_key = rest
            .iter()
            .position(|t| t.is("PRIMARY"))
            .is_some_and(|at| !rest.get(at + 2).is_some_and(|t| t.is("DESC")));
        columns.push(TableColumn {
            name: name.to_string(),
            is_integer_primary_key: is_key && is_integer.ok_or_else(unclear_type)?,
            // `ON DELETE SET DEFAULT` gives no default.
            has_default: rest.iter().enumerate().any(|(i, t)| {
                t.is("DEFAULT")
                    && !rest[..i].last().is_some_and(|t| t.is("SET"))
                    && !rest.get(i + 1).is_some_and(|t| t.is("NULL"))
            }),
        });
        integer_columns.push(is_integer);
    }
    if columns.is_empty() {
        return Err(unsupported("it has no columns"));
    }
    if let [key] = key_columns.as_slice() {
        let at = columns
            .iter()
            .position(|c| c.name.eq_ignore_ascii_case(key))
            .ok_or_else(|| unsupported("its primary key is not one of its columns"))?;
        columns[at].is_integer_primary_key = integer_columns[at].ok_or_else(unclear_type)?;
    }
    Ok(columns)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_varint(mut v: u64) -> Vec<u8> {
        let mut buf = [0u8; 9];
        let mut idx = 8;
        buf[idx] = (v & 0x7f) as u8;
        v >>= 7;
        while v > 0 && idx > 0 {
            idx -= 1;
            buf[idx] = ((v & 0x7f) as u8) | 0x80;
            v >>= 7;
        }
        buf[idx..].to_vec()
    }

    fn encode_record(fields: &[SqliteValue]) -> Vec<u8> {
        let mut st_bytes = Vec::new();
        let mut data = Vec::new();
        for f in fields {
            match f {
                SqliteValue::Null => st_bytes.extend(encode_varint(0)),
                SqliteValue::Integer(0) => st_bytes.extend(encode_varint(8)),
                SqliteValue::Integer(1) => st_bytes.extend(encode_varint(9)),
                SqliteValue::Integer(v) => {
                    if let Ok(n) = i8::try_from(*v) {
                        st_bytes.extend(encode_varint(1));
                        data.push(n as u8);
                    } else if let Ok(n) = i16::try_from(*v) {
                        st_bytes.extend(encode_varint(2));
                        data.extend_from_slice(&n.to_be_bytes());
                    } else if let Ok(n) = i32::try_from(*v) {
                        st_bytes.extend(encode_varint(4));
                        data.extend_from_slice(&n.to_be_bytes());
                    } else {
                        st_bytes.extend(encode_varint(6));
                        data.extend_from_slice(&v.to_be_bytes());
                    }
                }
                SqliteValue::Real(v) => {
                    st_bytes.extend(encode_varint(7));
                    data.extend_from_slice(&v.to_be_bytes());
                }
                SqliteValue::Text(s) => {
                    let st = (s.len() * 2 + 13) as u64;
                    st_bytes.extend(encode_varint(st));
                    data.extend_from_slice(s.as_bytes());
                }
                SqliteValue::Blob(b) => {
                    let st = (b.len() * 2 + 12) as u64;
                    st_bytes.extend(encode_varint(st));
                    data.extend_from_slice(b);
                }
            }
        }
        // Compute header length varint (assume 1 or 2 bytes)
        let mut hdr_len = st_bytes.len() + 1;
        let mut len_vi = encode_varint(hdr_len as u64);
        if len_vi.len() > 1 {
            hdr_len = st_bytes.len() + len_vi.len();
            len_vi = encode_varint(hdr_len as u64);
        }
        let mut rec = Vec::with_capacity(len_vi.len() + st_bytes.len() + data.len());
        rec.extend(len_vi);
        rec.extend(st_bytes);
        rec.extend(data);
        rec
    }

    fn build_leaf_page(
        page_size: usize,
        is_page_1: bool,
        rows: &[(i64, Vec<SqliteValue>)],
    ) -> Vec<u8> {
        let mut page = vec![0u8; page_size];
        let hdr_off = if is_page_1 {
            page[0..16].copy_from_slice(SQLITE_MAGIC);
            page[16..18].copy_from_slice(&(page_size as u16).to_be_bytes());
            page[18] = 1;
            page[19] = 1;
            page[20] = 0; // reserved
            page[56..60].copy_from_slice(&1u32.to_be_bytes()); // UTF-8
            100usize
        } else {
            0usize
        };
        page[hdr_off] = 0x0D; // Table leaf
        page[hdr_off + 3..hdr_off + 5].copy_from_slice(&(rows.len() as u16).to_be_bytes());

        let mut content_end = page_size;
        let ptr_base = hdr_off + 8;
        for (idx, (rowid, fields)) in rows.iter().enumerate() {
            let rec = encode_record(fields);
            let mut cell = Vec::new();
            cell.extend(encode_varint(rec.len() as u64));
            cell.extend(encode_varint(*rowid as u64));
            cell.extend(rec);
            content_end -= cell.len();
            page[content_end..content_end + cell.len()].copy_from_slice(&cell);
            page[ptr_base + idx * 2..ptr_base + idx * 2 + 2]
                .copy_from_slice(&(content_end as u16).to_be_bytes());
        }
        page[hdr_off + 5..hdr_off + 7].copy_from_slice(&(content_end as u16).to_be_bytes());
        page
    }

    fn build_test_sqlite_fixture() -> Vec<u8> {
        let page_size = 4096usize;
        let master_rows = vec![(
            1i64,
            vec![
                SqliteValue::Text("table".into()),
                SqliteValue::Text("notes".into()),
                SqliteValue::Text("notes".into()),
                SqliteValue::Integer(2),
                SqliteValue::Text(
                    "CREATE TABLE notes (id INTEGER PRIMARY KEY, title TEXT, body TEXT, pinned INTEGER)"
                        .into(),
                ),
            ],
        )];
        let data_rows = vec![
            (
                10i64,
                vec![
                    SqliteValue::Null, // INTEGER PRIMARY KEY aliases rowid 10
                    SqliteValue::Text("Grocery".into()),
                    SqliteValue::Text("Buy milk and kimchi".into()),
                    SqliteValue::Integer(1),
                ],
            ),
            (
                11i64,
                vec![
                    SqliteValue::Null,
                    SqliteValue::Text("Flight".into()),
                    SqliteValue::Text("ICN to SFO at 09:30".into()),
                    SqliteValue::Integer(0),
                ],
            ),
        ];
        let mut db = build_leaf_page(page_size, true, &master_rows);
        db.extend(build_leaf_page(page_size, false, &data_rows));
        db
    }

    #[test]
    fn reads_real_binary_sqlite3_fixture_and_evaluates_select_queries() {
        let db_bytes = build_test_sqlite_fixture();
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("notes.db");
        std::fs::write(&db_path, &db_bytes).unwrap();

        let all = query_sqlite_file(&db_path, "SELECT * FROM notes").unwrap();
        assert_eq!(all.columns, vec!["id", "title", "body", "pinned"]);
        assert_eq!(all.row_count, 2);
        assert_eq!(all.rows[0][0], SqliteValue::Integer(10));
        assert_eq!(all.rows[0][1], SqliteValue::Text("Grocery".into()));

        let filtered = query_sqlite_file(
            &db_path,
            "SELECT id, body FROM notes WHERE title = 'Grocery' AND pinned = 1",
        )
        .unwrap();
        assert_eq!(filtered.row_count, 1);
        assert_eq!(filtered.rows[0][0], SqliteValue::Integer(10));
        assert_eq!(
            filtered.rows[0][1],
            SqliteValue::Text("Buy milk and kimchi".into())
        );

        let count =
            query_sqlite_file(&db_path, "SELECT COUNT(*) FROM notes WHERE pinned = 0").unwrap();
        assert_eq!(count.rows[0][0], SqliteValue::Integer(1));
    }

    #[test]
    fn rejects_write_ddl_and_multi_statement_sql_injection() {
        let db_bytes = build_test_sqlite_fixture();
        for bad_sql in [
            "INSERT INTO notes VALUES (99, 'x', 'y', 0)",
            "UPDATE notes SET title = 'hacked'",
            "DELETE FROM notes WHERE id = 10",
            "DROP TABLE notes",
            "ALTER TABLE notes ADD COLUMN x TEXT",
            "ATTACH DATABASE '/tmp/x.db' AS aux",
            "PRAGMA table_info(notes)",
            "SELECT * FROM notes; DROP TABLE notes",
            "SELECT * FROM notes -- comment",
        ] {
            let err = query_sqlite_bytes(&db_bytes, bad_sql).unwrap_err();
            assert_eq!(
                err.code(),
                "SQLITE_WRITE_FORBIDDEN",
                "expected SQLITE_WRITE_FORBIDDEN for `{bad_sql}`, got {err:?}"
            );
        }
    }

    fn build_wal_fixture(
        page_size: usize,
        big_endian: bool,
        salt1: u32,
        salt2: u32,
        frames: &[(u32, u32, Vec<u8>)],
    ) -> Vec<u8> {
        let mut wal = Vec::with_capacity(
            WAL_HEADER_SIZE + frames.len() * (WAL_FRAME_HEADER_SIZE + page_size),
        );
        let magic = if big_endian {
            WAL_MAGIC_BE
        } else {
            WAL_MAGIC_LE
        };
        wal.extend_from_slice(&magic.to_be_bytes());
        wal.extend_from_slice(&WAL_FORMAT_VERSION.to_be_bytes());
        wal.extend_from_slice(&(page_size as u32).to_be_bytes());
        wal.extend_from_slice(&1u32.to_be_bytes()); // checkpoint seq
        wal.extend_from_slice(&salt1.to_be_bytes());
        wal.extend_from_slice(&salt2.to_be_bytes());
        let (mut s0, mut s1) = wal_checksum(&wal[0..24], 0, 0, big_endian);
        wal.extend_from_slice(&s0.to_be_bytes());
        wal.extend_from_slice(&s1.to_be_bytes());

        for (page_no, db_size_after_commit, page_bytes) in frames {
            assert_eq!(page_bytes.len(), page_size);
            let mut fhdr = [0u8; WAL_FRAME_HEADER_SIZE];
            fhdr[0..4].copy_from_slice(&page_no.to_be_bytes());
            fhdr[4..8].copy_from_slice(&db_size_after_commit.to_be_bytes());
            fhdr[8..12].copy_from_slice(&salt1.to_be_bytes());
            fhdr[12..16].copy_from_slice(&salt2.to_be_bytes());
            let (c0, c1) = wal_checksum(&fhdr[0..8], s0, s1, big_endian);
            let (c0, c1) = wal_checksum(page_bytes, c0, c1, big_endian);
            s0 = c0;
            s1 = c1;
            fhdr[16..20].copy_from_slice(&s0.to_be_bytes());
            fhdr[20..24].copy_from_slice(&s1.to_be_bytes());
            wal.extend_from_slice(&fhdr);
            wal.extend_from_slice(page_bytes);
        }
        wal
    }

    #[test]
    fn replays_committed_wal_frames_and_ignores_uncommitted_frames() {
        let page_size = 4096usize;
        let base_db = build_test_sqlite_fixture();
        // Committed WAL update replaces page 2 with a new row ("WAL Note")
        let committed_page2 = build_leaf_page(
            page_size,
            false,
            &[
                (
                    10,
                    vec![
                        SqliteValue::Null,
                        SqliteValue::Text("Grocery".into()),
                        SqliteValue::Text("Updated via WAL".into()),
                        SqliteValue::Integer(1),
                    ],
                ),
                (
                    12,
                    vec![
                        SqliteValue::Null,
                        SqliteValue::Text("WAL Note".into()),
                        SqliteValue::Text("Committed in WAL".into()),
                        SqliteValue::Integer(1),
                    ],
                ),
            ],
        );
        // Uncommitted trailing frame (db_size_after_commit = 0) MUST be ignored
        let uncommitted_page2 = build_leaf_page(
            page_size,
            false,
            &[(
                99,
                vec![
                    SqliteValue::Null,
                    SqliteValue::Text("Uncommitted".into()),
                    SqliteValue::Text("Should not appear".into()),
                    SqliteValue::Integer(0),
                ],
            )],
        );
        let wal = build_wal_fixture(
            page_size,
            false,
            0x1234_5678,
            0x9abc_def0,
            &[(2, 2, committed_page2), (2, 0, uncommitted_page2)],
        );

        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("notes.db");
        let wal_path = tmp.path().join("notes.db-wal");
        std::fs::write(&db_path, &base_db).unwrap();
        std::fs::write(&wal_path, &wal).unwrap();

        let res = query_sqlite_file(&db_path, "SELECT title, body FROM notes").unwrap();
        assert_eq!(res.row_count, 2);
        assert_eq!(res.rows[0][0], SqliteValue::Text("Grocery".into()));
        assert_eq!(res.rows[0][1], SqliteValue::Text("Updated via WAL".into()));
        assert_eq!(res.rows[1][0], SqliteValue::Text("WAL Note".into()));
        assert_eq!(res.rows[1][1], SqliteValue::Text("Committed in WAL".into()));
    }

    /// A database with one table `t`, stored as SQLite stores it.
    fn db_with_table(sql: &str, rows: &[Vec<SqliteValue>]) -> Vec<u8> {
        let text = |s: &str| SqliteValue::Text(s.into());
        let master = vec![text("table"), text("t"), text("t"), SqliteValue::Integer(2), text(sql)];
        let rows: Vec<_> = (1i64..).zip(rows.iter().cloned()).collect();
        let mut db = build_leaf_page(4096, true, &[(1, master)]);
        db.extend(build_leaf_page(4096, false, &rows));
        db
    }

    /// `(id, second column, 30, "end")`. `id` is NULL where SQLite keeps it in the row id.
    fn row(id: Option<i64>) -> Vec<SqliteValue> {
        vec![
            id.map_or(SqliteValue::Null, SqliteValue::Integer),
            SqliteValue::Text("second".into()),
            SqliteValue::Integer(30),
            SqliteValue::Text("end".into()),
        ]
    }

    #[test]
    fn columns_named_like_a_constraint_keep_their_place() {
        for (definition, name) in [
            ("unique_id", "unique_id"),
            ("check_count", "check_count"),
            ("Constraint_name", "Constraint_name"),
            ("primary_key", "primary_key"),
            ("foreign_key_id", "foreign_key_id"),
            (r#""unique""#, "unique"),
            ("`check`", "check"),
            ("[primary key]", "primary key"),
            ("'foreign key'", "foreign key"),
            (r#""a "" b, (c""#, r#"a " b, (c"#),
            ("`x``y)`", "x`y)"),
            ("[it's -- /* one]", "it's -- /* one"),
            ("이름", "이름"),
        ] {
            for ty in [" TEXT", "", " VARCHAR(10, 2) DEFAULT 'a, (b' /* c, ( */", " -- d, )\n"] {
                let sql = format!("CREATE TABLE t (id INTEGER, {definition}{ty}, mid INT, last)");
                let db = db_with_table(&sql, &[row(Some(7))]);
                let all = query_sqlite_bytes(&db, "SELECT * FROM t").unwrap();
                assert_eq!(all.columns, ["id", name, "mid", "last"], "{sql}");
                assert_eq!(all.rows, [row(Some(7))], "{sql}");
                let one = query_sqlite_bytes(&db, "SELECT last FROM t WHERE mid = 30").unwrap();
                assert_eq!(one.rows, [[SqliteValue::Text("end".into())]], "{sql}");
            }
        }
    }

    #[test]
    fn table_constraints_are_not_columns_however_they_are_written() {
        for constraint in [
            "UNIQUE(u)",
            "unique (u, mid)",
            "UNIQUE\n(u)",
            "UNIQUE/* x */(u)",
            "check(id > 0)",
            "CHECK (last <> 'x,)')",
            "constraint c unique(u)",
            r#"CONSTRAINT "c, d" CHECK (id > 0), Constraint e Unique (u)"#,
            "foreign   key(mid) references o(x) on delete cascade",
            "PRIMARY    KEY (u)",
            "primary\n\tkey(id, u)",
            "UNIQUE(u) CHECK(id > 0)",
        ] {
            let sql = format!("CREATE TABLE t (id INTEGER, u TEXT, mid INT, last, {constraint})");
            let db = db_with_table(&sql, &[row(Some(7))]);
            let all = query_sqlite_bytes(&db, "SELECT * FROM t").unwrap();
            assert_eq!(all.columns, ["id", "u", "mid", "last"], "{sql}");
            assert_eq!(all.rows, [row(Some(7))], "{sql}");
        }
    }

    #[test]
    fn an_integer_primary_key_is_read_from_the_row_id() {
        let ids = |sql: &str| {
            let db = db_with_table(sql, &[row(None)]);
            query_sqlite_bytes(&db, "SELECT id FROM t").unwrap().rows.remove(0).remove(0)
        };
        for key in [
            "INTEGER PRIMARY KEY",
            "integer   primary    key autoincrement",
            "INTEGER\nPRIMARY /* x */\tKEY ASC",
            "INTEGER NOT NULL PRIMARY KEY",
            "INTEGER CONSTRAINT p PRIMARY KEY",
            r#""INTEGER" PRIMARY KEY"#,
            "INTEGER DEFERRABLE PRIMARY KEY",
            "INTEGER \x0bPRIMARY KEY",
            "\u{feff}INTEGER PRIMARY KEY",
        ] {
            let sql = format!("CREATE TABLE t (id {key}, u TEXT, mid INT, last)");
            assert_eq!(ids(&sql), SqliteValue::Integer(1), "{sql}");
        }
        for key in [
            "PRIMARY KEY(id)",
            "primary   key(`ID`)",
            r#"CONSTRAINT p PRIMARY KEY ("id" DESC)"#,
            "UNIQUE(u) PRIMARY KEY(id)",
        ] {
            let sql = format!("CREATE TABLE t (id INTEGER NOT NULL, u TEXT, mid INT, last, {key})");
            assert_eq!(ids(&sql), SqliteValue::Integer(1), "{sql}");
        }
        // These keep their own value, which may be NULL.
        for sql in [
            "CREATE TABLE t (id INT PRIMARY KEY, u TEXT, mid INT, last)",
            "CREATE TABLE t (id BIGINTEGER PRIMARY KEY, u TEXT, mid INT, last)",
            "CREATE TABLE t (id INTEGER PRIMARY KEY DESC, u TEXT, mid INT, last)",
            "CREATE TABLE t (id INTEGER GENERATED PRIMARY KEY, u TEXT, mid INT, last)",
            "CREATE TABLE t (id INTEGER KEY, u TEXT REFERENCES \"primary\" (key), mid INT, last)",
            "CREATE TABLE t (id INTEGER DEFAULT 'PRIMARY KEY', u TEXT, mid INT, last)",
            "CREATE TABLE t (id INTEGER, u TEXT, mid INT, last, PRIMARY KEY(id, u))",
        ] {
            assert_eq!(ids(sql), SqliteValue::Null, "{sql}");
        }
    }

    #[test]
    fn a_table_that_cannot_be_read_is_an_error_not_a_guess() {
        for sql in [
            "",
            "CREATE TABLE t",
            "CREATE TABLE t ()",
            "CREATE TABLE t (id INTEGER, u TEXT, mid INT, last",
            "CREATE TABLE t (id INTEGER, \"u TEXT, mid INT, last)",
            "CREATE TABLE t (id INTEGER, u /* TEXT, mid INT, last)",
            "CREATE TABLE t (id INTEGER,, u TEXT, mid INT, last)",
            "CREATE TABLE t (id INTEGER, UNIQUE(id), u TEXT, mid INT, last)",
            "CREATE TABLE t (id INTEGER, 5 TEXT, mid INT, last)",
            "CREATE TABLE t (id INTEGER, u AS (id * 2), mid INT, last, x)",
            "CREATE TABLE t (id INTEGER, u INT GENERATED ALWAYS AS (id) VIRTUAL, mid, last, x)",
            "CREATE TABLE t (id INTEGER PRIMARY KEY, u, mid, last) WITHOUT ROWID",
            "CREATE TABLE t (id INTEGER, u TEXT, mid INT, last, PRIMARY KEY((id)))",
            "CREATE TABLE t (id INTEGER GENERATED /* x */ ALWAYS PRIMARY KEY, u, mid, last)",
            // Four values are stored.
            "CREATE TABLE t (id INTEGER, u TEXT, mid INT)",
            "CREATE TABLE t (id INTEGER, u TEXT, mid INT, last, added INT NOT NULL DEFAULT 5)",
        ] {
            let db = db_with_table(sql, &[row(Some(7))]);
            let err = query_sqlite_bytes(&db, "SELECT * FROM t").expect_err(sql);
            assert_eq!(err.code(), "SQLITE_UNSUPPORTED_SCHEMA", "{sql}: {err}");
        }
        // A stored generated column has its place in the row.
        let sql = "CREATE TABLE t (id INTEGER, u TEXT AS (id) STORED, mid INT, last)";
        let all = query_sqlite_bytes(&db_with_table(sql, &[row(Some(7))]), "SELECT * FROM t");
        assert_eq!(all.unwrap().rows, [row(Some(7))]);
    }

    #[test]
    fn only_the_word_after_its_expression_makes_a_generated_column_stored() {
        // The rows hold no value for `g`.
        for g in [
            "INT AS (id * 2) VIRTUAL REFERENCES stored(id)",
            "INT AS (id * 2) REFERENCES stored",
            "INT REFERENCES stored(id) AS (id * 2)",
            "STORED AS (id * 2)",
            "INT stored GENERATED ALWAYS AS (id * 2) VIRTUAL",
            "INT CONSTRAINT stored AS (id * 2)",
            "INT GENERATED ALWAYS AS (id * 2) CONSTRAINT Stored NOT NULL",
            "INT AS (id * 2) COLLATE stored",
            "INT AS (stored) /* STORED */ VIRTUAL -- STORED\n REFERENCES stored(id)",
            "INT\nGENERATED ALWAYS\nAS\x20\x0b(id * 2)\nVIRTUAL\nREFERENCES\nstored(id)",
        ] {
            let sql = format!("CREATE TABLE t (id INTEGER, g {g}, u TEXT, mid INT, last)");
            let db = db_with_table(&sql, &[row(Some(7))]);
            for query in ["SELECT id, u, mid FROM t", "SELECT COUNT(*) FROM t WHERE last = 'end'"] {
                let err = query_sqlite_bytes(&db, query).expect_err(&sql);
                assert_eq!(err.code(), "SQLITE_UNSUPPORTED_SCHEMA", "{sql}: {err}");
            }
        }
        for g in [
            "TEXT AS (id) STORED",
            "TEXT GENERATED ALWAYS AS ((id) || ')') stored REFERENCES virtual(id)",
            "VIRTUAL AS (id) /* VIRTUAL */ -- VIRTUAL\n STORED",
            "TEXT NOT NULL GENERATED\nALWAYS\nAS\n(id)\nStored\nCONSTRAINT virtual UNIQUE",
            r#""as" AS (id) STORED"#,
        ] {
            let sql = format!("CREATE TABLE t (id INTEGER, g {g}, mid INT, last)");
            let all = query_sqlite_bytes(&db_with_table(&sql, &[row(Some(7))]), "SELECT * FROM t");
            assert_eq!(all.expect(&sql).rows, [row(Some(7))], "{sql}");
        }
    }

    #[test]
    fn a_default_that_is_not_read_fails_only_the_rows_that_need_it() {
        let table = "CREATE TABLE t (id INTEGER, u TEXT, mid INT, last, added INT DEFAULT 5)";
        let new = [row(Some(8)), vec![SqliteValue::Integer(9)]].concat();
        let db = db_with_table(table, &[row(Some(7)), new.clone()]);
        for (sql, expected) in [
            ("SELECT * FROM t WHERE id = 8", vec![new]),
            ("SELECT added FROM t WHERE id = 8", vec![vec![SqliteValue::Integer(9)]]),
            ("SELECT id FROM t WHERE added = 9 AND id = 8", vec![vec![SqliteValue::Integer(8)]]),
            ("SELECT added FROM t WHERE added = 5 AND id = 6", vec![]),
        ] {
            assert_eq!(query_sqlite_bytes(&db, sql).expect(sql).rows, expected, "{sql}");
        }
        for sql in [
            "SELECT added FROM t WHERE id = 7",
            "SELECT id FROM t WHERE added != 5 AND mid = 30",
            "SELECT COUNT(*) FROM t WHERE added IS NULL",
        ] {
            let err = query_sqlite_bytes(&db, sql).expect_err(sql);
            assert_eq!(err.code(), "SQLITE_UNSUPPORTED_SCHEMA", "{sql}: {err}");
        }
    }

    #[test]
    fn a_column_added_later_is_read_only_where_its_value_is_known() {
        let read = |added: &str, sql: &str| {
            let table = format!("CREATE TABLE t (id INTEGER, u TEXT, mid INT, last, added {added})");
            query_sqlite_bytes(&db_with_table(&table, &[row(Some(7))]), sql)
        };
        for added in [
            "INT",
            "TEXT DEFAULT NULL",
            "INT REFERENCES o(x) ON DELETE SET DEFAULT ON UPDATE CASCADE",
        ] {
            let old = read(added, "SELECT * FROM t WHERE added IS NULL").unwrap();
            assert_eq!(old.rows, [[row(Some(7)), vec![SqliteValue::Null]].concat()], "{added}");
        }
        let default = "INT NOT NULL DEFAULT 5";
        assert_eq!(read(default, "SELECT mid FROM t").unwrap().rows, [[SqliteValue::Integer(30)]]);
        for sql in ["SELECT added FROM t", "SELECT mid FROM t WHERE added = 5"] {
            let err = read(default, sql).unwrap_err();
            assert_eq!(err.code(), "SQLITE_UNSUPPORTED_SCHEMA", "{sql}");
        }
    }

    #[test]
    fn limit_bounds_the_rows_of_the_answer() {
        let sql = "CREATE TABLE t (id INTEGER, u TEXT, mid INT, last)";
        let db = db_with_table(sql, &[row(Some(7)), row(Some(8)), row(Some(9))]);
        for (query, ids) in [
            ("SELECT id FROM t", &[7, 8, 9][..]),
            ("SELECT id FROM t LIMIT 0", &[]),
            ("SELECT id FROM t WHERE mid = 30 LIMIT 0", &[]),
            ("SELECT id FROM t LIMIT 1", &[7]),
            ("SELECT id FROM t WHERE id != 7 LIMIT 1", &[8]),
            ("SELECT id FROM t LIMIT 5", &[7, 8, 9]),
            ("SELECT COUNT(*) FROM t LIMIT 0", &[]),
            ("SELECT COUNT(*) FROM t LIMIT 1", &[3]),
            ("SELECT COUNT(*) FROM t WHERE id != 7 LIMIT 1", &[2]),
        ] {
            let res = query_sqlite_bytes(&db, query).unwrap();
            let expected: Vec<_> = ids.iter().map(|&id| vec![SqliteValue::Integer(id)]).collect();
            assert_eq!(res.rows, expected, "{query}");
            assert_eq!(res.row_count, ids.len(), "{query}");
        }
        let all = query_sqlite_bytes(&db, "SELECT * FROM t LIMIT 0").unwrap();
        assert_eq!((all.columns.len(), all.rows.len()), (4, 0));
    }
}
