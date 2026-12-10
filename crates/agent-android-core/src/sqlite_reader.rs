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

    let raw_rows = read_table_rows(db_bytes, &header, schema.root_page)?;
    let mut matching_rows: Vec<(i64, Vec<SqliteValue>)> = Vec::new();
    for (rowid, mut vals) in raw_rows {
        // SQLite `INTEGER PRIMARY KEY` stores NULL in the record and aliases `rowid`.
        for (idx, col) in schema.columns.iter().enumerate() {
            if col.is_integer_primary_key && matches!(vals.get(idx), Some(SqliteValue::Null)) {
                if let Some(slot) = vals.get_mut(idx) {
                    *slot = SqliteValue::Integer(rowid);
                }
            }
        }
        if row_matches_wheres(&vals, &schema.columns, &parsed.wheres)? {
            matching_rows.push((rowid, vals));
            if let Some(lim) = parsed.limit {
                if matching_rows.len() >= lim {
                    break;
                }
            }
        }
    }

    match parsed.projection {
        SelectProjection::CountAll => Ok(SqliteQueryResult {
            table: schema.name,
            columns: vec!["COUNT(*)".to_string()],
            rows: vec![vec![SqliteValue::Integer(matching_rows.len() as i64)]],
            row_count: 1,
        }),
        SelectProjection::All => {
            let columns: Vec<String> = if schema.columns.is_empty() {
                let width = matching_rows.first().map(|(_, r)| r.len()).unwrap_or(0);
                (0..width).map(|i| format!("col_{i}")).collect()
            } else {
                schema.columns.iter().map(|c| c.name.clone()).collect()
            };
            let rows: Vec<Vec<SqliteValue>> = matching_rows.into_iter().map(|(_, r)| r).collect();
            let row_count = rows.len();
            Ok(SqliteQueryResult {
                table: schema.name,
                columns,
                rows,
                row_count,
            })
        }
        SelectProjection::Columns(req_cols) => {
            let mut col_indices = Vec::with_capacity(req_cols.len());
            for req in &req_cols {
                let idx = schema
                    .columns
                    .iter()
                    .position(|c| c.name.eq_ignore_ascii_case(req))
                    .ok_or_else(|| {
                        CoreError::coded(
                            "SQLITE_COLUMN_NOT_FOUND",
                            format!("Column '{req}' not found in table '{}'.", schema.name),
                        )
                    })?;
                col_indices.push(idx);
            }
            let rows: Vec<Vec<SqliteValue>> = matching_rows
                .into_iter()
                .map(|(_, r)| {
                    col_indices
                        .iter()
                        .map(|&idx| r.get(idx).cloned().unwrap_or(SqliteValue::Null))
                        .collect()
                })
                .collect();
            let row_count = rows.len();
            Ok(SqliteQueryResult {
                table: schema.name,
                columns: req_cols,
                rows,
                row_count,
            })
        }
    }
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

fn row_matches_wheres(
    vals: &[SqliteValue],
    columns: &[TableColumn],
    wheres: &[WhereClause],
) -> CoreResult<bool> {
    for w in wheres {
        let idx = columns
            .iter()
            .position(|c| c.name.eq_ignore_ascii_case(&w.column))
            .ok_or_else(|| {
                CoreError::coded(
                    "SQLITE_COLUMN_NOT_FOUND",
                    format!("Column '{}' not found in WHERE clause.", w.column),
                )
            })?;
        let val = vals.get(idx).unwrap_or(&SqliteValue::Null);
        let matched = match &w.op {
            WhereOp::IsNull => matches!(val, SqliteValue::Null),
            WhereOp::IsNotNull => !matches!(val, SqliteValue::Null),
            WhereOp::Eq(expected) => value_equals_literal(val, expected),
            WhereOp::Ne(expected) => {
                !matches!(val, SqliteValue::Null) && !value_equals_literal(val, expected)
            }
        };
        if !matched {
            return Ok(false);
        }
    }
    Ok(true)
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
        let columns = parse_create_table_columns(create_sql);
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

fn parse_create_table_columns(sql: &str) -> Vec<TableColumn> {
    let Some(open) = sql.find('(') else {
        return Vec::new();
    };
    let Some(close) = sql.rfind(')') else {
        return Vec::new();
    };
    if close <= open {
        return Vec::new();
    }
    let body = &sql[open + 1..close];
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut start = 0usize;
    for (idx, ch) in body.char_indices() {
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        if in_double {
            if ch == '"' {
                in_double = false;
            }
            continue;
        }
        match ch {
            '\'' => in_single = true,
            '"' => in_double = true,
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push(body[start..idx].trim());
                start = idx + 1;
            }
            _ => {}
        }
    }
    parts.push(body[start..].trim());

    let mut cols = Vec::new();
    for part in parts {
        if part.is_empty() {
            continue;
        }
        let up = part.to_ascii_uppercase();
        if up.starts_with("PRIMARY KEY")
            || up.starts_with("UNIQUE")
            || up.starts_with("CHECK")
            || up.starts_with("FOREIGN KEY")
            || up.starts_with("CONSTRAINT")
        {
            continue;
        }
        let col_name = extract_first_identifier(part);
        if col_name.is_empty() {
            continue;
        }
        let is_ipk = up.contains("INTEGER") && up.contains("PRIMARY KEY");
        cols.push(TableColumn {
            name: col_name,
            is_integer_primary_key: is_ipk,
        });
    }
    cols
}

fn extract_first_identifier(def: &str) -> String {
    let trimmed = def.trim_start();
    if let Some(first) = trimmed.chars().next() {
        if matches!(first, '"' | '`' | '[') {
            let end_char = if first == '[' { ']' } else { first };
            if let Some(end) = trimmed[1..].find(end_char) {
                return trimmed[1..1 + end].to_string();
            }
        }
    }
    trimmed.split_whitespace().next().unwrap_or("").to_string()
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
}
