# SPDX-FileCopyrightText: Copyright (c) 2026, NVIDIA CORPORATION & AFFILIATES.
# All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Side-effect and external-access checks shared by every agent SQL path."""

from __future__ import annotations

import sqlglot
from sqlglot import exp
from sqlglot.tokens import Token, TokenType

_MAX_PROBLEMS = 10

# Nodes that write, alter engine/session state, or lock even under a SELECT
# root: Postgres runs DML inside a CTE, ``SELECT ... INTO`` creates a table or
# writes a file, ``FOR UPDATE``/``FOR SHARE`` lock rows.
_WRITING_NODES: tuple[type[exp.Expression], ...] = (
    exp.Insert,
    exp.Update,
    exp.Delete,
    exp.Merge,
    exp.Create,
    exp.Drop,
    exp.Alter,
    exp.TruncateTable,
    exp.Copy,
    exp.LoadData,
    exp.Export,
    exp.Attach,
    exp.Detach,
    exp.Grant,
    exp.Revoke,
    exp.Pragma,
    exp.Set,
    exp.Command,
    exp.Into,
    exp.Lock,
    exp.ToFile,
)

# A read-only transaction does not stop these: session advisory locks outlive
# the transaction and return to the pool, backend signalling, host file/network
# readers, secret/config inspectors, and external database scanners ignore it,
# dblink writes over a connection of its own, and query_to_xml / DuckDB's
# query() run SQL from a string this check never sees.
_FORBIDDEN_FUNCTIONS = frozenset(
    {
        # PostgreSQL sequences, session config, and dynamic SQL execution
        "currval",
        "lastval",
        "nextval",
        "setval",
        "set_config",
        "current_setting",
        "query_to_xml",
        "query_to_xmlschema",
        "query_to_xml_and_xmlschema",
        "cursor_to_xml",
        "cursor_to_xmlschema",
        # DuckDB file/external scans, host env/secrets, dynamic SQL, side effects
        "glob",
        "csv_scan",
        "json_scan",
        "ndjson_scan",
        "xlsx_scan",
        "excel_scan",
        "avro_scan",
        "orc_scan",
        "arrow_scan",
        "arrow_scan_dumb",
        "python_arrow_scan",
        "pandas_scan",
        "seq_scan",
        "sniff_csv",
        "st_read",
        "st_readosm",
        "st_read_shp",
        "httpfs",
        "getenv",
        "which_secret",
        "create_secret",
        "drop_secret",
        "load_aws_credentials",
        "force_checkpoint",
        "truncate_duckdb_logs",
        "copy_database",
        "import_database",
        "add_parquet_key",
        "query",
        "query_table",
        "json_execute_serialized_sql",
        # MySQL file read
        "load_file",
        # SQLite file I/O and extension loading
        "readfile",
        "writefile",
        "load_extension",
        # T-SQL ad-hoc external data / distributed queries
        "openrowset",
        "openquery",
        "opendatasource",
    }
)
_FORBIDDEN_FUNCTION_PREFIXES = (
    # PostgreSQL system/file/advisory-lock/signal, dblink, large objects
    "pg_",
    "dblink",
    "lo_",
    # DuckDB file readers, external scanners, catalog/secret/pragma functions, HTTP
    "read_",
    "parquet_",
    "duckdb_",
    "pragma_",
    "sqlite_",
    "postgres_",
    "mysql_",
    "iceberg_",
    "delta_",
    "http_",
)
_ALLOWED_PG_FUNCTIONS = frozenset({"pg_typeof", "pg_column_size", "pg_size_pretty"})
_STRING_LITERAL_TOKEN_TYPES = frozenset(
    token_type
    for token_type in TokenType
    if token_type == TokenType.STRING or token_type.name.endswith("_STRING")
)
_INTO_FILE_TARGETS = frozenset({"OUTFILE", "DUMPFILE"})


def _function_name(func: exp.Func) -> str:
    name = func.name if isinstance(func, exp.Anonymous) else func.sql_name()
    return (name or "").lower()


def _is_forbidden_function(name: str) -> bool:
    if name in _ALLOWED_PG_FUNCTIONS:
        return False
    return name in _FORBIDDEN_FUNCTIONS or name.startswith(_FORBIDDEN_FUNCTION_PREFIXES)


def tokenize(sql: str, dialect: str | None) -> list[Token]:
    try:
        return sqlglot.Dialect.get_or_raise(dialect or None).tokenize(sql)
    except (sqlglot.errors.SqlglotError, ValueError):
        return []


def find_into_file_clauses(tokens: list[Token]) -> list[str]:
    """Detect ``INTO OUTFILE`` / ``INTO DUMPFILE`` at the token level.

    Checked independently of AST parsing so MySQL/ClickHouse file-write clauses
    are always refused explicitly — even if a dialect parser either rejects
    them with a generic syntax error or parses them without ``exp.Into``.
    Comments are stripped by the tokenizer and string literals / quoted
    identifiers are distinct token types, so literals like ``'INTO OUTFILE'``
    are never flagged.
    """
    problems: list[str] = []
    for index in range(len(tokens) - 1):
        first, second = tokens[index], tokens[index + 1]
        if first.token_type == TokenType.INTO and second.token_type in (
            TokenType.VAR,
            TokenType.FILE,
        ):
            target = second.text.upper()
            if target in _INTO_FILE_TARGETS:
                problems.append(f"Not allowed in a read query: INTO {target}")
    return list(dict.fromkeys(problems))


def _is_string_literal_token(token: Token, sql: str) -> bool:
    """True when *token* is a string literal rather than a double-quoted identifier.

    Backtick-quoting dialects (MySQL, BigQuery, Databricks, Hive) tokenize
    double-quoted ``"table"`` as ``TokenType.STRING``; a single-quoted
    ``'...'`` (or typed/dollar-quoted string) is a string literal in every
    dialect and triggers DuckDB file replacement scans in ``FROM`` clauses.
    """
    if token.token_type not in _STRING_LITERAL_TOKEN_TYPES:
        return False
    if token.token_type != TokenType.STRING:
        return True
    return token.start < len(sql) and sql[token.start] == "'"


def _find_string_literal_tables(
    statement: exp.Expression, sql: str | None, tokens: list[Token]
) -> list[str]:
    """Refuse string-literal table references such as ``FROM '/etc/passwd'``.

    DuckDB replacement scans resolve string literals in ``FROM``/``JOIN``
    positions as local or remote file paths; sqlglot parses them as quoted
    ``exp.Identifier`` nodes inside ``exp.Table``, so comparing each table
    part's source span against the tokenized string literals distinguishes
    ``FROM '/etc/passwd'`` from legitimate ``FROM "orders"``.
    """
    string_spans: dict[tuple[int, int], str] = {}
    if sql is not None:
        string_spans = {
            (token.start, token.end): sql[token.start : token.end + 1]
            for token in tokens
            if _is_string_literal_token(token, sql)
        }

    problems: list[str] = []
    for table in statement.find_all(exp.Table):
        for part in (table.this, table.args.get("db"), table.args.get("catalog")):
            if part is None:
                continue
            if isinstance(part, exp.Literal) and part.is_string:
                problems.append(
                    f"Not allowed in a read query: string-literal table {part.sql()}"
                )
                break
            if string_spans:
                start = part.meta.get("start")
                end = part.meta.get("end")
                if (
                    start is not None
                    and end is not None
                    and (start, end) in string_spans
                ):
                    raw = string_spans[(start, end)]
                    problems.append(
                        f"Not allowed in a read query: string-literal table {raw}"
                    )
                    break
    return problems


def find_side_effects(
    statement: exp.Expression,
    *,
    sql: str | None = None,
    dialect: str | None = None,
    _tokens: list[Token] | None = None,
) -> list[str]:
    """Writes, locks, external file/network reads and side-effecting calls.

    A SELECT root is not enough to make a query read-only, so the whole tree is
    walked. This is the first line only: the database also runs agent SQL in a
    read-only / external-access-disabled mode where it can (see
    ``execute_chat_sql``).
    """
    tokens = _tokens if _tokens is not None else (tokenize(sql, dialect) if sql else [])
    problems = [
        f"Not allowed in a read query: {type(node).__name__.upper()}"
        for node in statement.find_all(*_WRITING_NODES)
    ]
    problems += find_into_file_clauses(tokens)
    problems += _find_string_literal_tables(statement, sql, tokens)
    problems += [
        f"Not allowed in a read query: function {name}()"
        for func in statement.find_all(exp.Func)
        if _is_forbidden_function(name := _function_name(func))
    ]
    return list(dict.fromkeys(problems))[:_MAX_PROBLEMS]
