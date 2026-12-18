"""SQLite substrate adapter with zero-touch dry-run, exact delta capture, TOCTOU commit, and surgical rollback."""

from __future__ import annotations

import json
import sqlite3
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from taskscope.core.adapter import AdapterCommitOutput, AdapterDryRunOutput, StepWrite
from taskscope.core.canonical import (
    ABSENT_HASH,
    encode_entity_id,
    make_entity_key,
    sha256_canonical,
    typed_equal,
)
from taskscope.core.types import (
    ApprovalToken,
    CommitReceipt,
    DriftRecord,
    EntityDelta,
    FieldDelta,
    Manifest,
    Proposal,
    RollbackResult,
)

_UNSET = object()


@dataclass(frozen=True)
class ForeignKeyEdge:
    """Represents a child table foreign-key reference to a parent table."""

    child_table: str
    parent_table: str
    from_cols: tuple[str, ...]
    to_cols: tuple[str, ...]
    on_delete: str
    on_update: str


@dataclass(frozen=True)
class TableInfo:
    """Introspected SQLite table metadata."""

    name: str
    columns: tuple[str, ...]
    pk_columns: tuple[str, ...]
    has_explicit_pk: bool
    defaults: dict[str, Any]


def _qident(ident: str) -> str:
    return '"' + ident.replace('"', '""') + '"'


def _parse_sqlite_default(raw: str | None) -> Any:
    """Parse literal SQLite PRAGMA table_info dflt_value; return _UNSET for expressions."""
    if raw is None:
        return None
    s = raw.strip()
    if s.upper() == "NULL":
        return None
    if len(s) >= 2 and s[0] == "'" and s[-1] == "'":
        return s[1:-1].replace("''", "'")
    if s.upper() in ("TRUE", "FALSE"):
        return 1 if s.upper() == "TRUE" else 0
    try:
        if "." in s or "e" in s.lower():
            return float(s)
        return int(s)
    except ValueError:
        return _UNSET


def _normalize_row_value(val: Any) -> Any:
    if isinstance(val, memoryview):
        return bytes(val)
    return val


def _row_to_dict(columns: tuple[str, ...], row: tuple[Any, ...]) -> dict[str, Any]:
    return {col: _normalize_row_value(val) for col, val in zip(columns, row)}


def _schema_hash(conn: sqlite3.Connection) -> str:
    rows = conn.execute(
        "SELECT type, name, tbl_name, sql FROM sqlite_master "
        "WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name"
    ).fetchall()
    return sha256_canonical([list(r) for r in rows])


def _inspect_tables(
    conn: sqlite3.Connection,
    manifest: Manifest,
) -> tuple[dict[str, TableInfo], dict[str, list[ForeignKeyEdge]]]:
    table_names = [
        r[0]
        for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
        ).fetchall()
    ]

    manifest_pks: dict[str, tuple[str, ...]] = {}
    for rp in manifest.resources.values():
        if rp.adapter == "sqlite" and rp.primary_key is not None:
            manifest_pks[rp.target] = rp.primary_key

    tables: dict[str, TableInfo] = {}
    fk_children: dict[str, list[ForeignKeyEdge]] = defaultdict(list)

    for tbl in table_names:
        pragma_rows = conn.execute(f"PRAGMA table_info({_qident(tbl)})").fetchall()
        cols: list[str] = []
        pk_pairs: list[tuple[int, str]] = []
        defaults: dict[str, Any] = {}
        for _cid, name, _ctype, _notnull, dflt_value, pk_idx in pragma_rows:
            cols.append(name)
            parsed_dflt = _parse_sqlite_default(dflt_value)
            if parsed_dflt is not _UNSET:
                defaults[name] = parsed_dflt
            if pk_idx > 0:
                pk_pairs.append((pk_idx, name))

        pk_pairs.sort(key=lambda x: x[0])
        schema_pk = tuple(name for _, name in pk_pairs)

        if tbl in manifest_pks:
            pk_cols = manifest_pks[tbl]
            has_explicit_pk = True
        elif schema_pk:
            pk_cols = schema_pk
            has_explicit_pk = True
        else:
            pk_cols = ("rowid",)
            has_explicit_pk = False

        tables[tbl] = TableInfo(
            name=tbl,
            columns=tuple(cols),
            pk_columns=pk_cols,
            has_explicit_pk=has_explicit_pk,
            defaults=defaults,
        )

        # Foreign keys where `tbl` is the child
        fk_rows = conn.execute(f"PRAGMA foreign_key_list({_qident(tbl)})").fetchall()
        grouped: dict[int, list[tuple[int, str, str, str, str, str]]] = defaultdict(list)
        for fk_id, seq, parent_tbl, from_col, to_col, on_update, on_delete, _match in fk_rows:
            grouped[fk_id].append((seq, parent_tbl, from_col, to_col, on_update.upper(), on_delete.upper()))

        for entries in grouped.values():
            entries.sort(key=lambda x: x[0])
            parent_tbl = entries[0][1]
            from_cols = tuple(e[2] for e in entries)
            to_cols = tuple(e[3] for e in entries)
            on_update = entries[0][4]
            on_delete = entries[0][5]
            fk_children[parent_tbl].append(
                ForeignKeyEdge(
                    child_table=tbl,
                    parent_table=parent_tbl,
                    from_cols=from_cols,
                    to_cols=to_cols,
                    on_delete=on_delete,
                    on_update=on_update,
                )
            )

    return tables, fk_children


def compile_where(table: TableInfo, where: dict[str, Any] | None) -> tuple[str, list[Any]]:
    """Compile a structured predicate dict into a strictly parameterized WHERE clause."""
    if not where:
        return "", []
    if not isinstance(where, dict):
        raise ValueError("where clause must be a dict")

    col_set = set(table.columns) | ({"rowid"} if not table.has_explicit_pk else set())
    clauses: list[str] = []
    params: list[Any] = []

    for col, spec in where.items():
        if col not in col_set:
            raise ValueError(f"Unknown column '{col}' in where clause for table '{table.name}'")
        qcol = _qident(col)
        if isinstance(spec, dict):
            if not spec:
                raise ValueError(f"Empty operator dict for column '{col}'")
            for op, val in spec.items():
                if op == "$eq":
                    if val is None:
                        clauses.append(f"{qcol} IS NULL")
                    else:
                        clauses.append(f"{qcol} = ?")
                        params.append(val)
                elif op == "$ne":
                    if val is None:
                        clauses.append(f"{qcol} IS NOT NULL")
                    else:
                        clauses.append(f"{qcol} != ?")
                        params.append(val)
                elif op == "$lt":
                    clauses.append(f"{qcol} < ?")
                    params.append(val)
                elif op == "$lte":
                    clauses.append(f"{qcol} <= ?")
                    params.append(val)
                elif op == "$gt":
                    clauses.append(f"{qcol} > ?")
                    params.append(val)
                elif op == "$gte":
                    clauses.append(f"{qcol} >= ?")
                    params.append(val)
                elif op == "$in":
                    if not isinstance(val, (list, tuple)) or len(val) == 0:
                        raise ValueError(f"$in for column '{col}' must be a non-empty list")
                    placeholders = ", ".join("?" for _ in val)
                    clauses.append(f"{qcol} IN ({placeholders})")
                    params.extend(val)
                elif op == "$is_null":
                    if not isinstance(val, bool):
                        raise ValueError(f"$is_null for column '{col}' requires a boolean")
                    clauses.append(f"{qcol} IS NULL" if val else f"{qcol} IS NOT NULL")
                else:
                    raise ValueError(f"Unsupported predicate operator '{op}'")
        else:
            if spec is None:
                clauses.append(f"{qcol} IS NULL")
            else:
                clauses.append(f"{qcol} = ?")
                params.append(spec)

    return " WHERE " + " AND ".join(clauses), params


def _select_cols_sql(table: TableInfo) -> str:
    cols = [_qident(c) for c in table.columns]
    if not table.has_explicit_pk:
        cols.append("rowid")
    return ", ".join(cols)


def _fetch_row_by_pk(
    conn: sqlite3.Connection,
    table: TableInfo,
    pk_tuple: tuple[Any, ...],
) -> dict[str, Any] | None:
    where_sql = " AND ".join(f"{_qident(c)} = ?" for c in table.pk_columns)
    sql = f"SELECT {_select_cols_sql(table)} FROM main.{_qident(table.name)} WHERE {where_sql}"
    row = conn.execute(sql, list(pk_tuple)).fetchone()
    if row is None:
        return None
    return _row_to_dict(table.columns, row[: len(table.columns)])


def _extract_pk_from_row(table: TableInfo, row_dict: dict[str, Any]) -> tuple[Any, ...]:
    return tuple(row_dict[c] for c in table.pk_columns)


class SqliteAdapter:
    """SQLite adapter supporting isolated dry-run, exact delta capture, TOCTOU commit, and surgical rollback."""

    adapter_name: str = "sqlite"

    def __init__(
        self,
        db_path: str | Path,
        isolation: Literal["memory_backup", "savepoint"] = "memory_backup",
        max_backup_bytes: int = 32 * 1024 * 1024,
    ) -> None:
        self._db_path = Path(db_path)
        self._isolation = isolation
        self._max_backup_bytes = max_backup_bytes

    @property
    def db_path(self) -> Path:
        return self._db_path

    def _resource_map(self, manifest: Manifest) -> dict[str, str]:
        """Map SQLite table name -> manifest resource_id."""
        mapping: dict[str, str] = {}
        for res_id, rp in manifest.resources.items():
            if rp.adapter == "sqlite":
                mapping[rp.target] = res_id
        return mapping

    def _install_temp_capture(
        self,
        conn: sqlite3.Connection,
        tables: dict[str, TableInfo],
    ) -> dict[str, str]:
        """Install TEMP shadow tables and triggers for exact multi-table delta capture."""
        conn.execute(
            "CREATE TEMP TABLE _ts_touched ("
            "seq INTEGER PRIMARY KEY AUTOINCREMENT, "
            "tbl TEXT NOT NULL, "
            "pk_json TEXT NOT NULL, "
            "op TEXT NOT NULL)"
        )
        pre_tables: dict[str, str] = {}
        for idx, (tbl, tinfo) in enumerate(tables.items()):
            pre_tbl = f"_ts_pre_{idx}"
            pre_tables[tbl] = pre_tbl
            q_tbl = _qident(tbl)
            conn.execute(f"CREATE TEMP TABLE {pre_tbl} AS SELECT {_select_cols_sql(tinfo)} FROM main.{q_tbl} WHERE 0")

            old_pk_expr = "json_array(" + ", ".join(f"OLD.{_qident(c)}" for c in tinfo.pk_columns) + ")"
            new_pk_expr = "json_array(" + ", ".join(f"NEW.{_qident(c)}" for c in tinfo.pk_columns) + ")"
            old_cols = ", ".join(f"OLD.{_qident(c)}" for c in tinfo.columns)
            if not tinfo.has_explicit_pk:
                old_cols += ", OLD.rowid"

            conn.execute(
                f"CREATE TEMP TRIGGER _ts_bu_{idx} BEFORE UPDATE ON main.{q_tbl} BEGIN "
                f"INSERT INTO {pre_tbl} VALUES ({old_cols}); "
                f"INSERT INTO _ts_touched (tbl, pk_json, op) VALUES ('{tbl.replace(chr(39), chr(39)*2)}', {old_pk_expr}, 'update'); "
                f"END;"
            )
            conn.execute(
                f"CREATE TEMP TRIGGER _ts_au_{idx} AFTER UPDATE ON main.{q_tbl} BEGIN "
                f"INSERT INTO _ts_touched (tbl, pk_json, op) VALUES ('{tbl.replace(chr(39), chr(39)*2)}', {new_pk_expr}, 'update_new'); "
                f"END;"
            )
            conn.execute(
                f"CREATE TEMP TRIGGER _ts_bd_{idx} BEFORE DELETE ON main.{q_tbl} BEGIN "
                f"INSERT INTO {pre_tbl} VALUES ({old_cols}); "
                f"INSERT INTO _ts_touched (tbl, pk_json, op) VALUES ('{tbl.replace(chr(39), chr(39)*2)}', {old_pk_expr}, 'delete'); "
                f"END;"
            )
            conn.execute(
                f"CREATE TEMP TRIGGER _ts_ai_{idx} AFTER INSERT ON main.{q_tbl} BEGIN "
                f"INSERT INTO _ts_touched (tbl, pk_json, op) VALUES ('{tbl.replace(chr(39), chr(39)*2)}', {new_pk_expr}, 'insert'); "
                f"END;"
            )
        return pre_tables

    def _capture_fk_cascades(
        self,
        conn: sqlite3.Connection,
        tables: dict[str, TableInfo],
        fk_children: dict[str, list[ForeignKeyEdge]],
        parent_tbl: str,
        parent_rows: list[dict[str, Any]],
        op: Literal["update", "delete"],
        cascade_pre_images: dict[tuple[str, tuple[Any, ...]], dict[str, Any]],
        cascade_touched: list[tuple[str, tuple[Any, ...], str]],
    ) -> None:
        """Walk FK cascade graph before parent DML because SQLite FK actions bypass triggers."""
        queue: deque[tuple[str, dict[str, Any], Literal["update", "delete"]]] = deque()
        for pr in parent_rows:
            queue.append((parent_tbl, pr, op))

        visited: set[tuple[str, tuple[Any, ...], str]] = set()
        while queue:
            cur_tbl, cur_row, cur_op = queue.popleft()
            for edge in fk_children.get(cur_tbl, ()):
                action = edge.on_delete if cur_op == "delete" else edge.on_update
                if action not in ("CASCADE", "SET NULL", "SET DEFAULT"):
                    continue
                child_info = tables[edge.child_table]
                where_sql = " AND ".join(f"{_qident(fc)} = ?" for fc in edge.from_cols)
                params = [cur_row[tc] for tc in edge.to_cols]
                if any(p is None for p in params):
                    continue
                rows = conn.execute(
                    f"SELECT {_select_cols_sql(child_info)} FROM main.{_qident(edge.child_table)} WHERE {where_sql}",
                    params,
                ).fetchall()
                for r in rows:
                    child_dict = _row_to_dict(child_info.columns, r[: len(child_info.columns)])
                    child_pk = (
                        (r[-1],)
                        if not child_info.has_explicit_pk
                        else _extract_pk_from_row(child_info, child_dict)
                    )
                    key = (edge.child_table, child_pk)
                    if key not in cascade_pre_images:
                        cascade_pre_images[key] = child_dict
                    child_op: Literal["update", "delete"] = "delete" if action == "CASCADE" and cur_op == "delete" else "update"
                    cascade_touched.append((edge.child_table, child_pk, child_op))
                    vkey = (edge.child_table, child_pk, child_op)
                    if vkey not in visited:
                        visited.add(vkey)
                        queue.append((edge.child_table, child_dict, child_op))

    def _execute_and_capture(
        self,
        conn: sqlite3.Connection,
        manifest: Manifest,
        proposal: Proposal,
    ) -> AdapterDryRunOutput:
        conn.execute("PRAGMA foreign_keys = ON")
        pre_schema_hash = _schema_hash(conn)
        tables, fk_children = _inspect_tables(conn, manifest)
        table_to_res = self._resource_map(manifest)
        pre_tables = self._install_temp_capture(conn, tables)

        cascade_pre_images: dict[tuple[str, tuple[Any, ...]], dict[str, Any]] = {}
        cascade_touched: list[tuple[str, tuple[Any, ...], str]] = []
        step_explicit_inserts: dict[tuple[str, tuple[Any, ...]], set[str]] = defaultdict(set)
        step_writes: list[StepWrite] = []
        touched_order: list[tuple[str, tuple[Any, ...]]] = []
        touched_seen: set[tuple[str, tuple[Any, ...]]] = set()

        def _record_touched(tbl: str, pk_tuple: tuple[Any, ...]) -> None:
            k = (tbl, pk_tuple)
            if k not in touched_seen:
                touched_seen.add(k)
                touched_order.append(k)

        for step in proposal.steps:
            rp = manifest.resources.get(step.resource)
            if rp is None or rp.target not in tables:
                return AdapterDryRunOutput(
                    deltas=(),
                    step_writes=(),
                    pre_state_hashes={"schema:__all__": pre_schema_hash},
                    execution_error=(step.step_id, f"Target table for resource '{step.resource}' does not exist"),
                )
            tinfo = tables[rp.target]
            prev_seq_row = conn.execute("SELECT COALESCE(MAX(seq), 0) FROM temp._ts_touched").fetchone()
            prev_seq = int(prev_seq_row[0]) if prev_seq_row else 0
            cascade_start_idx = len(cascade_touched)

            try:
                if step.op == "insert":
                    values = step.params.get("values")
                    if not isinstance(values, dict) or not values:
                        raise ValueError("insert requires non-empty 'values' dict")
                    col_set = set(tinfo.columns)
                    for col in values:
                        if col not in col_set:
                            raise ValueError(f"Unknown column '{col}' for table '{tinfo.name}'")
                    cols = list(values.keys())
                    cols_sql = ", ".join(_qident(c) for c in cols)
                    ph_sql = ", ".join("?" for _ in cols)
                    ret_sql = _select_cols_sql(tinfo)
                    sql = f"INSERT INTO main.{_qident(tinfo.name)} ({cols_sql}) VALUES ({ph_sql}) RETURNING {ret_sql}"
                    inserted_rows = conn.execute(sql, [values[c] for c in cols]).fetchall()
                    for r in inserted_rows:
                        rdict = _row_to_dict(tinfo.columns, r[: len(tinfo.columns)])
                        pk_tup = (r[-1],) if not tinfo.has_explicit_pk else _extract_pk_from_row(tinfo, rdict)
                        step_explicit_inserts[(tinfo.name, pk_tup)].update(cols)

                elif step.op == "update":
                    values = step.params.get("values")
                    where = step.params.get("where")
                    if not isinstance(values, dict) or not values:
                        raise ValueError("update requires non-empty 'values' dict")
                    if not isinstance(where, dict) or not where:
                        raise ValueError("update requires non-empty 'where' dict")
                    col_set = set(tinfo.columns)
                    for col in values:
                        if col not in col_set:
                            raise ValueError(f"Unknown column '{col}' for table '{tinfo.name}'")
                    where_sql, where_params = compile_where(tinfo, where)

                    # Snapshot matched rows before step for FK cascades and exact field-level self-conflict tracking
                    matched_raw = conn.execute(
                        f"SELECT {_select_cols_sql(tinfo)} FROM main.{_qident(tinfo.name)}{where_sql}",
                        where_params,
                    ).fetchall()
                    pre_step_rows: dict[tuple[Any, ...], dict[str, Any]] = {}
                    matched_dicts: list[dict[str, Any]] = []
                    for r in matched_raw:
                        rdict = _row_to_dict(tinfo.columns, r[: len(tinfo.columns)])
                        pk_tup = (r[-1],) if not tinfo.has_explicit_pk else _extract_pk_from_row(tinfo, rdict)
                        pre_step_rows[pk_tup] = rdict
                        matched_dicts.append(rdict)

                    if matched_dicts:
                        self._capture_fk_cascades(
                            conn,
                            tables,
                            fk_children,
                            tinfo.name,
                            matched_dicts,
                            "update",
                            cascade_pre_images,
                            cascade_touched,
                        )

                    set_cols = list(values.keys())
                    set_sql = ", ".join(f"{_qident(c)} = ?" for c in set_cols)
                    sql = f"UPDATE main.{_qident(tinfo.name)} SET {set_sql}{where_sql}"
                    conn.execute(sql, [values[c] for c in set_cols] + where_params)

                    # Record exact per-field step writes
                    for pk_tup, before_dict in pre_step_rows.items():
                        after_dict = _fetch_row_by_pk(conn, tinfo, pk_tup)
                        res_id = table_to_res.get(tinfo.name, f"__unregistered__:{tinfo.name}")
                        ekey = make_entity_key("sqlite", res_id, encode_entity_id(pk_tup))
                        if after_dict is not None:
                            for col in set_cols:
                                if not typed_equal(before_dict[col], after_dict[col]) or col in values:
                                    step_writes.append(StepWrite(step_id=step.step_id, entity_key=ekey, field=col, kind="update"))

                elif step.op == "delete":
                    where = step.params.get("where")
                    if not isinstance(where, dict) or not where:
                        raise ValueError("delete requires non-empty 'where' dict")
                    where_sql, where_params = compile_where(tinfo, where)
                    matched_raw = conn.execute(
                        f"SELECT {_select_cols_sql(tinfo)} FROM main.{_qident(tinfo.name)}{where_sql}",
                        where_params,
                    ).fetchall()
                    matched_dicts = [
                        _row_to_dict(tinfo.columns, r[: len(tinfo.columns)])
                        for r in matched_raw
                    ]
                    if matched_dicts:
                        self._capture_fk_cascades(
                            conn,
                            tables,
                            fk_children,
                            tinfo.name,
                            matched_dicts,
                            "delete",
                            cascade_pre_images,
                            cascade_touched,
                        )
                    conn.execute(f"DELETE FROM main.{_qident(tinfo.name)}{where_sql}", where_params)

                else:
                    raise ValueError(f"Unsupported SQLite op '{step.op}'")

            except (sqlite3.Error, ValueError) as exc:
                return AdapterDryRunOutput(
                    deltas=(),
                    step_writes=(),
                    pre_state_hashes={"schema:__all__": pre_schema_hash},
                    execution_error=(step.step_id, str(exc)),
                )

            # Collect touched rows from this step
            new_touched = conn.execute(
                "SELECT tbl, pk_json, op FROM temp._ts_touched WHERE seq > ? ORDER BY seq ASC",
                (prev_seq,),
            ).fetchall()
            for t_tbl, pk_json_str, t_op in new_touched:
                pk_tup = tuple(json.loads(pk_json_str))
                _record_touched(t_tbl, pk_tup)
                res_id = table_to_res.get(t_tbl, f"__unregistered__:{t_tbl}")
                ekey = make_entity_key("sqlite", res_id, encode_entity_id(pk_tup))
                if t_op in ("insert", "delete"):
                    step_writes.append(StepWrite(step_id=step.step_id, entity_key=ekey, field=None, kind=t_op))

            for c_tbl, c_pk, c_op in cascade_touched[cascade_start_idx:]:
                _record_touched(c_tbl, c_pk)
                res_id = table_to_res.get(c_tbl, f"__unregistered__:{c_tbl}")
                ekey = make_entity_key("sqlite", res_id, encode_entity_id(c_pk))
                kind: Literal["insert", "update", "delete"] = "delete" if c_op == "delete" else "update"
                step_writes.append(StepWrite(step_id=step.step_id, entity_key=ekey, field=None, kind=kind))

        post_schema_hash = _schema_hash(conn)
        schema_changed = post_schema_hash != pre_schema_hash

        # Build earliest pre-images from TEMP shadow tables
        trigger_pre_images: dict[tuple[str, tuple[Any, ...]], dict[str, Any]] = {}
        for tbl, pre_tbl in pre_tables.items():
            tinfo = tables[tbl]
            rows = conn.execute(f"SELECT * FROM temp.{pre_tbl} ORDER BY rowid ASC").fetchall()
            for r in rows:
                rdict = _row_to_dict(tinfo.columns, r[: len(tinfo.columns)])
                pk_tup = (r[-1],) if not tinfo.has_explicit_pk else _extract_pk_from_row(tinfo, rdict)
                key = (tbl, pk_tup)
                if key not in trigger_pre_images:
                    trigger_pre_images[key] = rdict

        deltas: list[EntityDelta] = []
        pre_state_hashes: dict[str, str] = {"schema:__all__": pre_schema_hash}

        for tbl, pk_tup in touched_order:
            tinfo = tables[tbl]
            res_id = table_to_res.get(tbl, f"__unregistered__:{tbl}")
            entity_id = encode_entity_id(pk_tup)
            ekey = make_entity_key("sqlite", res_id, entity_id)

            pre_img = trigger_pre_images.get((tbl, pk_tup))
            if pre_img is None:
                pre_img = cascade_pre_images.get((tbl, pk_tup))
            post_img = _fetch_row_by_pk(conn, tinfo, pk_tup)

            if pre_img is None and post_img is None:
                continue
            if pre_img is not None and post_img is not None and typed_equal(pre_img, post_img):
                continue

            if pre_img is None and post_img is not None:
                kind = "insert"
                explicit_cols = step_explicit_inserts.get((tbl, pk_tup), set())
                pk_set = set(tinfo.pk_columns)
                fds: list[FieldDelta] = []
                for col in tinfo.columns:
                    val = post_img[col]
                    if col in explicit_cols:
                        fds.append(FieldDelta(field=col, before=None, after=val))
                    elif col not in pk_set:
                        if col in tinfo.defaults:
                            if not typed_equal(val, tinfo.defaults[col]):
                                fds.append(FieldDelta(field=col, before=None, after=val))
                        elif val is not None:
                            fds.append(FieldDelta(field=col, before=None, after=val))
                field_deltas = tuple(fds)
            elif pre_img is not None and post_img is None:
                kind = "delete"
                field_deltas = ()
            else:
                assert pre_img is not None and post_img is not None
                kind = "update"
                field_deltas = tuple(
                    FieldDelta(field=col, before=pre_img[col], after=post_img[col])
                    for col in tinfo.columns
                    if not typed_equal(pre_img[col], post_img[col])
                )

            pre_h = sha256_canonical(pre_img) if pre_img is not None else ABSENT_HASH
            post_h = sha256_canonical(post_img) if post_img is not None else ABSENT_HASH
            pre_state_hashes[ekey] = pre_h

            deltas.append(
                EntityDelta(
                    entity_key=ekey,
                    adapter="sqlite",
                    resource=res_id,
                    entity_id=entity_id,
                    kind=kind,
                    pre_image=pre_img,
                    post_image=post_img,
                    field_deltas=field_deltas,
                    pre_hash=pre_h,
                    post_hash=post_h,
                )
            )

        return AdapterDryRunOutput(
            deltas=tuple(deltas),
            step_writes=tuple(step_writes),
            pre_state_hashes=pre_state_hashes,
            schema_changed=schema_changed,
        )

    def dry_run(self, manifest: Manifest, proposal: Proposal) -> AdapterDryRunOutput:
        """Execute proposal in an isolated zero-mutation context and return exact deltas."""
        if self._isolation == "memory_backup":
            main_size = self._db_path.stat().st_size if self._db_path.exists() else 0
            wal_path = Path(f"{self._db_path}-wal")
            wal_size = wal_path.stat().st_size if wal_path.exists() else 0
            if (main_size + wal_size) > self._max_backup_bytes:
                raise RuntimeError(
                    f"Database+WAL size ({main_size + wal_size} bytes) exceeds max_backup_bytes={self._max_backup_bytes}; use isolation='savepoint'"
                )
            src = sqlite3.connect(f"file:{self._db_path}?mode=ro", uri=True, isolation_level=None)
            mem = sqlite3.connect(":memory:", isolation_level=None)
            try:
                src.execute("PRAGMA query_only = ON")
                src.backup(mem)
            finally:
                src.close()
            try:
                return self._execute_and_capture(mem, manifest, proposal)
            finally:
                mem.close()

        # Explicit savepoint fallback
        conn = sqlite3.connect(self._db_path, isolation_level=None)
        try:
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("SAVEPOINT ts_dryrun")
            try:
                return self._execute_and_capture(conn, manifest, proposal)
            finally:
                conn.execute("ROLLBACK TO ts_dryrun")
                conn.execute("RELEASE ts_dryrun")
                conn.execute("ROLLBACK")
        finally:
            conn.close()

    def _current_row_hash_by_entity(
        self,
        conn: sqlite3.Connection,
        manifest: Manifest,
        tables: dict[str, TableInfo],
        resource_id: str,
        entity_id: str,
    ) -> tuple[str, dict[str, Any] | None]:
        rp = manifest.resources.get(resource_id)
        if rp is None or rp.target not in tables:
            return ABSENT_HASH, None
        tinfo = tables[rp.target]
        if len(tinfo.pk_columns) == 1:
            # Try int conversion if schema PK is integer-like or match string
            pk_val: Any = entity_id
            if entity_id.lstrip("-").isdigit():
                # Check if row exists as int first, else str
                row_int = _fetch_row_by_pk(conn, tinfo, (int(entity_id),))
                if row_int is not None:
                    return sha256_canonical(row_int), row_int
            row = _fetch_row_by_pk(conn, tinfo, (pk_val,))
            if row is None:
                return ABSENT_HASH, None
            return sha256_canonical(row), row
        pk_vals = json.loads(entity_id)
        row = _fetch_row_by_pk(conn, tinfo, tuple(pk_vals))
        if row is None:
            return ABSENT_HASH, None
        return sha256_canonical(row), row

    def commit_checked(
        self,
        manifest: Manifest,
        proposal: Proposal,
        token: ApprovalToken,
        expected_diff_hash: str | None = None,
        expected_pre_hashes: dict[str, str] | None = None,
    ) -> AdapterCommitOutput:
        """Atomically verify pre-state hashes and diff_hash inside BEGIN IMMEDIATE before COMMIT."""
        diff_h = (
            expected_diff_hash
            if expected_diff_hash is not None
            else token.adapter_diff_hashes.get("sqlite", token.diff_hash)
        )
        pre_h = (
            expected_pre_hashes
            if expected_pre_hashes is not None
            else {
                k: v
                for k, v in token.pre_state_hashes.items()
                if k.startswith("sqlite:") or k in ("schema:__all__", "schema:sqlite:__all__")
            }
        )
        conn = sqlite3.connect(self._db_path, isolation_level=None)
        try:
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute("BEGIN IMMEDIATE")

            cur_schema = _schema_hash(conn)
            expected_schema = pre_h.get("schema:sqlite:__all__", pre_h.get("schema:__all__"))
            if expected_schema is not None and cur_schema != expected_schema:
                conn.execute("ROLLBACK")
                return AdapterCommitOutput(
                    status="REJECTED_TOCTOU",
                    deltas=(),
                    pre_state_hashes=dict(pre_h),
                    post_state_hashes={},
                    error="Schema changed between dry-run and commit",
                )

            tables, _ = _inspect_tables(conn, manifest)
            for ekey, expected_pre in pre_h.items():
                if ekey in ("schema:__all__", "schema:sqlite:__all__"):
                    continue
                _, rest = ekey.split(":", 1)
                res_id, entity_id = rest.split("#", 1)
                cur_hash, _ = self._current_row_hash_by_entity(conn, manifest, tables, res_id, entity_id)
                if cur_hash != expected_pre:
                    conn.execute("ROLLBACK")
                    return AdapterCommitOutput(
                        status="REJECTED_TOCTOU",
                        deltas=(),
                        pre_state_hashes=dict(pre_h),
                        post_state_hashes={},
                        error=f"TOCTOU mismatch on '{ekey}': expected {expected_pre}, got {cur_hash}",
                    )

            sql_steps = tuple(s for s in proposal.steps if s.adapter == "sqlite")
            sql_proposal = Proposal(proposal.proposal_id, sql_steps, proposal.untrusted_metadata)
            output = self._execute_and_capture(conn, manifest, sql_proposal)
            if output.execution_error is not None:
                conn.execute("ROLLBACK")
                return AdapterCommitOutput(
                    status="ABORTED_ERROR",
                    deltas=(),
                    pre_state_hashes=dict(pre_h),
                    post_state_hashes={},
                    error=output.execution_error[1],
                )

            sorted_deltas = tuple(sorted(output.deltas, key=lambda d: d.entity_key))
            actual_diff_hash = sha256_canonical(sorted_deltas)
            # Normalize schema key comparison
            norm_pre_h = dict(pre_h)
            if "schema:sqlite:__all__" in norm_pre_h and "schema:__all__" not in norm_pre_h:
                norm_pre_h["schema:__all__"] = norm_pre_h.pop("schema:sqlite:__all__")
            if actual_diff_hash != diff_h or output.pre_state_hashes != norm_pre_h:
                conn.execute("ROLLBACK")
                return AdapterCommitOutput(
                    status="REJECTED_TOCTOU",
                    deltas=(),
                    pre_state_hashes=dict(pre_h),
                    post_state_hashes={},
                    error="State-delta TOCTOU mismatch (phantom row or concurrent state change)",
                )

            post_hashes = {d.entity_key: d.post_hash for d in sorted_deltas}
            post_hashes["schema:__all__"] = _schema_hash(conn)
            conn.execute("COMMIT")
            return AdapterCommitOutput(
                status="COMMITTED",
                deltas=sorted_deltas,
                pre_state_hashes=dict(output.pre_state_hashes),
                post_state_hashes=post_hashes,
            )
        except sqlite3.Error as exc:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            return AdapterCommitOutput(
                status="ABORTED_ERROR",
                deltas=(),
                pre_state_hashes=dict(pre_h),
                post_state_hashes={},
                error=str(exc),
            )
        finally:
            conn.close()

    def verify_state_matches(
        self,
        manifest: Manifest,
        expected_hashes: dict[str, str],
    ) -> tuple[bool, list[str]]:
        """Check whether current SQLite rows & schema match expected_hashes (read-only)."""
        conn = sqlite3.connect(f"file:{self._db_path}?mode=ro", uri=True, isolation_level=None)
        try:
            mismatches: list[str] = []
            cur_schema = _schema_hash(conn)
            expected_schema = expected_hashes.get("schema:sqlite:__all__", expected_hashes.get("schema:__all__"))
            if expected_schema is not None and cur_schema != expected_schema:
                mismatches.append("schema:__all__")
            tables, _ = _inspect_tables(conn, manifest)
            for ekey, expected_h in expected_hashes.items():
                if not ekey.startswith("sqlite:"):
                    continue
                _, rest = ekey.split(":", 1)
                res_id, entity_id = rest.split("#", 1)
                cur_h, _ = self._current_row_hash_by_entity(conn, manifest, tables, res_id, entity_id)
                if cur_h != expected_h:
                    mismatches.append(ekey)
            return len(mismatches) == 0, mismatches
        finally:
            conn.close()

    def check_rollback_drift(
        self,
        manifest: Manifest,
        deltas: tuple[EntityDelta, ...],
        expected_schema_hash: str | None = None,
    ) -> tuple[DriftRecord, ...]:
        """Read-only drift check across SQLite deltas prior to rollback."""
        conn = sqlite3.connect(f"file:{self._db_path}?mode=ro", uri=True, isolation_level=None)
        try:
            drifted: list[DriftRecord] = []
            if expected_schema_hash is not None:
                cur_schema = _schema_hash(conn)
                if cur_schema != expected_schema_hash:
                    drifted.append(
                        DriftRecord(
                            entity_key="schema:__all__",
                            expected_post_hash=expected_schema_hash,
                            current_hash=cur_schema,
                            changed_fields=(),
                        )
                    )
            tables, _ = _inspect_tables(conn, manifest)
            for delta in deltas:
                if delta.adapter != "sqlite":
                    continue
                cur_hash, cur_row = self._current_row_hash_by_entity(
                    conn, manifest, tables, delta.resource, delta.entity_id
                )
                if cur_hash != delta.post_hash:
                    changed_fields: list[str] = []
                    if delta.post_image is not None and cur_row is not None:
                        for col in set(delta.post_image.keys()) | set(cur_row.keys()):
                            if not typed_equal(delta.post_image.get(col), cur_row.get(col)):
                                changed_fields.append(col)
                    drifted.append(
                        DriftRecord(
                            entity_key=delta.entity_key,
                            expected_post_hash=delta.post_hash,
                            current_hash=cur_hash,
                            changed_fields=tuple(sorted(changed_fields)),
                        )
                    )
            return tuple(drifted)
        finally:
            conn.close()

    def surgical_rollback(self, manifest: Manifest, receipt: CommitReceipt) -> RollbackResult:
        """Verify every affected row matches committed post_hash, then restore exact pre-images."""
        now = time.time()
        conn = sqlite3.connect(self._db_path, isolation_level=None)
        try:
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute("BEGIN IMMEDIATE")

            cur_schema = _schema_hash(conn)
            expected_schema = receipt.post_state_hashes.get(
                "schema:__all__", receipt.pre_state_hashes.get("schema:__all__")
            )
            if expected_schema is not None and cur_schema != expected_schema:
                conn.execute("ROLLBACK")
                return RollbackResult(
                    receipt_id=receipt.receipt_id,
                    status="BLOCKED_DRIFT",
                    reverted_entities=(),
                    drifted_entities=(
                        DriftRecord(
                            entity_key="schema:__all__",
                            expected_post_hash=expected_schema,
                            current_hash=cur_schema,
                            changed_fields=(),
                        ),
                    ),
                    rolled_back_at=now,
                    error="Schema drifted since commit",
                )

            tables, _ = _inspect_tables(conn, manifest)
            drifted: list[DriftRecord] = []
            sql_deltas = tuple(d for d in receipt.deltas if d.adapter == "sqlite")

            for delta in sql_deltas:
                cur_hash, cur_row = self._current_row_hash_by_entity(
                    conn, manifest, tables, delta.resource, delta.entity_id
                )
                if cur_hash != delta.post_hash:
                    changed_fields: list[str] = []
                    if delta.post_image is not None and cur_row is not None:
                        for col in set(delta.post_image.keys()) | set(cur_row.keys()):
                            if not typed_equal(delta.post_image.get(col), cur_row.get(col)):
                                changed_fields.append(col)
                    drifted.append(
                        DriftRecord(
                            entity_key=delta.entity_key,
                            expected_post_hash=delta.post_hash,
                            current_hash=cur_hash,
                            changed_fields=tuple(sorted(changed_fields)),
                        )
                    )

            if drifted:
                conn.execute("ROLLBACK")
                return RollbackResult(
                    receipt_id=receipt.receipt_id,
                    status="BLOCKED_DRIFT",
                    reverted_entities=(),
                    drifted_entities=tuple(drifted),
                    rolled_back_at=now,
                    error="Post-commit concurrent drift detected; rollback aborted to preserve edits",
                )

            # Apply surgical compensating undo with deferred FK checks
            conn.execute("PRAGMA defer_foreign_keys = ON")
            reverted: list[str] = []

            for delta in reversed(sql_deltas):
                rp = manifest.resources[delta.resource]
                tinfo = tables[rp.target]
                q_tbl = _qident(tinfo.name)

                if delta.kind == "insert":
                    assert delta.post_image is not None
                    pk_vals = [delta.post_image[c] for c in tinfo.pk_columns]
                    where_sql = " AND ".join(f"{_qident(c)} = ?" for c in tinfo.pk_columns)
                    conn.execute(f"DELETE FROM main.{q_tbl} WHERE {where_sql}", pk_vals)
                elif delta.kind == "delete":
                    assert delta.pre_image is not None
                    cols = list(tinfo.columns)
                    cols_sql = ", ".join(_qident(c) for c in cols)
                    ph_sql = ", ".join("?" for _ in cols)
                    conn.execute(
                        f"INSERT INTO main.{q_tbl} ({cols_sql}) VALUES ({ph_sql})",
                        [delta.pre_image[c] for c in cols],
                    )
                elif delta.kind == "update":
                    assert delta.pre_image is not None
                    pk_vals = [delta.pre_image[c] for c in tinfo.pk_columns]
                    non_pk = [c for c in tinfo.columns if c not in set(tinfo.pk_columns)]
                    if non_pk:
                        set_sql = ", ".join(f"{_qident(c)} = ?" for c in non_pk)
                        where_sql = " AND ".join(f"{_qident(c)} = ?" for c in tinfo.pk_columns)
                        conn.execute(
                            f"UPDATE main.{q_tbl} SET {set_sql} WHERE {where_sql}",
                            [delta.pre_image[c] for c in non_pk] + pk_vals,
                        )
                reverted.append(delta.entity_key)

            conn.execute("COMMIT")
            return RollbackResult(
                receipt_id=receipt.receipt_id,
                status="ROLLED_BACK",
                reverted_entities=tuple(reverted),
                drifted_entities=(),
                rolled_back_at=now,
            )
        except sqlite3.Error as exc:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            return RollbackResult(
                receipt_id=receipt.receipt_id,
                status="ERROR",
                reverted_entities=(),
                drifted_entities=(),
                rolled_back_at=now,
                error=str(exc),
            )
        finally:
            conn.close()
