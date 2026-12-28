import csv
import io
import math
import time
from collections import deque

import openpyxl
from openpyxl.styles import Alignment, Font, PatternFill

from app.db.models import AuditEvent
from app.domain.classifiers import is_third_party, mask_password, password_status
from app.domain.enums import VerificationStatus
from app.repositories.sqlalchemy import (
    FindingFilter,
    SqlAlchemyAuditRepository,
    SqlAlchemyFindingRepository,
    SqlAlchemyScopeRepository,
)
from app.security.crypto import PasswordCipher

MAX_EXPORT_ROWS = 50_000


class ExportRowLimitExceededError(ValueError):
    """Raised when an export exceeds the configured maximum row cap."""


class SlidingWindowRateLimiter:
    """In-process per-principal sliding-window rate limiter."""

    def __init__(self, max_requests: int = 10, window_seconds: int = 60) -> None:
        self._max_requests = max_requests
        self._window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = {}

    def check(self, key: str) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - self._window_seconds
        bucket = self._hits.setdefault(key, deque())
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        if len(bucket) >= self._max_requests:
            retry_after = max(1, math.ceil(self._window_seconds - (now - bucket[0])))
            return False, retry_after
        bucket.append(now)
        return True, 0

CSV_HEADERS = ["domain", "username", "password", "date", "source", "validity", "notes"]
FULL_WIDTHS = {"A": 28, "B": 40, "C": 32, "D": 14, "E": 30, "F": 12, "G": 110, "H": 20}
REDACTED_HEADERS = ["domain", "url", "username", "password", "date", "source", "validity", "notes", "comments"]
REDACTED_WIDTHS = {"A": 28, "B": 50, "C": 40, "D": 32, "E": 14, "F": 30, "G": 12, "H": 110, "I": 30, "J": 20}


class ExportService:
    """Generate canonical CSV, 4-sheet full XLSX, and 3-sheet redacted XLSX from DB findings."""

    def __init__(
        self,
        findings: SqlAlchemyFindingRepository,
        scope_repo: SqlAlchemyScopeRepository,
        cipher: PasswordCipher,
        audit: SqlAlchemyAuditRepository | None = None,
        max_rows: int = MAX_EXPORT_ROWS,
    ) -> None:
        self._findings = findings
        self._scope = scope_repo
        self._cipher = cipher
        self._audit = audit
        self._max_rows = max_rows

    async def _record_audit(
        self,
        actor: str | None,
        action: str,
        fmt: str,
        row_count: int,
        includes_plaintext: bool,
    ) -> None:
        if self._audit is None or not actor:
            return
        await self._audit.add(
            AuditEvent(
                actor=actor,
                action=action,
                target_type="export",
                target_id=None,
                diff={
                    "format": fmt,
                    "row_count": row_count,
                    "includes_plaintext": includes_plaintext,
                },
            )
        )

    async def _load_active_rows(self) -> tuple[list[dict[str, str]], tuple[str, ...]]:
        rule = await self._scope.get_or_create_default()
        company_domains = tuple(rule.company_domains)
        findings, total = await self._findings.list_findings(FindingFilter(limit=self._max_rows, offset=0))
        if total > self._max_rows:
            raise ExportRowLimitExceededError(
                f"Export exceeds maximum allowed rows ({total} > {self._max_rows})"
            )
        excluded_statuses = {
            VerificationStatus.FALSE_POSITIVE.value,
            VerificationStatus.VERIFIED_INVALID.value,
        }
        out: list[dict[str, str]] = []
        for f in findings:
            if f.verification_status in excluded_statuses:
                continue
            pw = self._cipher.decrypt(f.password_encrypted)
            out.append(
                {
                    "domain": f.domain,
                    "url": f.source_url or "",
                    "username": f.username,
                    "password": pw,
                    "date": f.occurred_date.isoformat() if f.occurred_date else "",
                    "source": f.source_label,
                    "validity": f.verification_status,
                    "notes": f.admin_notes or (f.source_url or ""),
                }
            )
        return out, company_domains

    async def export_csv(self, actor: str | None = None) -> bytes:
        rows, _ = await self._load_active_rows()
        rows.sort(key=lambda r: (r["username"].lower(), r["date"], r["source"], r["domain"]))
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=CSV_HEADERS)
        writer.writeheader()
        for row in rows:
            writer.writerow({k: row[k] for k in CSV_HEADERS})
        await self._record_audit(actor, "findings.export", "csv", len(rows), includes_plaintext=True)
        return buf.getvalue().encode("utf-8")

    async def export_xlsx_full(self, actor: str | None = None) -> bytes:
        rows, company_domains = await self._load_active_rows()
        groups: dict[str, list[dict[str, str]]] = {"leaked": [], "partial": [], "none": [], "third_party": []}
        for row in rows:
            key = "third_party" if is_third_party(row["username"], company_domains) else password_status(row["password"]).value
            groups[key].append(row)

        assert sum(len(g) for g in groups.values()) == len(rows)

        sheets = [
            ("Leaked Credentials", "leaked", "C00000"),
            ("Partial Credentials", "partial", "ED7D31"),
            ("No Password or Garbage", "none", "7F7F7F"),
            ("Third-Party", "third_party", "2F5597"),
        ]
        wb = openpyxl.Workbook()
        wb.remove(wb.active)
        for title, key, color in sheets:
            ws = wb.create_sheet(title)
            ws.sheet_properties.tabColor = color
            headers = CSV_HEADERS + (["credential_status"] if key == "third_party" else [])
            ws.append(headers)
            for cell in ws[1]:
                cell.font = Font(bold=True, color="FFFFFF")
                cell.fill = PatternFill("solid", fgColor="1F4E78")
                cell.alignment = Alignment(vertical="center")

            data = sorted(groups[key], key=lambda r: (r["username"].lower(), r["date"], r["source"], r["domain"]))
            for row in data:
                values = [row["url"] if h == "notes" else row[h] for h in CSV_HEADERS]
                if key == "third_party":
                    values.append(password_status(row["password"]).value)
                ws.append(values)

            ws.freeze_panes = "A2"
            ws.auto_filter.ref = f"A1:{'H' if key == 'third_party' else 'G'}{len(data) + 1}"
            for col, width in FULL_WIDTHS.items():
                ws.column_dimensions[col].width = width

        out = io.BytesIO()
        wb.save(out)
        await self._record_audit(actor, "findings.export", "xlsx", len(rows), includes_plaintext=True)
        return out.getvalue()

    async def export_xlsx_redacted(self, actor: str | None = None) -> bytes:
        rows, company_domains = await self._load_active_rows()
        groups: dict[str, list[dict[str, str]]] = {"leaked": [], "partial": [], "none": [], "third_party": []}
        for row in rows:
            key = "third_party" if is_third_party(row["username"], company_domains) else password_status(row["password"]).value
            groups[key].append(row)

        assert sum(len(g) for g in groups.values()) == len(rows)

        sheets = [
            ("Leaked", ("leaked", "partial"), "C00000"),
            ("No Password or Garbage", ("none",), "7F7F7F"),
            ("Third-Party", ("third_party",), "2F5597"),
        ]
        wb = openpyxl.Workbook()
        wb.remove(wb.active)
        for title, keys, color in sheets:
            ws = wb.create_sheet(title)
            ws.sheet_properties.tabColor = color
            headers = REDACTED_HEADERS + (["credential_status"] if title == "Third-Party" else [])
            ws.append(headers)
            for cell in ws[1]:
                cell.font = Font(bold=True, color="FFFFFF")
                cell.fill = PatternFill("solid", fgColor="1F4E78")
                cell.alignment = Alignment(vertical="center")

            data = sorted(
                (r for k in keys for r in groups[k]),
                key=lambda r: (r["username"].lower(), r["date"], r["source"], r["domain"]),
            )
            for row in data:
                pw_stat = password_status(row["password"]).value
                masked = mask_password(row["password"])
                assert masked == "" or masked == "?" or "*" in masked
                values = [
                    row["url"] if h == "url"
                    else masked if h == "password"
                    else row.get(h, "")
                    for h in REDACTED_HEADERS
                ]
                if pw_stat == "partial":
                    values[-1] = "Leaked password but not in plaintext"
                if title == "Third-Party":
                    values.append(pw_stat)
                ws.append(values)

            ws.freeze_panes = "A2"
            ws.auto_filter.ref = f"A1:{'J' if title == 'Third-Party' else 'I'}{len(data) + 1}"
            for col, width in REDACTED_WIDTHS.items():
                ws.column_dimensions[col].width = width

        out = io.BytesIO()
        wb.save(out)
        await self._record_audit(actor, "findings.export", "xlsx-redacted", len(rows), includes_plaintext=False)
        return out.getvalue()
