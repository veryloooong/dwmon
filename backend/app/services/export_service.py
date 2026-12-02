import csv
import io

import openpyxl
from openpyxl.styles import Alignment, Font, PatternFill

from app.domain.classifiers import is_third_party, mask_password, password_status
from app.repositories.protocols import FindingFilter, FindingRepository, ScopeRepository
from app.security.crypto import PasswordCipher

CSV_HEADERS = ["domain", "username", "password", "date", "source", "validity", "notes"]
FULL_WIDTHS = {"A": 28, "B": 40, "C": 32, "D": 14, "E": 30, "F": 12, "G": 110, "H": 20}
REDACTED_HEADERS = ["domain", "url", "username", "password", "date", "source", "validity", "notes", "comments"]
REDACTED_WIDTHS = {"A": 28, "B": 50, "C": 40, "D": 32, "E": 14, "F": 30, "G": 12, "H": 110, "I": 30, "J": 20}


class ExportService:
    """Generate canonical CSV, 4-sheet full XLSX, and 3-sheet redacted XLSX from DB findings."""

    def __init__(
        self,
        findings: FindingRepository,
        scope_repo: ScopeRepository,
        cipher: PasswordCipher,
    ) -> None:
        self._findings = findings
        self._scope = scope_repo
        self._cipher = cipher

    async def _load_active_rows(self) -> tuple[list[dict[str, str]], tuple[str, ...]]:
        rule = await self._scope.get_or_create_default()
        company_domains = tuple(rule.company_domains)
        findings, _ = await self._findings.list_findings(FindingFilter(limit=100_000, offset=0))
        out: list[dict[str, str]] = []
        for f in findings:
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

    async def export_csv(self) -> bytes:
        rows, _ = await self._load_active_rows()
        rows.sort(key=lambda r: (r["username"].lower(), r["date"], r["source"], r["domain"]))
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=CSV_HEADERS)
        writer.writeheader()
        for row in rows:
            writer.writerow({k: row[k] for k in CSV_HEADERS})
        return buf.getvalue().encode("utf-8")

    async def export_xlsx_full(self) -> bytes:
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
        return out.getvalue()

    async def export_xlsx_redacted(self) -> bytes:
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
        return out.getvalue()
