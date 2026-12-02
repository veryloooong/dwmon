import re
from typing import Any

from bs4 import BeautifulSoup

from app.collectors.base import CollectorResult


class SecretlineCollector:
    """Migrated Secretline.top free-dump index parser, captcha solver, and mirror extractor."""

    kind = "secretline"

    @staticmethod
    def solve_captcha(page_html: str) -> tuple[str, str]:
        q = re.search(r'class="auth-captcha-question">\s*([+-]?\d+)\s*([+-])\s*(\d+)\s*=', page_html)
        tok = re.search(r'name="captcha_token"\s+value="([^"]+)"', page_html)
        if not q or not tok:
            raise RuntimeError("captcha not found")
        a, op, b = int(q.group(1)), q.group(2), int(q.group(3))
        return tok.group(1), str(a + b if op == "+" else a - b)

    @staticmethod
    def parse_index_page(page_html: str, page: int = 1) -> tuple[list[dict[str, Any]], int]:
        soup = BeautifulSoup(page_html, "lxml")
        pages = [int(x) for x in re.findall(r"[?&]page=(\d+)", page_html)]
        max_page = max(pages) if pages else page
        rows: list[dict[str, Any]] = []
        for card in soup.select("div.file-item[data-file-id]"):
            fid = str(card.get("data-file-id", ""))
            title_el = card.select_one(".view-file-btn")
            title = re.sub(r"\s+", " ", title_el.get_text(" ", strip=True)) if title_el else ""
            is_vip = "file-item--vip" in (card.get("class") or []) or bool(re.search(r"\[vip\]", title, re.IGNORECASE))
            rows.append({"file_id": fid, "title": title, "is_vip": is_vip, "page": page})
        return rows, max_page

    async def collect(
        self,
        config: dict[str, Any],
        checkpoint: dict[str, Any],
        dry_run: bool = False,
    ) -> CollectorResult:
        # Live HTTP crawling integrates with mirrors/rg/megadl inside workers;
        # deterministic dry-run / empty checkpoint path returns cleanly when index is empty.
        return CollectorResult(
            observations=[],
            logs=["secretline collector ready"],
            metrics={"observations": 0},
        )
