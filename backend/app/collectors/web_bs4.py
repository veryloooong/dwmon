import asyncio
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlencode, urljoin

import httpx
from bs4 import BeautifulSoup

from app.collectors.base import CollectionScope, CollectorResult, RawObservation, parse_ulp_line
from app.domain.classifiers import bounded_regex_search, validate_bounded_regex
from app.domain.run_logs import ProgressCode
from app.security.ssrf import make_pinned_async_client, validate_outbound_url_syntax

_MAX_PAGES_CAP = 100


class WebBs4Collector:
    """Declarative BeautifulSoup scraper configured via JSON selectors."""

    kind = "web_bs4"

    def __init__(self, client: httpx.AsyncClient | None = None) -> None:
        self._client = client

    async def _fetch_text(self, url: str, headers: dict[str, str] | None = None) -> str:
        safe_url = validate_outbound_url_syntax(url)
        if self._client is not None:
            resp = await self._client.get(safe_url, headers=headers, timeout=20.0)
            resp.raise_for_status()
            return resp.text
        async with make_pinned_async_client(timeout=20.0) as client:
            resp = await client.get(safe_url, headers=headers)
            resp.raise_for_status()
            return resp.text

    @staticmethod
    def _extract_field(card: Any, selector: str) -> str:
        if selector.startswith("@"):
            return str(card.get(selector[1:], "")).strip()
        el = card.select_one(selector)
        return el.get_text("\n", strip=True) if el else ""

    async def collect(
        self,
        config: dict[str, Any],
        checkpoint: dict[str, Any],
        dry_run: bool = False,
        *,
        scope: CollectionScope,
    ) -> CollectorResult:
        base_url = str(config["base_url"])
        pagination = config.get("pagination") or {}
        param = str(pagination.get("param", "page"))
        max_pages = max(1, min(_MAX_PAGES_CAP, int(pagination.get("max_pages", 1))))
        item_selector = str(config["item_selector"])
        fields: dict[str, str] = dict(config.get("fields") or {})
        raw_skip = config.get("skip_if_regex")
        skip_pattern = (
            validate_bounded_regex(raw_skip, field_name="config.skip_if_regex")
            if isinstance(raw_skip, str) and raw_skip.strip()
            else None
        )
        source_label = str(config.get("source_label") or f"WebBS4: {base_url}")
        headers = dict(config.get("headers") or {})

        new_seen = list(dict.fromkeys(checkpoint.get("seen_ids") or []))
        seen_ids = set(new_seen)
        observations: list[RawObservation] = []
        logs: list[str] = []

        for page_num in range(1, max_pages + 1):
            await scope.report(ProgressCode.FETCH_PAGE, item=page_num)
            sep = "&" if "?" in base_url else "?"
            page_url = base_url if page_num == 1 and max_pages == 1 else f"{base_url}{sep}{urlencode({param: page_num})}"
            html = await self._fetch_text(page_url, headers=headers)
            soup = BeautifulSoup(html, "lxml")
            cards = soup.select(item_selector)
            logs.append(f"page={page_num} cards={len(cards)}")
            await scope.report(ProgressCode.PARSED_PAGE, item=page_num, count=len(cards))
            if not cards:
                break

            for card in cards:
                title = self._extract_field(card, fields["title"]) if "title" in fields else ""
                item_id = self._extract_field(card, fields["id"]) if "id" in fields else title
                if skip_pattern is not None:
                    card_text = card.get_text(" ", strip=True)
                    if await asyncio.to_thread(bounded_regex_search, skip_pattern, (title, card_text)):
                        continue
                if item_id and item_id in seen_ids:
                    continue

                if "lines" in fields:
                    raw_lines = self._extract_field(card, fields["lines"])
                    for ln in raw_lines.splitlines():
                        parsed = parse_ulp_line(ln)
                        if parsed:
                            host, user, pw = parsed
                            observations.append(
                                RawObservation(
                                    domain=host,
                                    login_host=host,
                                    username=user,
                                    password=pw,
                                    source_label=source_label,
                                    raw_source_file=title or item_id,
                                )
                            )
                elif "username" in fields and "domain" in fields:
                    dom = self._extract_field(card, fields["domain"])
                    user = self._extract_field(card, fields["username"])
                    pw = self._extract_field(card, fields["password"]) if "password" in fields else ""
                    if dom and user:
                        observations.append(
                            RawObservation(
                                domain=dom,
                                login_host=dom,
                                username=user,
                                password=pw,
                                source_label=source_label,
                                source_url=urljoin(base_url, self._extract_field(card, fields["url"])) if "url" in fields else None,
                                raw_source_file=title or item_id,
                            )
                        )

                if item_id:
                    seen_ids.add(item_id)
                    new_seen.append(item_id)

        return CollectorResult(
            observations=observations,
            updated_checkpoint=None if dry_run else {
                "seen_ids": new_seen[-2000:], "last_run": datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S"),
            },
            logs=logs,
            metrics={"pages": max_pages, "observations": len(observations)},
        )
