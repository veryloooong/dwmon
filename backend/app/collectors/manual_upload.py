import re
from datetime import UTC, date, datetime
from typing import Any

from bs4 import BeautifulSoup

from app.collectors.base import CollectionScope, CollectorResult, FetchArtifact, RawObservation
from app.domain.classifiers import normalize_domain_and_url

_HEX64_RE = re.compile(r"\b([0-9a-fA-F]{64})\b")
_DATE_RE = re.compile(r"\b(\d{4}-\d{2}-\d{2})\b")


def _parse_date(text: str) -> date | None:
    m = _DATE_RE.search(text or "")
    if not m:
        return None
    try:
        return date.fromisoformat(m.group(1))
    except ValueError:
        return None


def _extract_fields(card: Any) -> dict[str, str]:
    fields: dict[str, str] = {}
    for fdiv in card.select('div[class*="group/field"]'):
        txt = fdiv.get_text("|", strip=True)
        if "|" in txt:
            lbl, val = txt.split("|", 1)
            fields[lbl.strip().lower()] = val.strip()
    return fields


def _known_breach_dates(soup: BeautifulSoup) -> dict[str, date]:
    dates: dict[str, date] = {}
    for el in soup.select('[aria-label="Known breach date"]'):
        parsed = _parse_date(el.get_text(strip=True))
        if parsed is None:
            continue
        parent = el.parent
        heading = None
        for _ in range(4):
            if parent is None:
                break
            heading = parent.find(["h3", "h4"])
            if heading is not None:
                break
            parent = parent.parent
        if heading is not None:
            key = heading.get_text(strip=True).lower()
            if key:
                dates[key] = parsed
    return dates


def _parse_breach_card(
    card: Any, filename: str, breach_dates: dict[str, date]
) -> RawObservation | None:
    fields = _extract_fields(card)
    username = (fields.get("username") or fields.get("email") or "").strip()
    if not username:
        return None

    raw_pw = fields.get("password", "")
    password = "" if raw_pw == "*none*" else raw_pw

    bid_btn = card.select_one('button[aria-label^="Copy breach ID "]')
    breach_id = (
        str(bid_btn.get("aria-label", "")).removeprefix("Copy breach ID ").strip()
        if bid_btn is not None
        else ""
    )

    breach_name = ""
    img_el = card.select_one('img[alt$=" logo"]')
    if img_el is not None:
        breach_name = str(img_el.get("alt", "")).removesuffix(" logo").strip()
    if not breach_name:
        for sp in card.select("span.font-mono.text-muted-foreground"):
            txt = sp.get_text(strip=True)
            if txt and txt != breach_id:
                breach_name = txt
                break

    link_el = card.select_one("h3 a[href]")
    card_url = link_el.get("href", "").strip() if link_el else ""
    raw_host = (
        breach_name
        or fields.get("domain")
        or fields.get("subdomain")
        or fields.get("email domain")
        or card_url
        or "unknown"
    )
    domain, source_url = normalize_domain_and_url(raw_host, card_url or None)

    known_el = card.select_one('[aria-label="Known breach date"]')
    occurred_date = _parse_date(known_el.get_text(strip=True) if known_el else "")
    if occurred_date is None and breach_name:
        occurred_date = breach_dates.get(breach_name.lower())

    disc_el = card.select_one('span[aria-label="When we first discovered and saved this record"]')
    disc_date = _parse_date(disc_el.get_text(strip=True) if disc_el else "")
    discovered_at = (
        datetime(disc_date.year, disc_date.month, disc_date.day, tzinfo=UTC) if disc_date else None
    )

    return RawObservation(
        domain=domain,
        login_host=domain,
        source_url=source_url,
        username=username,
        password=password,
        source_label="OathNet: credential leak",
        occurred_date=occurred_date,
        discovered_at=discovered_at,
        raw_source_file=filename,
        breach_name=breach_name or None,
        external_record_id=breach_id or None,
    )


class ManualUploadCollector:
    """Offline parser for saved OathNet HTML results pages."""

    kind = "manual_upload"

    @staticmethod
    def parse_oathnet_html(html: str, filename: str = "oathnet_upload.html") -> list[RawObservation]:
        soup = BeautifulSoup(html, "lxml")
        has_stealer = soup.select_one("[data-stealer-results]") is not None
        has_breach = soup.select_one("[data-breach-results]") is not None
        if not has_stealer and not has_breach:
            raise ValueError("OathNet results container missing")
        cards = soup.select("[data-stealer-results] [data-log-index]")
        observations: list[RawObservation] = []

        for card in cards:
            fields = _extract_fields(card)

            username = fields.get("username", "").strip()
            if not username:
                continue

            raw_pw = fields.get("password", "")
            password = "" if raw_pw == "*none*" else raw_pw

            link_el = card.select_one("h3 a[href]")
            card_url = link_el.get("href", "").strip() if link_el else ""
            raw_host = fields.get("subdomain") or card_url or "unknown"
            domain, source_url = normalize_domain_and_url(raw_host, card_url or None)

            stolen_el = card.select_one('span[aria-label="When this credential was stolen from the victim\'s device"]')
            disc_el = card.select_one('span[aria-label="When we first discovered and saved this record"]')
            occurred_date = _parse_date(stolen_el.get_text(strip=True) if stolen_el else "")
            disc_date = _parse_date(disc_el.get_text(strip=True) if disc_el else "")
            discovered_at = (
                datetime(disc_date.year, disc_date.month, disc_date.day, tzinfo=UTC) if disc_date else None
            )

            card_text = card.get_text(" ", strip=True)
            is_leak = "CREDENTIAL LEAK" in card_text.upper() and "STEALER LOG" not in card_text.upper()
            source_label = "OathNet: credential leak" if is_leak else "OathNet: stealer log"
            m_hash = _HEX64_RE.search(card_text)

            observations.append(
                RawObservation(
                    domain=domain,
                    login_host=domain,
                    source_url=source_url,
                    username=username,
                    password=password,
                    source_label=source_label,
                    occurred_date=occurred_date,
                    discovered_at=discovered_at,
                    raw_source_file=filename,
                    victim_hash=m_hash.group(1).lower() if m_hash else None,
                )
            )

        if has_breach:
            breach_dates = _known_breach_dates(soup)
            for card in soup.select("[data-breach-results] [data-log-index]"):
                obs = _parse_breach_card(card, filename, breach_dates)
                if obs is not None:
                    observations.append(obs)

        return observations

    @classmethod
    def prepare_upload(cls, content: bytes, filename: str, uploaded_by: str) -> CollectorResult:
        observations = cls.parse_oathnet_html(content.decode("utf-8", errors="ignore"), filename)
        for observation in observations:
            observation.metadata["uploaded_by"] = uploaded_by
        return CollectorResult(
            observations=observations,
            artifacts=[FetchArtifact(filename=filename, content=content, content_type="text/html")],
            logs=[f"parsed {len(observations)} observations"],
            metrics={"observations": len(observations)},
        )

    async def collect(
        self,
        config: dict[str, Any],
        checkpoint: dict[str, Any],
        dry_run: bool = False,
        *,
        scope: CollectionScope,
    ) -> CollectorResult:
        upload = config.get("upload")
        if not isinstance(upload, CollectorResult):
            raise ValueError("Manual upload requires a validated OathNet HTML file")
        return upload
