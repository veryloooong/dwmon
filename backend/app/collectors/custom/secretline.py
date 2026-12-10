import asyncio
import http.cookiejar
import json
import os
import re
import secrets
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from bs4 import BeautifulSoup

from app.collectors.base import (
    CollectionScope,
    CollectorResult,
    RawObservation,
    parse_ulp_line,
    scan_scope_lines,
)
from app.config import Settings, get_settings
from app.domain.classifiers import matches_scope_target
from app.domain.enums import SourceKind
from app.domain.run_logs import ProgressCode
from app.security.ssrf import resolve_pinned_outbound_url, validate_outbound_url, validate_outbound_url_syntax

_BASE_URL = "https://secretline.top"
_ALLOWED_BASE_HOSTS = frozenset({"secretline.top", "www.secretline.top"})
_ALLOWED_MEDIAFIRE_HOSTS = frozenset({"mediafire.com", "www.mediafire.com"})
_ALLOWED_MEGA_HOSTS = frozenset({"mega.nz", "www.mega.nz"})
_ALLOWED_PIXELDRAIN_HOSTS = frozenset({"pixeldrain.com"})
_USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"
_DEFAULT_MAX_BYTES = 2 * 1024 * 1024 * 1024


class SecretlineCollector:
    """Migrated Secretline.top free-dump index parser, captcha solver, and mirror harvester."""

    kind = SourceKind.SECRETLINE.value

    def __init__(
        self,
        opener_factory: Callable[[Path, str], Any] | None = None,
        downloader: Callable[[dict[str, str], Path, int], bool] | None = None,
        *,
        settings: Settings | None = None,
    ) -> None:
        self._opener_factory = opener_factory or self._build_authenticated_opener
        self._downloader = downloader
        self._settings = settings

    @staticmethod
    def validate_base_url(url: str) -> None:
        validate_outbound_url_syntax(url, require_https=True, allowed_hosts=_ALLOWED_BASE_HOSTS)

    @staticmethod
    def solve_captcha(page_html: str) -> tuple[str, str]:
        q = re.search(r'class="auth-captcha-question">\s*([+-]?\d+)\s*([+-])\s*(\d+)\s*=', page_html)
        tok = re.search(r'name="captcha_token"\s+value="([^"]+)"', page_html)
        if not q or not tok:
            raise RuntimeError("captcha not found")
        a, op, b = int(q.group(1)), q.group(2), int(q.group(3))
        return tok.group(1), str(a + b if op == "+" else a - b)

    _SAFE_FILE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")

    @classmethod
    def _safe_download_dest(cls, dl_dir: Path, file_id: str) -> Path:
        if not cls._SAFE_FILE_ID_RE.fullmatch(file_id):
            raise ValueError(f"Unsafe Secretline file_id: {file_id!r}")
        base = dl_dir.resolve()
        dest = (base / f"{file_id}.txt").resolve()
        if dest.parent != base:
            raise ValueError(f"Download path escaped scratch directory for file_id: {file_id!r}")
        return dest

    @classmethod
    def parse_index_page(cls, page_html: str, page: int = 1) -> tuple[list[dict[str, Any]], int]:
        soup = BeautifulSoup(page_html, "lxml")
        pages = [int(x) for x in re.findall(r"[?&]page=(\d+)", page_html)]
        max_page = max(pages) if pages else page
        rows: list[dict[str, Any]] = []
        for card in soup.select("div.file-item[data-file-id]"):
            fid = str(card.get("data-file-id", "")).strip()
            if not cls._SAFE_FILE_ID_RE.fullmatch(fid):
                continue
            title_el = card.select_one(".view-file-btn")
            title = re.sub(r"\s+", " ", title_el.get_text(" ", strip=True)) if title_el else ""
            is_vip = "file-item--vip" in (card.get("class") or []) or bool(re.search(r"\[vip\]", title, re.IGNORECASE))
            rows.append({"file_id": fid, "title": title, "is_vip": is_vip, "page": page})
        return rows, max_page

    @classmethod
    def extract_mirrors(cls, page_html: str) -> dict[str, str]:
        soup = BeautifulSoup(page_html, "lxml")
        links: dict[str, str] = {}
        for a in soup.select("a[href]"):
            href = str(a.get("href", "")).strip()
            parsed = urllib.parse.urlsplit(href)
            if parsed.scheme.lower() != "https" or parsed.username or parsed.password:
                continue
            host = (parsed.hostname or "").lower()
            if host in _ALLOWED_PIXELDRAIN_HOSTS and parsed.path.startswith("/u/"):
                fid = parsed.path.removeprefix("/u/").strip("/")
                if cls._SAFE_FILE_ID_RE.fullmatch(fid):
                    links.setdefault("pixeldrain", f"https://pixeldrain.com/api/file/{fid}")
            elif host in _ALLOWED_MEDIAFIRE_HOSTS and parsed.path.startswith("/file/"):
                links.setdefault("mediafire", href)
            elif host in _ALLOWED_MEGA_HOSTS:
                links.setdefault("mega", href)
        return links

    @staticmethod
    def parse_hit_lines(
        lines: list[str],
        dump_title: str,
        file_id: str,
        *,
        scope: CollectionScope,
    ) -> list[RawObservation]:
        observations: list[RawObservation] = []
        label = dump_title.strip() or file_id
        for raw_line in lines:
            parsed = parse_ulp_line(raw_line)
            if not parsed:
                continue
            host, username, password = parsed
            if not matches_scope_target(host, username, scope.company_domains, scope.exclusion_patterns):
                continue
            observations.append(
                RawObservation(
                    domain=host,
                    login_host=host,
                    username=username,
                    password=password,
                    source_label="Secretline: ulp dump",
                    raw_source_file=label,
                    external_record_id=file_id,
                    metadata={"file_id": file_id, "dump_title": label},
                )
            )
        return observations

    @staticmethod
    def _build_authenticated_opener(cookie_path: Path, base_url: str) -> urllib.request.OpenerDirector:
        cj = http.cookiejar.CookieJar()
        if cookie_path.exists():
            for c in json.loads(cookie_path.read_text(encoding="utf-8")):
                cj.set_cookie(
                    http.cookiejar.Cookie(
                        0,
                        c["name"],
                        c["value"],
                        None,
                        False,
                        c["domain"],
                        True,
                        c["domain"].startswith("."),
                        c["path"],
                        True,
                        True,
                        None,
                        True,
                        None,
                        None,
                        {},
                        False,
                    )
                )
        class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                resolved = urllib.parse.urljoin(req.full_url, newurl)
                validate_outbound_url(resolved, require_https=True, allowed_hosts=_ALLOWED_BASE_HOSTS)
                return super().redirect_request(req, fp, code, msg, headers, resolved)

        opener = urllib.request.OpenerDirector()
        opener.add_handler(urllib.request.HTTPSHandler())
        opener.add_handler(_SafeRedirectHandler())
        opener.add_handler(urllib.request.HTTPCookieProcessor(cj))
        opener.add_handler(urllib.request.HTTPErrorProcessor())
        opener.addheaders = [("User-Agent", _USER_AGENT)]

        resp = opener.open(f"{base_url}/", timeout=20)
        if "/login" not in resp.geturl():
            return opener

        reg_html = opener.open(f"{base_url}/register", timeout=20).read().decode("utf-8", "ignore")
        tok, ans = SecretlineCollector.solve_captcha(reg_html)
        body = urllib.parse.urlencode(
            {
                "username": f"mon_{secrets.token_hex(4)}",
                "password": secrets.token_urlsafe(14),
                "captcha_token": tok,
                "captcha": ans,
            }
        ).encode()
        resp = opener.open(urllib.request.Request(f"{base_url}/register", data=body), timeout=20)
        if "/login" in resp.geturl() or "/register" in resp.geturl():
            raise RuntimeError(f"Secretline auto-registration failed at {resp.geturl()}")

        cookie_path.parent.mkdir(parents=True, exist_ok=True)
        cookies = [{"name": c.name, "value": c.value, "domain": c.domain, "path": c.path} for c in cj]
        cookie_path.write_text(json.dumps(cookies), encoding="utf-8")
        os.chmod(cookie_path, 0o600)
        return opener

    @staticmethod
    def _download_file(
        mirrors: dict[str, str],
        dest: Path,
        max_bytes: int,
        report: Callable[[ProgressCode], None] | None = None,
    ) -> bool:
        curl_flags = [
            "curl",
            "-sSf",
            "--connect-timeout",
            "15",
            "--speed-time",
            "15",
            "--speed-limit",
            "204800",
            "--max-time",
            "120",
            "--max-filesize",
            str(max_bytes),
        ]
        attempted = False

        def start_mirror() -> None:
            nonlocal attempted
            if attempted and report is not None:
                report(ProgressCode.MIRROR_RETRY)
            attempted = True

        def report_timeout() -> None:
            if report is not None:
                report(ProgressCode.MIRROR_TIMEOUT)

        if "mediafire" in mirrors:
            start_mirror()
            try:
                mf_url, mf_host, mf_port, mf_ip = resolve_pinned_outbound_url(
                    mirrors["mediafire"], require_https=True, allowed_hosts=_ALLOWED_MEDIAFIRE_HOSTS
                )
                mf = subprocess.run(
                    [
                        "curl",
                        "-sSf",
                        "--connect-timeout",
                        "15",
                        "--max-time",
                        "30",
                        "--resolve",
                        f"{mf_host}:{mf_port}:{mf_ip}",
                        "--",
                        mf_url,
                    ],
                    capture_output=True,
                    text=True,
                    timeout=35,
                )
                if mf.returncode == 28:  # curl operation timeout
                    report_timeout()
                m = re.search(r'href="(https://download[^"]+)"', mf.stdout)
                if m:
                    dl_parsed = urllib.parse.urlsplit(m.group(1))
                    dl_host = (dl_parsed.hostname or "").lower()
                    if dl_host.endswith(".mediafire.com"):
                        dl_url, dl_h, dl_p, dl_ip = resolve_pinned_outbound_url(m.group(1), require_https=True)
                        r = subprocess.run(
                            curl_flags + ["--resolve", f"{dl_h}:{dl_p}:{dl_ip}", "-o", str(dest), "--", dl_url],
                            capture_output=True,
                            text=True,
                            timeout=130,
                        )
                        if r.returncode == 0 and dest.exists() and dest.stat().st_size > 0:
                            return True
                        if r.returncode == 28:
                            report_timeout()
            except subprocess.TimeoutExpired:
                report_timeout()
            except ValueError:
                pass
            dest.unlink(missing_ok=True)
        if "mega" in mirrors:
            start_mirror()
            try:
                mega_url = validate_outbound_url(
                    mirrors["mega"], require_https=True, allowed_hosts=_ALLOWED_MEGA_HOSTS
                )
                r = subprocess.run(
                    ["megadl", "--path", str(dest), "--", mega_url],
                    capture_output=True,
                    text=True,
                    timeout=150,
                )
                if r.returncode == 0 and dest.exists() and dest.stat().st_size > 0:
                    return True
            except subprocess.TimeoutExpired:
                report_timeout()
            except ValueError:
                pass
            dest.unlink(missing_ok=True)
        if "pixeldrain" in mirrors:
            start_mirror()
            try:
                pd_url, pd_host, pd_port, pd_ip = resolve_pinned_outbound_url(
                    mirrors["pixeldrain"], require_https=True, allowed_hosts=_ALLOWED_PIXELDRAIN_HOSTS
                )
                r = subprocess.run(
                    curl_flags + ["--resolve", f"{pd_host}:{pd_port}:{pd_ip}", "-o", str(dest), "--", pd_url],
                    capture_output=True,
                    text=True,
                    timeout=130,
                )
                if r.returncode == 0 and dest.exists() and dest.stat().st_size > 0:
                    return True
                if r.returncode == 28:
                    report_timeout()
            except subprocess.TimeoutExpired:
                report_timeout()
            except ValueError:
                pass
            dest.unlink(missing_ok=True)
        return False

    def _collect_sync(
        self,
        config: dict[str, Any],
        checkpoint: dict[str, Any],
        dry_run: bool,
        scope: CollectionScope,
        report: Callable[..., None],
    ) -> CollectorResult:
        raw_base = str(config.get("base_url") or _BASE_URL).rstrip("/")
        if self._opener_factory is self._build_authenticated_opener:
            base_url = validate_outbound_url(raw_base, require_https=True, allowed_hosts=_ALLOWED_BASE_HOSTS)
        else:
            base_url = validate_outbound_url_syntax(raw_base)
        scratch_dir = Path((self._settings or get_settings()).scratch_dir)
        max_bytes = int(config.get("max_bytes", _DEFAULT_MAX_BYTES))
        rg_pattern = str(config.get("rg_pattern") or "")
        page_delay = float(config.get("page_delay_sec", 1.5))
        item_delay = float(config.get("item_delay_sec", 3.0))

        cookie_path = scratch_dir / "secretline_cookies.json"
        dl_dir = scratch_dir / "sl_dl"
        opener = self._opener_factory(cookie_path, base_url)

        seen_list: list[str] = [str(x) for x in (checkpoint.get("seen_ids") or [])]
        known_ids = set(seen_list)
        items: dict[str, dict[str, Any]] = {}
        page, max_page = 1, 1
        while page <= max_page:
            report(ProgressCode.FETCH_PAGE, item=page)
            if page > 1 and page_delay > 0:
                time.sleep(page_delay)
            url = f"{base_url}/?page={page}"
            resp = opener.open(url, timeout=20)
            if getattr(resp, "status", 200) == 429:
                raise urllib.error.HTTPError(url, 429, "Upstream rate limit", None, None)
            rows, seen_max = self.parse_index_page(resp.read().decode("utf-8", "ignore"), page=page)
            max_page = max(max_page, seen_max)
            for row in rows:
                if row["file_id"]:
                    items.setdefault(row["file_id"], row)
            report(ProgressCode.PARSED_PAGE, item=page, count=len(rows))
            page += 1

        targets = [v for fid, v in items.items() if fid not in known_ids and not v["is_vip"]]
        logs = [f"secretline pages={max_page} indexed={len(items)} targets={len(targets)}"]

        if dry_run or not targets:
            now_str = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S")
            return CollectorResult(
                observations=[],
                updated_checkpoint=None if dry_run else {"seen_ids": seen_list, "last_run": now_str},
                logs=logs,
                metrics={"pages": max_page, "indexed": len(items), "targets": len(targets), "observations": 0},
            )

        dl_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(dl_dir, 0o700)

        observations: list[RawObservation] = []
        scanned = 0
        for idx, item in enumerate(targets, 1):
            fid = item["file_id"]
            title = re.sub(r"\s+NEW$", "", item["title"]).strip()
            report(ProgressCode.FETCH_FILE, item=idx)
            if item_delay > 0:
                time.sleep(item_delay)
            html = opener.open(f"{base_url}/file/{fid}", timeout=20).read().decode("utf-8", "ignore")
            mirrors = self.extract_mirrors(html)
            if not mirrors and f"/like/file/{fid}" in html:
                req = urllib.request.Request(f"{base_url}/like/file/{fid}", data=b"")
                try:
                    like_resp = opener.open(req, timeout=20)
                    like_status = getattr(like_resp, "status", 200)
                    like_body = like_resp.read().decode("utf-8", "ignore")
                except urllib.error.HTTPError as exc:
                    if exc.code == 429:
                        report(ProgressCode.RATE_LIMITED, item=idx)
                        break
                    raise
                if like_status == 429 or ("limit" in like_body.lower() and "like" in like_body.lower()):
                    report(ProgressCode.RATE_LIMITED, item=idx)
                    break
                if page_delay > 0:
                    time.sleep(page_delay)
                html = opener.open(f"{base_url}/file/{fid}", timeout=20).read().decode("utf-8", "ignore")
                mirrors = self.extract_mirrors(html)

            if not mirrors:
                report(ProgressCode.SKIP_NO_MIRRORS, item=idx)
                seen_list.append(fid)
                continue

            dest = self._safe_download_dest(dl_dir, fid)
            try:
                def mirror_progress(code: ProgressCode, item_number: int = idx) -> None:
                    report(code, item=item_number)

                if self._downloader is None:
                    ok = self._download_file(mirrors, dest, max_bytes, mirror_progress)
                else:
                    ok = self._downloader(mirrors, dest, max_bytes)
                if not ok:
                    report(ProgressCode.SKIP_DOWNLOAD, item=idx)
                    seen_list.append(fid)
                    continue

                lines = scan_scope_lines(dest, scope, rg_pattern)
                parsed_obs = self.parse_hit_lines(lines, dump_title=title, file_id=fid, scope=scope)
                observations.extend(parsed_obs)
                seen_list.append(fid)
                scanned += 1
                report(ProgressCode.SCANNED_FILE, item=idx, count=len(parsed_obs))
            finally:
                dest.unlink(missing_ok=True)

        now_str = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S")
        return CollectorResult(
            observations=observations,
            updated_checkpoint={"seen_ids": seen_list, "last_run": now_str},
            logs=[*logs, f"observations={len(observations)}"],
            metrics={
                "pages": max_page,
                "indexed": len(items),
                "targets": len(targets),
                "scanned": scanned,
                "observations": len(observations),
            },
        )

    async def collect(
        self,
        config: dict[str, Any],
        checkpoint: dict[str, Any],
        dry_run: bool = False,
        *,
        scope: CollectionScope,
    ) -> CollectorResult:
        loop = asyncio.get_running_loop()
        active = True

        def report(code: ProgressCode, *, item: int = 0, count: int = 0) -> None:
            if active and scope.on_progress is not None:
                asyncio.run_coroutine_threadsafe(scope.report(code, item=item, count=count), loop).result()

        try:
            return await asyncio.to_thread(self._collect_sync, config, checkpoint, dry_run, scope, report)
        finally:
            active = False
