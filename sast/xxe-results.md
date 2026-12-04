# XXE Analysis Results: dwmon

Revision assessed: `6584f13` · Scope: `backend/`, `frontend/`, deployment configuration, CLI, tests.
Method: static read-only analysis only. No collectors were run, no external services were contacted, no production code was modified, and no `.env`/session/runtime artifact contents were inspected.

## Executive Summary

- XML / markup parsing sites analyzed: **5** (4 in production code, 1 write-only library path)
- Vulnerable: **0**
- Likely Vulnerable: **0**
- Not Vulnerable: **5**
- Needs Manual Review: **0**

**Highest severity: None (no XXE findings).**

The codebase contains no XML parser that resolves external entities. There is no use of `lxml.etree` (`XMLParser` / `etree.fromstring` / `etree.parse`), no Python stdlib `xml.etree` / `xml.dom.minidom` / `xml.sax`, no `xmltodict`, no `defusedxml`, and no Java/PHP/.NET/Ruby/Go XML components. The only markup parsers are four `BeautifulSoup(markup, "lxml")` calls, which resolve to **lxml's HTML parser**, not its XML parser.

## Findings

### [NOT VULNERABLE] User-uploaded HTML parsed with `BeautifulSoup(html, "lxml")` in the manual-upload collector

- **File**: `backend/app/collectors/manual_upload.py` (line 31; reached from lines 91-95)
- **Endpoint / function**: `POST /api/v1/uploads/oathnet-html` → `upload_oathnet_html()` (`backend/app/api/pipeline_routers.py:345-381`) → `PipelineRunner.run_source()` (`backend/app/pipeline/runner.py:82-112`) → `ManualUploadCollector.collect()` → `ManualUploadCollector.parse_oathnet_html()`
- **Taint trace**: multipart `UploadFile` body (Analyst/Admin, `findings:write` scope) → `content = await file.read()` (`pipeline_routers.py:372`) → `config_override={"filename": ..., "content_bytes": content}` (`:378`) → `cfg` merge (`runner.py:103`) → `plugin.collect(cfg, ...)` (`runner.py:112`) → `raw_bytes = config["content_bytes"]` → `raw_bytes.decode("utf-8", errors="ignore")` (`manual_upload.py:92`) → `parse_oathnet_html(text, ...)` (`:95`) → `BeautifulSoup(html, "lxml")` (`:31`)
- **Parser**: `beautifulsoup4>=4.12.3` with the `lxml` feature → `bs4.builder._lxml.LXMLTreeBuilder` → `lxml.etree.HTMLParser` (`lxml>=5.3.0`)
- **Reason**: This is the highest-interest site because the input is fully attacker-controlled by an authenticated Analyst/Admin, but the parser selected is lxml's **HTML** parser, not `lxml.etree.XMLParser`:
  - The `lxml` feature maps to `LXMLTreeBuilder` (`is_xml = False`); the XML tree builder (`LXMLTreeBuilderForXML`) is only selected by the `lxml-xml` / `xml` features, which are not used anywhere in the repository.
  - `lxml.etree.HTMLParser` accepts no `resolve_entities` or `load_dtd` argument at all — DTD loading and external-entity resolution are not configurable or enabled on the HTML parser path, and `no_network` defaults to `True`.
  - libxml2's HTML parser (`htmlParseDocument`) does not process `<!ENTITY ... SYSTEM ...>` declarations from a DOCTYPE internal subset; only HTML4 predefined named entities (`htmlEntityLookup`) are substituted, and unrecognized entity references are left as literal text. Consequently `file://` / `http://` external entities are never fetched, and there is no internal-entity expansion path for Billion-Laughs-style amplification.
  - `bs4`'s `prepare_markup` / `UnicodeDammit` handling does not switch builders when the markup begins with an `<?xml ...?>` declaration, so an uploaded XHTML/XML-looking payload still goes through the HTML parser.
- **Residual risk**: none for XXE. Non-XXE observations outside this skill's scope: the endpoint reads the entire upload with `await file.read()` and no explicit size cap before decoding, and the parsed content is retained as an encrypted artifact (`runner.py:116`).

### [NOT VULNERABLE] External HTTP response HTML parsed with `BeautifulSoup(html, "lxml")` in the declarative web scraper

- **File**: `backend/app/collectors/web_bs4.py` (line 61)
- **Endpoint / function**: `WebBs4Collector.collect()` — driven by admin-configured `web_bs4` sources (`POST /api/v1/sources/{id}/run`, `/test`, and scheduled ARQ jobs)
- **Taint trace**: admin-configured `base_url` / pagination URL → `WebBs4Collector._fetch_text()` (`web_bs4.py:19-27`, `httpx` `resp.text`) → `html` → `BeautifulSoup(html, "lxml")` (`:61`)
- **Parser**: bs4 `LXMLTreeBuilder` → `lxml.etree.HTMLParser`
- **Reason**: The XML content is untrusted (an arbitrary configured HTTP(S) page, so a remote operator can influence the markup), but the same HTML-parser analysis applies: no DTD internal-subset processing, no external entity resolution, `no_network=True` default, no `resolve_entities`/`load_dtd` surface. `html.parser` / `html5lib` fallbacks are not configured.

### [NOT VULNERABLE] Remote Secretline index page parsed with `BeautifulSoup(page_html, "lxml")`

- **File**: `backend/app/collectors/custom/secretline.py` (line 53)
- **Endpoint / function**: `SecretlineCollector.parse_index_page()` — called from `_collect_sync()` (`:244`) on `opener.open(f"{base_url}/?page={page}")` responses
- **Taint trace**: `base_url` (configurable, defaults to `https://secretline.top`) → `urllib.request` opener response → `.read().decode("utf-8", "ignore")` (`:244`) → `parse_index_page(page_html, page)` → `BeautifulSoup(page_html, "lxml")` (`:53`)
- **Parser**: bs4 `LXMLTreeBuilder` → `lxml.etree.HTMLParser`
- **Reason**: Untrusted third-party markup, but HTML parser only — no external entity resolution, no DTD loading, no network entity fetch.

### [NOT VULNERABLE] Remote Secretline file page parsed with `BeautifulSoup(page_html, "lxml")`

- **File**: `backend/app/collectors/custom/secretline.py` (line 67)
- **Endpoint / function**: `SecretlineCollector.extract_mirrors()` — called from `_collect_sync()` (`:274`, `:292`) on `opener.open(f"{base_url}/file/{fid}")` responses
- **Taint trace**: remote file-detail page HTML → `.read().decode("utf-8", "ignore")` (`:273`, `:291`) → `extract_mirrors(html)` → `BeautifulSoup(page_html, "lxml")` (`:67`)
- **Parser**: bs4 `LXMLTreeBuilder` → `lxml.etree.HTMLParser`
- **Reason**: Same as above — HTML parser path, no external entity resolution. Mirror URLs extracted from `href` attributes are handled as SSRF/command-execution concerns by other skills, not XXE.

### [NOT VULNERABLE] XLSX generation with `openpyxl` (write-only in production; untrusted XLSX is never parsed)

- **File**: `backend/app/services/export_service.py` (lines 4-5, 61-118); readers at `backend/tests/unit/test_services.py:214,222` and `backend/tests/integration/test_api.py:80`
- **Endpoint / function**: `GET /api/v1/exports/xlsx`, `GET /api/v1/exports/xlsx-redacted` → `ExportService.export_xlsx_full()` / `export_xlsx_redacted()`
- **Reason**: Production code only **writes** workbooks (`openpyxl.Workbook()`) from database values; no untrusted XLSX/OOXML document is parsed. `openpyxl.load_workbook()` appears only in tests, and only against bytes generated by the application's own export service. Although `openpyxl`'s read path uses `lxml.etree` when lxml is installed, there is currently no reachable untrusted-input parse.

## Coverage Notes

Searches performed (repository-wide, production and test code):

- Python XML parsers: `xml.etree`, `ElementTree`, `minidom`, `xml.sax`, `xmltodict`, `defusedxml`, `lxml.etree`, `etree.parse` / `fromstring` / `XMLParser` / `iterparse` / `objectify` — **no matches** outside the skill documentation itself.
- Markup parsers: `BeautifulSoup(...)` — 4 production call sites, all with the `lxml` (HTML) feature; no `lxml-xml`, `html5lib`, or explicit `features=` overrides.
- Node/TypeScript: `DOMParser`, `parseFromString`, `xml2js`, `libxmljs`, `sax`, `XMLParser` — **no matches** in `frontend/src`; no XML-capable dependencies in `frontend/package.json`.
- Other stacks (Java, PHP, .NET, Ruby, Go): not present in this repository.
- Archive/command paths (`7z` extraction in `backend/app/collectors/telegram_channel.py:143-152`, `curl` / `megadl` / `rg` in `backend/app/collectors/custom/secretline.py`) perform text scanning only; they do not parse XML. Retained artifacts are encrypted and are never re-parsed (`ArtifactRetentionService.read_retained()` is referenced only from tests).

## Hardening Recommendations (defense in depth, no current finding)

1. **Do not add an untrusted-XML parse path without hardening.** If a future feature imports XLSX/OOXML, SVG, or raw XML from Telegram/Secretline dumps or analyst uploads, use `defusedxml` (or `lxml.etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False)`). `openpyxl`'s read path is lxml-backed and is not a safe parser for untrusted documents.
2. **Make the parser choice explicit.** Consider pinning `features="html.parser"` or asserting `soup.builder.is_xml is False` in `ManualUploadCollector.parse_oathnet_html()` so a future refactor cannot silently switch the builder to `lxml-xml` on attacker-supplied markup.
3. **Bound untrusted markup input** at `POST /api/v1/uploads/oathnet-html` (explicit body size limit) — a parser-robustness concern rather than an XXE one.
