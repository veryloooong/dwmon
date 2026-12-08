import re
from enum import StrEnum


class ProgressCode(StrEnum):
    WAIT_TELEGRAM = "Waiting for the Telegram session"
    SCAN_TELEGRAM = "Scanning Telegram messages"
    SKIP_FILTERED = "Skipped message {item}: filename filter matched"
    SKIP_OVERSIZED = "Skipped message {item}: size limit exceeded ({size} bytes)"
    PREVIEW_FILE = "Found candidate message {item} ({size} bytes)"
    DOWNLOAD_MESSAGE = "Downloading message {item} ({size} bytes)"
    TRANSFER_MESSAGE = "Downloading message {item}: {size} of {count} bytes"
    TELEGRAM_RETRY = "Telegram download timed out. Retrying."
    TELEGRAM_TIMEOUT = "Telegram download timed out again"
    SCAN_MESSAGE = "Scanning message {item}"
    SCANNED_MESSAGE = "Scanned message {item} (matches={count})"
    FETCH_PAGE = "Fetching page {item}"
    PARSED_PAGE = "Parsed page {item} (items={count})"
    FETCH_REST = "Fetching REST records"
    PARSED_REST = "Parsed REST response (records={count})"
    SCRIPT_DISCOVER = "Waiting for scripted discovery"
    SCRIPT_TRANSFER = "Receiving scripted file {item} ({size} bytes)"
    SCRIPT_SKIPPED = "Scripted discovery skipped {count} items"
    FETCH_FILE = "Fetching file {item}"
    SCANNED_FILE = "Scanned file {item} (matches={count})"
    SKIP_NO_MIRRORS = "Skipped file {item}: no available download mirror"
    SKIP_DOWNLOAD = "Skipped file {item}: download failed"
    RATE_LIMITED = "Stopped at file {item}: upstream rate limit"
    MIRROR_RETRY = "Retrying file {item} with another mirror"
    MIRROR_TIMEOUT = "Download attempt for file {item} timed out"
    PROGRESS_LIMIT = "Additional collector progress omitted after {count} events"

    def format(self, *, item: int = 0, size: int = 0, count: int = 0) -> tuple[str, str]:
        # Collector-controlled strings never enter progress messages.
        if any(type(value) is not int for value in (item, size, count)):
            raise TypeError("Progress details must be integers")
        warning = self.name.startswith("SKIP_") or self in {
            self.TELEGRAM_RETRY, self.TELEGRAM_TIMEOUT,
            self.RATE_LIMITED, self.MIRROR_RETRY, self.MIRROR_TIMEOUT, self.PROGRESS_LIMIT,
        }
        return ("WARN" if warning else "INFO"), self.value.format(item=item, size=size, count=count)


_COUNT = (
    r"(?:page|cards|pages|indexed|targets|artifacts|raw_observations|records|observations|"
    r"items|downloaded|filtered|oversized|skipped|matches|accepted|rejected|new_rows|"
    r"dupes|p1_candidates|errors|published)=[0-9]+"
)
_SAFE_EXCERPT = re.compile(
    rf"[ \t]*(?:(?:(?:REST source|scripted|secretline|Telegram) )?{_COUNT}(?: {_COUNT})*|"
    r"Found candidate message [0-9]+ \([0-9]+ bytes\)|"
    r"parsed [0-9]+ observations|Skipped due to fetch failure|Run interrupted before completion|"
    r"Cancelled by operator|"
    r"Fetch failed: (?:operation timed out|upstream HTTP [1-5][0-9]{2}|network request failed|"
    r"collector configuration or response was invalid|collector session unavailable|"
    r"collector runtime unavailable|an approved script version with a matching digest is required|unexpected error)|"
    r"output failed \([0-9]+ errors\): (?:operation timed out|upstream HTTP [1-5][0-9]{2}|"
    r"network request failed|output destination unavailable|unexpected error)|"
    r"\[redacted\])[ \t]*"
)


def redact_stage_excerpt(excerpt: str) -> str:
    """Keep known summaries, including line breaks, and discard unknown text from legacy and plugin output."""
    return "\n".join(line if not line.strip() or _SAFE_EXCERPT.fullmatch(line) else "[redacted]"
                     for line in excerpt.split("\n"))
