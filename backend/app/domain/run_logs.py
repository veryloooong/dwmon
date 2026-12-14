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
    SKIP_EXTRACT_FAILED = "Skipped message {item}: archive extraction failed"
    ARCHIVE_RETAINED = "Retained encrypted archive for message {item}"
    SKIP_ARCHIVE_RETENTION = "Archive for message {item} exceeds the retention size limit"
    SKIP_ARCHIVE_STORAGE = "Could not store failed archive for message {item}"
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
    TIME_BUDGET_REACHED = "Reached max_run_minutes ({count} min); stopping fetch to ingest collected findings"

    def format(self, *, item: int = 0, size: int = 0, count: int = 0) -> tuple[str, str]:
        # Collector-controlled strings never enter progress messages.
        if any(type(value) is not int for value in (item, size, count)):
            raise TypeError("Progress details must be integers")
        warning = self.name.startswith("SKIP_") or self in {
            self.TELEGRAM_RETRY, self.TELEGRAM_TIMEOUT,
            self.RATE_LIMITED, self.MIRROR_RETRY, self.MIRROR_TIMEOUT, self.PROGRESS_LIMIT,
        }
        return ("WARN" if warning else "INFO"), self.value.format(item=item, size=size, count=count)
