"""Scrape and synchronize distributions configured in config.toml."""

import concurrent.futures
import contextlib
import hashlib
import os
import re
import shutil
import socket
import sys
import tempfile
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from enum import StrEnum
from html import unescape as _html_unescape
from pathlib import Path
from typing import NamedTuple
from urllib.parse import unquote, urlparse

from rich.markup import escape as _esc

from visync.finder import (
    find_installed_isos,
    find_ventoy_drives,
    get_iso_volume_id,
    identify_distro,
    load_config,
    remove_iso_metadata,
    visync_watchdog,
    write_iso_metadata,
)
from visync.net import install_safe_opener, require_https

install_safe_opener()
from visync.output import (
    console,
    error,
    info,
    make_download_progress,
    removed,
    spin_start,
    spin_stop,
    spin_update,
    success,
    warn,
)
from visync.verify import (
    compare_versions,
    extract_arch_from_filename,
    extract_build_version,
    extract_version_from_filename,
    parse_elementary_checksum,
    parse_version,
)

DEBUG = os.environ.get("VISYNC_DEBUG", "0") == "1"


def _debug(msg: str) -> None:
    """Print a debug message when VISYNC_DEBUG=1."""
    if DEBUG:
        print(f"  [debug] {msg}", file=sys.stderr)


MIRROR_CONNECT_TIMEOUT = 5
MIRROR_HTTP_TIMEOUT = 10
SCRAPE_DEADLINE = 120
DEFAULT_STAGING_DIR = Path.home() / ".cache" / "visync" / "staging"


class SyncStatus(StrEnum):
    """Outcome of checking one distro against its upstream mirror.

    UNREACHABLE is deliberately distinct from CURRENT: "the mirror is down or
    its page shape changed" must never be reported as "nothing to do", or a
    broken scraper silently stops updating forever.
    """

    CURRENT = "current"
    STALE = "stale"
    UNREACHABLE = "unreachable"


class DistroCheck(NamedTuple):
    """Result of scraping and version-comparing one configured distro."""

    entry_id: str
    clean_name: str
    latest_filename: str
    status: SyncStatus
    download_url: str | None
    reason: str = ""


def _unreachable(entry_id: str, clean_name: str, reason: str) -> DistroCheck:
    """Build an UNREACHABLE result carrying an actionable reason."""
    return DistroCheck(
        entry_id,
        clean_name,
        "",
        SyncStatus.UNREACHABLE,
        None,
        reason.strip() or "could not resolve an ISO from the mirror",
    )


def ping_mirror(url: str) -> bool:
    """Pre-flight TCP connectivity check. Returns True if host is reachable."""
    _debug(f"Pinging {url}")
    try:
        parsed = urlparse(url)
        host = parsed.hostname
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        with socket.create_connection((host, port), timeout=MIRROR_CONNECT_TIMEOUT):
            _debug(f"Ping OK: {host}:{port}")
            return True
    except (TimeoutError, OSError) as e:
        _debug(f"Ping failed: {e}")
        return False


def fetch_html(url: str) -> str:
    """Download HTML source from a mirror index page."""
    require_https(url, "mirror index")
    _debug(f"Fetching {url}")
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(  # require_https above is the allowlist
            req, timeout=MIRROR_HTTP_TIMEOUT
        ) as response:
            html = response.read().decode("utf-8", errors="ignore")
            # Detect bot-protected pages (e.g. Anubis proof-of-work)
            if "Anubis" in html[:1000]:
                warn(
                    "Mirror protected by bot challenge (Anubis). Cannot scrape automatically."
                )
                warn("Visit the URL in a browser, complete the challenge, then re-run.")
                return ""
            return html
    except urllib.error.URLError as e:
        err_str = str(e).lower()
        if "ssl" in err_str or "certificate" in err_str or "cert" in err_str:
            error(f"SSL certificate verification failed for {url}")
            info(f"Details: {e}")
            return ""
        error(f"Network error: {url}: {e}")
        return ""
    except Exception as e:
        error(f"Network error: {url}: {e}")
        return ""


def _safe_filename(name: str) -> str:
    """Normalize an API-provided filename to a bare, traversal-safe segment."""
    name = name.split("?", 1)[0].split("#", 1)[0]
    name = name.replace("\\", "/").rsplit("/", 1)[-1].strip()
    if name in ("", ".", ".."):
        return ""
    return name


def _safe_version_segment(version: str) -> str:
    """Keep a scraped version directory usable as exactly one URL segment.

    Release-directory scrapers interpolate the matched version straight into a
    URL. A listing that yielded "26.04/../../pool" would send the request
    somewhere the operator never asked for, so only a plain single path segment
    is accepted; anything with a separator or a dot-prefixed name is dropped.
    """
    version = version.strip().strip("/")
    if not version or version.startswith("."):
        return ""
    if "/" in version or "\\" in version or "?" in version or "#" in version:
        return ""
    return version


NIXOS_RELEASES_S3 = "https://nix-releases.s3.amazonaws.com/"
# nixos/<YY.MM>/ are numbered stable releases. Suffixes mark non-stable or
# non-default trees: -small is the minimal installer, -aarch64 the ARM build.
# "unstable" is not a YY.MM channel and is deliberately excluded by this pattern.
_NIXOS_CHANNEL_RE = re.compile(r"nixos/(\d{2}\.\d{2})/")

# Plausibility ceiling for a NixOS channel year. NixOS releases twice a year and
# 26.05 was newest when this was written, so anything past year 49 is a parsing
# artefact or a hostile listing rather than a real channel. Guards against
# pointing a download at an attacker-chosen path.
_NIXOS_CHANNEL_MAX_YEAR = 49


def _nixos_stable_channel(settings: dict) -> tuple[str, str]:
    """Resolve the current stable NixOS release, e.g. ``("26.05", "26.05")``.

    NixOS publishes no ``nixos-stable`` alias (404), so the current stable is
    derived from the release bucket: the highest ``nixos/<YY.MM>/`` prefix,
    excluding ``-small`` and ``-aarch64`` trees. An in-progress next release has
    no YY.MM channel directory yet, so the newest one is always the current
    stable — this tracks 26.11, 27.05 and later without a config edit.

    Returns ``(channel, reason)``; *reason* is non-empty on failure.
    """
    listing_url = str(settings.get("releases_index_url") or NIXOS_RELEASES_S3)
    prefix = str(settings.get("releases_index_prefix") or "nixos/")
    if not prefix.endswith("/"):
        prefix += "/"

    listing = fetch_html(f"{listing_url}?delimiter=/&prefix={prefix}")
    if not listing:
        return "", f"could not fetch NixOS release listing {listing_url}"

    channels = {m.group(1) for m in _NIXOS_CHANNEL_RE.finditer(listing)}
    if not channels:
        return "", f"no nixos/<YY.MM>/ channels found in the {listing_url} listing"

    def _key(channel: str) -> tuple[int, int]:
        major, _, minor = channel.partition(".")
        return int(major), int(minor)

    newest = max(channels, key=_key)
    if _key(newest)[0] > _NIXOS_CHANNEL_MAX_YEAR:
        return "", (
            f"NixOS listing contains an implausible channel ({newest}); "
            "refusing to guess"
        )

    # Prefer an explicit channel pin when it is still a real channel, so a
    # deliberate config choice is respected until upstream supersedes it.
    pinned = str(settings.get("channel") or "")
    if pinned and pinned in channels:
        return pinned, ""

    return max(channels, key=_key), ""


ELEMENTARY_HOME = "https://elementary.io/"
ELEMENTARY_DOWNLOAD_HOST = "dl.elementaryos.org"
# The selected image is the stable amd64 build: elementaryos-<release>-stable-amd64.<build>.iso.
# The homepage also links an arm64 image and a magnet URI that carries the same
# temporary token, so the architecture and filename are part of the match.
_ELEMENTARY_AMD64_ISO_RE = re.compile(
    r"^elementaryos-\d+(?:\.\d+)*-stable-amd64\.\d{8}\.iso$", re.IGNORECASE
)


def _html_attr(tag: str, name: str) -> str:
    """Read one HTML attribute, accepting either quote style."""
    match = re.search(
        rf"""\b{re.escape(name)}\s*=\s*(["'])(.*?)\1""",
        tag,
        re.IGNORECASE | re.DOTALL,
    )
    return match.group(2) if match else ""


def _is_elementary_amd64_url(url: str) -> bool:
    """True only for an HTTPS stable-amd64 ISO on dl.elementaryos.org.

    The hostname is compared exactly, not by suffix: a lookalike such as
    ``dl.elementaryos.org.example.com`` must be refused. Credentials and
    non-standard ports are refused too, and the filename must match the
    upstream elementary OS naming scheme.
    """
    try:
        parsed = urlparse(url)
        port = parsed.port
    except ValueError:
        return False
    if parsed.scheme.lower() != "https":
        return False
    if (parsed.hostname or "").lower() != ELEMENTARY_DOWNLOAD_HOST:
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    if port not in (None, 443):
        return False
    filename = _safe_filename(unquote(parsed.path))
    return bool(_ELEMENTARY_AMD64_ISO_RE.fullmatch(filename))


def _extract_elementary_amd64_url(page: str) -> str:
    """Find the stable amd64 download href in elementary's homepage HTML.

    The download button is an ``<a>`` with ``download-link`` and ``x86``
    classes, but the magnet button carries those classes too. Only an href that
    itself validates as an HTTPS amd64 ISO URL is accepted, so the magnet link
    and the arm64 button are skipped. The href is returned verbatim: its
    base64-looking token is part of the temporary download URL and must never
    be reconstructed or cached.
    """
    hrefs: list[str] = []
    for tag in re.findall(r"<a\b[^>]*>", page, flags=re.IGNORECASE):
        classes = set(_html_attr(tag, "class").split())
        href = _html_unescape(_html_attr(tag, "href").strip())
        if href and {"download-link", "x86"}.issubset(classes):
            hrefs.append(href)

    # Fallback for a markup change that drops the button classes: consider
    # every href and let the URL validator pick the stable amd64 image.
    for _quote, href in re.findall(
        r"""\bhref\s*=\s*(["'])(.*?)\1""", page, re.IGNORECASE
    ):
        hrefs.append(_html_unescape(href.strip()))

    for href in hrefs:
        if _is_elementary_amd64_url(href):
            return href
    return ""


def _probe_elementary_download(url: str) -> tuple[bool, str]:
    """HEAD-probe a resolved elementary link so an expired token is caught early.

    urllib follows the 307 to the storage backend, so a valid token ends at a
    2xx response. A failure is reported rather than raised; the caller refreshes
    the homepage once and tries the newly resolved link.
    """
    try:
        require_https(url, "ISO download")
        request = urllib.request.Request(
            url, method="HEAD", headers={"User-Agent": "Mozilla/5.0"}
        )
        with urllib.request.urlopen(  # require_https above is the allowlist
            request, timeout=MIRROR_HTTP_TIMEOUT
        ) as response:
            status = getattr(response, "status", 200)
            if 200 <= status < 400:
                return True, ""
            return False, f"HEAD probe returned HTTP {status}"
    except urllib.error.HTTPError as e:
        return False, f"HEAD probe returned HTTP {e.code}"
    except Exception as e:
        return False, f"HEAD probe failed: {e}"


def _resolve_elementary_download(settings: dict) -> tuple[str, str, str]:
    """Resolve a fresh stable amd64 URL, refreshing once if it has expired.

    Returns ``(filename, url, reason)``; *reason* is non-empty on failure. The
    homepage is fetched on every call, so no token is ever cached, generated, or
    hardcoded. If the extracted link fails its HEAD probe (an expired token, a
    stale page, or a transient probe failure), the homepage is fetched once more
    and the fresh link is tried. The URL is returned exactly as published.
    """
    base_url = str(settings.get("base_url") or ELEMENTARY_HOME)
    reason = ""
    for _attempt in range(2):
        page = fetch_html(base_url)
        if not page:
            reason = f"could not fetch {base_url}"
            continue
        url = _extract_elementary_amd64_url(page)
        if not url:
            reason = f"no stable amd64 download link found on {base_url}"
            continue
        if not _is_elementary_amd64_url(url):
            reason = f"refusing untrusted elementary download URL {url!r}"
            continue
        ok, probe_reason = _probe_elementary_download(url)
        if ok:
            filename = _safe_filename(unquote(urlparse(url).path))
            return filename, url, ""
        reason = probe_reason
        _debug(f"elementary download link rejected, refreshing: {probe_reason}")
    return "", "", reason or "could not resolve an elementary download link"


def _elementary_checksum_for(settings: dict, filename: str) -> str:
    """Return the SHA-256 the installation guide publishes for *filename*.

    An empty string means the guide could not be read or the digest was absent
    or ambiguous. Callers keep the download and let the normal unverified-file
    policy handle it; HTTPS alone is never treated as integrity verification.
    """
    checksum_url = str(settings.get("checksum_url") or "")
    if not checksum_url:
        return ""
    page = fetch_html(checksum_url)
    if not page:
        _debug(f"elementary checksum page unavailable: {checksum_url}")
        return ""
    return parse_elementary_checksum(page, filename, "sha256") or ""


def process_scraping_strategy(name: str, settings: dict) -> tuple[str, str]:
    """Resolve specific folder parsing pipelines based on the configured strategy.

    On failure returns ``("", "")`` and records an actionable, one-line reason in
    ``settings["resolve_error"]``. Callers surface that reason to the user instead
    of a generic "unable to reach mirror", so an upstream page-shape change is
    distinguishable from a transient network fault.
    """
    strategy = settings.get("strategy")
    base_url = str(settings.get("base_url") or "")
    iso_regex = str(settings.get("iso_regex") or "")
    version_regex = str(settings.get("version_regex") or "")
    settings["resolve_error"] = ""

    def fail(reason: str) -> tuple[str, str]:
        settings["resolve_error"] = reason
        return "", ""

    # Pre-flight connectivity check — skip dead mirrors instantly
    if base_url and not ping_mirror(base_url):
        warn(f"Mirror unreachable (ping failed): {base_url}")
        return fail(f"no route to mirror {base_url}")

    # Strategy A: Direct Index File Tracking (e.g. Arch Linux, Kali, Tumbleweed)
    if strategy == "direct_match":
        if not base_url or not iso_regex:
            warn(f"{name} — direct_match requires base_url and iso_regex")
            return fail("config incomplete: needs base_url + iso_regex")
        html = fetch_html(base_url)
        if not html:
            return fail(f"could not fetch index page {base_url}")
        # Default is first-match-wins (unchanged for Arch/Kali). With
        # newest_match the lexicographically greatest filename wins: fixed-width
        # date stamps in filenames (e.g. SnapshotYYYYMMDD) make lexicographic
        # order equal numeric order, so several snapshots on one page resolve
        # deterministically to the newest instead of upstream listing order.
        if settings.get("newest_match"):
            filenames = [m.group(1) for m in re.finditer(iso_regex, html)]
            if not filenames:
                return fail(f"iso_regex matched nothing on {base_url}")
            filename = _safe_filename(max(filenames))
        else:
            match = re.search(iso_regex, html)
            filename = _safe_filename(match.group(1)) if match else ""
        if not filename:
            return fail(f"index page {base_url} matched an unsafe filename")
        return filename, f"{base_url.rstrip('/')}/{filename}"

    # Strategy B: Two-Tier Version Directory Traversal for Fedora
    if strategy == "fedora_nested":
        if not base_url or not iso_regex or not version_regex:
            warn(f"{name} — fedora_nested requires base_url, iso_regex, version_regex")
            return fail("config incomplete: needs base_url + iso_regex + version_regex")
        root_html = fetch_html(base_url)
        if not root_html:
            return fail(f"could not fetch releases index {base_url}")
        versions = [
            v
            for v in (
                _safe_version_segment(v) for v in re.findall(version_regex, root_html)
            )
            if v
        ]
        if not versions:
            return fail(f"no version directories matched at {base_url}")

        # Optional release-family filter, applied before sorting so we pick the
        # newest *matching* release rather than the newest overall.
        filter_regex = str(settings.get("version_filter") or "")
        if filter_regex:
            versions = [v for v in versions if re.fullmatch(filter_regex, v)]
            if not versions:
                return fail(
                    f"no version directories matched version_filter "
                    f"{filter_regex!r} at {base_url}"
                )

        versions.sort(key=lambda x: parse_version(x) or ())
        latest_version = versions[-1].rstrip("/")

        variant_path = str(settings.get("variant_path") or "Workstation/x86_64/iso")
        # Construct the ISO directory URL. If variant_path doesn't end with a slash,
        # add one to ensure proper path joining.
        iso_dir_url = f"{base_url}{latest_version}/{variant_path.rstrip('/')}/"
        iso_html = fetch_html(iso_dir_url)
        if not iso_html:
            return fail(f"could not fetch ISO directory {iso_dir_url}")

        match = re.search(iso_regex, iso_html)
        if match:
            filename = _safe_filename(match.group(1))
            if not filename:
                warn(f"{name} — index page matched an unsafe filename")
                return fail(f"{iso_dir_url} matched an unsafe filename")
            return filename, f"{iso_dir_url}{filename}"
        return fail(f"iso_regex matched nothing in {iso_dir_url}")

    # Strategy C: Directory Sub-paths for Ubuntu Ecosystem Releases
    if strategy == "ubuntu_nested":
        if not base_url or not iso_regex or not version_regex:
            warn(f"{name} — ubuntu_nested requires base_url, iso_regex, version_regex")
            return fail("config incomplete: needs base_url + iso_regex + version_regex")
        root_html = fetch_html(base_url)
        if not root_html:
            return fail(f"could not fetch releases index {base_url}")
        versions = [
            v
            for v in (
                _safe_version_segment(v) for v in re.findall(version_regex, root_html)
            )
            if v
        ]
        if not versions:
            return fail(f"no version directories matched at {base_url}")

        # Optional release-family filter, applied before sorting so we pick the
        # newest *matching* release rather than the newest overall.
        filter_regex = str(settings.get("version_filter") or "")
        if filter_regex:
            versions = [v for v in versions if re.fullmatch(filter_regex, v)]
            if not versions:
                return fail(
                    f"no version directories matched version_filter "
                    f"{filter_regex!r} at {base_url}"
                )

        versions.sort(key=lambda x: parse_version(x) or ())
        latest_version = versions[-1].rstrip("/")

        iso_dir_url = f"{base_url}{latest_version}/"
        iso_html = fetch_html(iso_dir_url)
        if not iso_html:
            return fail(f"could not fetch release directory {iso_dir_url}")

        # Optional newest-artifact selection, off by default. Zorin keeps every
        # artifact of the major release in one directory — the base image,
        # -rN maintenance rebuilds, point releases, betas, sibling editions —
        # and a directory listing's order is not version order, so resolving
        # first-match there would depend on how upstream happens to sort.
        # Selection is the greatest (parsed version, filename) pair: version
        # aware, and deterministic under a shuffled listing. Other providers
        # (Ubuntu, Mint, CachyOS, Parrot) do not set newest_match and keep
        # first-match behavior unchanged.
        if settings.get("newest_match"):
            candidates = [
                f
                for f in (
                    _safe_filename(m.group(1)) for m in re.finditer(iso_regex, iso_html)
                )
                if f
            ]
            if not candidates:
                return fail(
                    f"iso_regex matched nothing in {iso_dir_url} (upstream layout?)"
                )
            filename = max(
                candidates,
                key=lambda f: (
                    parse_version(extract_version_from_filename(f)) or (),
                    f,
                ),
            )
            return filename, f"{iso_dir_url}{filename}"

        match = re.search(iso_regex, iso_html)
        if match:
            filename = _safe_filename(match.group(1))
            if not filename:
                warn(f"{name} — release page matched an unsafe filename")
                return fail(f"{iso_dir_url} matched an unsafe filename")
            return filename, f"{iso_dir_url}{filename}"
        return fail(f"iso_regex matched nothing in {iso_dir_url} (upstream layout?)")

    # Strategy D: NixOS channel page — parse version, construct ISO URL
    if strategy == "nixos_channel":
        # NixOS publishes no nixos-stable alias, so derive the current stable
        # channel from the release bucket before touching the channel page.
        channel, channel_err = _nixos_stable_channel(settings)
        if channel_err:
            return fail(channel_err)
        channel_url = f"{base_url.rstrip('/')}-{channel}" if base_url else ""
        if not channel_url:
            return fail("config incomplete: needs base_url")
        html = fetch_html(channel_url)
        if not html:
            return fail(f"could not fetch channel page {channel_url}")

        # The channel page contains text like "nixos-26.05 release nixos-26.05.1947.a0374025a863"
        version_match = re.search(
            r"nixos-[\d\.]+\s+release\s+(nixos-[\d\.]+\.[a-f0-9]+)", html
        )
        if not version_match:
            warn(f"{name} — could not parse NixOS version from channel page")
            return fail(f"could not parse release id from channel page {channel_url}")

        full_version = version_match.group(1)  # e.g. "nixos-26.05.1947.a0374025a863"
        # Strip the "nixos-" prefix for constructing URLs
        version_id = full_version.replace(
            "nixos-", "", 1
        )  # e.g. "26.05.1947.a0374025a863"
        # Extract the short version (e.g. "26.05") from the full version
        short_version_match = re.search(r"nixos-([\d]+\.[\d]+)", full_version)
        if not short_version_match:
            return fail(f"could not parse short version from {full_version!r}")
        short_version = short_version_match.group(1)  # e.g. "26.05"
        if short_version != channel:
            return fail(
                f"channel {channel} resolved to release {short_version} — "
                "mismatch, refusing to guess"
            )

        variant = settings.get("variant", "minimal")  # "minimal" or "graphical"
        iso_filename = f"nixos-{variant}-{version_id}-x86_64-linux.iso"
        releases_base = str(
            settings.get("releases_base_url") or "https://releases.nixos.org"
        )
        iso_url = f"{releases_base.rstrip('/')}/nixos/{short_version}/{full_version}/{iso_filename}"

        # Parse SHA-256 checksum from the channel page HTML table.
        # The page has rows: <td><a href='...'>FILENAME</a></td><td>SIZE</td><td><tt>HASH</tt></td>
        checksum_match = re.search(
            r"href=['\"][^'\"]*"
            + re.escape(iso_filename)
            + r"['\"]>"
            + re.escape(iso_filename)
            + r"</a></td><td[^>]*>\d+</td><td><tt>([a-f0-9]{64})</tt>",
            html,
        )
        if checksum_match:
            settings["resolved_checksum"] = checksum_match.group(1)
            settings["resolved_checksum_source"] = channel_url

        # Verify the URL is reachable
        try:
            require_https(iso_url, "ISO download")
            req = urllib.request.Request(
                iso_url, method="HEAD", headers={"User-Agent": "Mozilla/5.0"}
            )
            with urllib.request.urlopen(  # require_https above is the allowlist
                req, timeout=MIRROR_HTTP_TIMEOUT
            ) as resp:
                if resp.status == 200:
                    return iso_filename, iso_url
            return fail(f"HEAD probe returned HTTP {resp.status} for {iso_url}")
        except ValueError as e:
            return fail(str(e))
        except Exception as e:
            return fail(f"HEAD probe failed for {iso_url}: {e}")

    # Strategy: elementary OS homepage link + installation-guide checksum
    if strategy == "elementary_page":
        if not base_url:
            warn(f"{name} — elementary_page requires base_url")
            return fail("config incomplete: needs base_url")
        filename, url, reason = _resolve_elementary_download(settings)
        if not filename:
            warn(f"{name} — {reason}")
            return fail(reason)
        # A previous resolution in this process may have stashed a digest. Drop
        # it before reading the guide so an unavailable checksum cannot silently
        # reuse an older image's digest.
        settings.pop("resolved_checksum", None)
        settings.pop("resolved_checksum_source", None)
        checksum = _elementary_checksum_for(settings, filename)
        if checksum:
            settings["resolved_checksum"] = checksum
            settings["resolved_checksum_source"] = "elementary installation guide"
        return filename, url

    # Strategy G: GitHub releases API as a version pointer (e.g. Omarchy). The
    # download host has no index page, so read the latest stable tag and build
    # the ISO name from iso_template. /releases/latest skips prereleases.
    if strategy == "github_release":
        import json as _json

        api_url = str(settings.get("api_url") or "")
        template = str(settings.get("iso_template") or "")
        if not base_url or not api_url or "{version}" not in template:
            warn(f"{name} — github_release requires base_url, api_url, iso_template")
            return fail("config incomplete: needs base_url + api_url + iso_template")
        body = fetch_html(api_url)
        if not body:
            return fail(f"could not fetch {api_url}")
        try:
            data = _json.loads(body)
        except _json.JSONDecodeError:
            return fail(f"{api_url} did not return JSON")
        tag = data.get("tag_name", "") if isinstance(data, dict) else ""
        version = tag[1:] if isinstance(tag, str) and tag[:1] == "v" else tag
        if not isinstance(version, str) or not re.fullmatch(
            r"[0-9]+(\.[0-9]+)*", version
        ):
            return fail(f"{api_url} returned no usable stable release tag")
        filename = _safe_filename(template.replace("{version}", version))
        if not filename:
            return fail(f"{api_url} produced an unsafe filename")
        return filename, f"{base_url.rstrip('/')}/{filename}"

    if strategy == "content_disposition":
        requirements = ["base_url", "iso_regex"]
        if not base_url or not iso_regex:
            warn(f"{name} — {strategy} requires {requirements}")
            return fail(f"config incomplete: needs {requirements}")

        # Get the filename without downloading the ISO.
        try:
            require_https(base_url, "mirror base URL")
            req = urllib.request.Request(
                base_url, method="HEAD", headers={"User-Agent": "Mozilla/5.0"}
            )
            with urllib.request.urlopen(req, timeout=MIRROR_HTTP_TIMEOUT) as resp:
                if resp.status != 200:
                    return fail(
                        f"HEAD probe returned HTTP {resp.status} for {base_url}"
                    )

                content_disposition = resp.headers.get("Content-Disposition", "")
                match = re.search(r'filename="?([^";]+)"?', content_disposition)

                if not match:
                    return fail("Content-Disposition has no filename")

                raw_filename = match.group(1).strip()

                if "/" in raw_filename or "\\" in raw_filename:
                    return fail("Content-Disposition contains an unsafe filename")

                filename = _safe_filename(raw_filename)

                if not filename or not re.fullmatch(iso_regex, filename):
                    return fail("Content-Disposition filename does not match iso_regex")

            download_url = f"{base_url.rstrip('/')}/{filename}"
            return filename, download_url

        except ValueError as e:
            return fail(str(e))
        except Exception as e:
            return fail(f"HEAD probe failed for {base_url}: {e}")

    # Strategy E: Pop!_OS JSON API — fetch latest build info
    elif strategy == "popos_api":
        import json as _json

        api_url = settings.get("api_url", "https://api.pop-os.org/builds")
        variant = settings.get("variant", "generic")
        release = settings.get("release", "24.04")

        url = f"{api_url}/{release}/{variant}"
        html = fetch_html(url)
        if not html:
            return fail(f"could not fetch {url}")

        try:
            data = _json.loads(html)
        except _json.JSONDecodeError:
            warn(f"{name} — could not parse Pop!_OS API response")
            return fail(f"{url} did not return JSON")

        iso_url = data.get("url", "") if isinstance(data, dict) else ""
        if not iso_url:
            return fail(f"{url} returned no ISO url")
        iso_filename = _safe_filename(iso_url.rsplit("/", 1)[-1])
        if not iso_filename:
            warn(f"{name} — API returned unsafe filename")
            return fail(f"{url} returned an unusable filename")
        # Pop!_OS publishes the digest as "sha_sum"; older docs said "sha256".
        checksum = ""
        if isinstance(data, dict):
            for key in ("sha256", "sha_sum"):
                value = data.get(key, "")
                if isinstance(value, str) and re.fullmatch(r"[a-fA-F0-9]{64}", value):
                    checksum = value.lower()
                    break
        if checksum:
            settings["resolved_checksum"] = checksum
            settings["resolved_checksum_source"] = url
        return iso_filename, iso_url

    # Strategy F: Tails JSON API — fetch latest version from releases.json
    elif strategy == "tails_api":
        import json as _json

        api_url = settings.get(
            "api_url", "https://tails.net/install/v2/Tails/amd64/stable/latest.json"
        )
        file_type = settings.get("file_type", "img")  # "iso" or "img"

        html = fetch_html(api_url)
        if not html:
            return fail(f"could not fetch {api_url}")

        try:
            data = _json.loads(html)
            installations = data.get("installations", [])
        except (_json.JSONDecodeError, AttributeError):
            warn(f"{name} — could not parse Tails API response")
            return fail(f"{api_url} did not return the expected JSON")
        if not installations:
            return fail(f"{api_url} listed no installations")

        latest = installations[0]
        for installation in installations:
            if installation.get("version", "") > latest.get("version", ""):
                latest = installation

        for path in latest.get("installation-paths", []):
            if path.get("type") != file_type:
                continue
            for target in path.get("target-files", []):
                url = target.get("url", "")
                if not url:
                    continue
                iso_filename = _safe_filename(url.rsplit("/", 1)[-1])
                if not iso_filename:
                    warn(f"{name} — API returned unsafe filename")
                    return fail(f"{api_url} returned an unusable filename")
                checksum = target.get("sha256", "")
                if isinstance(checksum, str) and re.fullmatch(
                    r"[a-fA-F0-9]{64}", checksum
                ):
                    settings["resolved_checksum"] = checksum.lower()
                    settings["resolved_checksum_source"] = api_url
                return iso_filename, url
        return fail(f"{api_url} has no {file_type} artifact for the latest release")

    return fail(f"unknown or unhandled strategy {strategy!r}")


MIN_CHUNK_SIZE = 4 * 1024 * 1024  # 4 MiB minimum per chunk
MAX_DOWNLOAD_THREADS = 16


def _download_threads() -> int:
    """Thread count from VISYNC_DOWNLOAD_THREADS; invalid values fall back to 4."""
    raw = os.environ.get("VISYNC_DOWNLOAD_THREADS", "4")
    try:
        n = int(raw)
    except ValueError:
        _debug(f"Invalid VISYNC_DOWNLOAD_THREADS={raw!r}, using 4")
        return 4
    return max(1, min(n, MAX_DOWNLOAD_THREADS))


def _seek_write(fd: int, data: bytes, offset: int) -> int:
    """Write *data* at *offset* via a positioned descriptor.

    The fallback for platforms without os.pwrite, where each thread owns a
    descriptor and must move its own cursor before writing.
    """
    os.lseek(fd, offset, os.SEEK_SET)
    return os.write(fd, data)


def _download_chunked(
    url: str,
    part_path: Path,
    total: int,
    num_threads: int,
    filename: str,
) -> bool:
    """Download a file using HTTP Range requests in parallel threads.

    Writes directly to part_path at the correct offsets, using os.pwrite where
    available and per-thread lseek/write on platforms that lack it (Windows).
    Returns True on success, False on failure.
    """
    import threading

    require_https(url, "ISO download")

    pwrite_available = callable(getattr(os, "pwrite", None))

    chunk_size = max(MIN_CHUNK_SIZE, total // num_threads)
    # Build (start, end) ranges
    ranges: list[tuple[int, int]] = []
    start = 0
    while start < total:
        end = min(start + chunk_size - 1, total - 1)
        ranges.append((start, end))
        start = end + 1

    actual_threads = len(ranges)
    _debug(
        f"Chunked download: {total} bytes in {actual_threads} chunks of ~{chunk_size} bytes"
    )

    # Pre-allocate the file. O_BINARY is required on Windows — without it the
    # CRT opens in text mode and os.write() inflates every 0x0A into 0x0D 0x0A,
    # silently corrupting ISO bytes. It is a no-op constant on POSIX.
    _BINARY = getattr(os, "O_BINARY", 0)
    fd = os.open(str(part_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | _BINARY)
    try:
        os.ftruncate(fd, total)
    except OSError:
        os.close(fd)
        return False

    downloaded = [0] * actual_threads
    lock = threading.Lock()
    errors: list[str] = []

    def _download_chunk(idx: int, chunk_start: int, chunk_end: int) -> None:
        nonlocal downloaded
        range_header = f"bytes={chunk_start}-{chunk_end}"

        # Bind the write strategy once per chunk thread instead of branching on
        # pwrite_available at every write. os.pwrite writes at an offset without
        # moving the shared file cursor, which is what makes parallel chunk
        # writes safe; platforms without it get a private descriptor plus an
        # explicit seek. Binding it here also removes the `thread_fd is None`
        # assertion that used to guard the second branch: an assert cannot do
        # that job under `python -O`, where it is stripped and the fallback
        # would call os.lseek(None, ...).
        thread_fd: int | None = None
        if pwrite_available:
            write_at: Callable[[bytes, int], int] = lambda data, off: os.pwrite(
                fd, data, off
            )
        else:
            thread_fd = os.open(str(part_path), os.O_WRONLY | _BINARY)
            write_at = lambda data, off, _f=thread_fd: _seek_write(_f, data, off)
        try:
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "Mozilla/5.0", "Range": range_header},
            )
            with urllib.request.urlopen(  # require_https above is the allowlist
                req, timeout=60
            ) as resp:
                status = getattr(resp, "status", 206)
                if status != 206:
                    with lock:
                        errors.append(
                            f"Chunk {idx}: server ignored Range request "
                            f"(HTTP {status}, expected 206)"
                        )
                    return
                # A 206 alone does not prove the body is the range we asked for.
                # Without this, a server answering every Range with the same
                # 206 slice would assemble a full-size file out of duplicated
                # chunks and pass every byte-count check. Where a checksum
                # exists that catches it; where none is configured it would be
                # silent corruption.
                content_range = resp.headers.get("Content-Range", "")
                served = re.fullmatch(
                    r"bytes (\d+)-(\d+)/(?:(\d+)|\*)", content_range.strip()
                )
                if (
                    not served
                    or int(served.group(1)) != chunk_start
                    or int(served.group(2)) != chunk_end
                ):
                    with lock:
                        errors.append(
                            f"Chunk {idx}: Content-Range {content_range!r} does not "
                            f"match the requested bytes {chunk_start}-{chunk_end}"
                        )
                    return
                offset = chunk_start
                while True:
                    try:
                        data = resp.read(128000)
                    except TimeoutError:
                        with lock:
                            errors.append(f"Chunk {idx} stalled")
                        return
                    if not data:
                        break
                    room = chunk_end - offset + 1
                    if len(data) > room:
                        with lock:
                            errors.append(
                                f"Chunk {idx}: response exceeds requested range "
                                f"by {len(data) - room} bytes"
                            )
                        return
                    written = write_at(data, offset)
                    offset += written
                    with lock:
                        downloaded[idx] = offset - chunk_start
                    if written < len(data):
                        with lock:
                            errors.append(
                                f"Chunk {idx}: short write ({written} of {len(data)})"
                            )
                        return
        except Exception as e:
            with lock:
                errors.append(f"Chunk {idx}: {e}")
        finally:
            if thread_fd is not None:
                os.close(thread_fd)

    try:
        with make_download_progress() as progress:
            task = progress.add_task(
                "download", filename=_esc(filename), total=total or None
            )
            with concurrent.futures.ThreadPoolExecutor(
                max_workers=actual_threads
            ) as pool:
                futures = [
                    pool.submit(_download_chunk, i, s, e)
                    for i, (s, e) in enumerate(ranges)
                ]
                while not all(f.done() for f in futures):
                    time.sleep(0.25)
                    with lock:
                        total_done = sum(downloaded)
                    progress.update(task, completed=total_done)
                concurrent.futures.wait(futures)

        expected_sizes = [e - s + 1 for s, e in ranges]
        with lock:
            short = [
                f"Chunk {i}: got {downloaded[i]} of {expected_sizes[i]} bytes"
                for i in range(actual_threads)
                if downloaded[i] != expected_sizes[i]
            ]
        if short:
            errors.extend(short)

        if errors:
            error(f"Chunked download failed: {'; '.join(errors[:3])}")
            return False

        return True
    finally:
        os.close(fd)


def _download_single_stream(
    url: str,
    part_path: Path,
    total: int,
    filename: str,
) -> bool:
    """Download a file in a single stream with progress reporting."""
    require_https(url, "ISO download")
    CHUNK_SIZE = 128000
    READ_TIMEOUT = 30

    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(  # require_https above is the allowlist
            req, timeout=30
        ) as resp:
            downloaded = 0
            with make_download_progress() as progress:
                task = progress.add_task(
                    "download",
                    filename=_esc(filename),
                    total=total or None,
                )
                with part_path.open("wb", buffering=1048576) as f:
                    while True:
                        try:
                            chunk = resp.read(CHUNK_SIZE)
                        except TimeoutError:
                            error(f"Download stalled — no data for {READ_TIMEOUT}s")
                            part_path.unlink(missing_ok=True)
                            return False
                        if not chunk:
                            break
                        f.write(chunk)
                        downloaded += len(chunk)
                        progress.update(task, completed=downloaded)
    except OSError as e:
        error(f"Write/disk error during download: {e}")
        part_path.unlink(missing_ok=True)
        return False
    except Exception as e:
        error(f"Network error during download: {e}")
        part_path.unlink(missing_ok=True)
        return False

    return True


def download_iso(
    url: str,
    dest_path: Path,
    drive_root: Path | None = None,
    distro_config: dict | None = None,
    checksums_config: dict | None = None,
    no_verify: bool = False,
    outcome: dict | None = None,
) -> bool:
    """Download an ISO file with streaming progress and optional metadata persistence.

    *outcome*, when given, is filled with what the caller needs to commit
    installation metadata after the file has been placed on the drive: the
    local hash, whether an upstream digest matched, that digest and its
    source, and the detected version/variant. Nothing is persisted here, so a
    later placement failure cannot leave metadata for a file that never landed.

    Returns True on success, False on failure.
    """
    _debug(f"Starting download: {url} -> {dest_path}")
    if drive_root and dest_path.parent != drive_root:
        console.print(
            f"  [cyan]↓[/cyan] Downloading to staging: [bold]{_esc(dest_path.name)}[/bold]"
        )
    else:
        console.print(
            f"  [cyan]↓[/cyan] Downloading: [bold]{_esc(dest_path.name)}[/bold]"
        )

    require_https(url, "ISO download")

    # HEAD request: get size, check range support
    expected = 0
    ranges_supported = False
    try:
        req = urllib.request.Request(
            url, method="HEAD", headers={"User-Agent": "Mozilla/5.0"}
        )
        with urllib.request.urlopen(  # require_https above is the allowlist
            req, timeout=10
        ) as resp:
            expected = int(resp.headers.get("Content-Length", 0))
            accept_ranges = resp.headers.get("Accept-Ranges", "")
            ranges_supported = accept_ranges == "bytes"
    except Exception:  # noqa: S110 - HEAD is advisory; unknown size still downloads
        pass

    # Disk space check
    try:
        usage = shutil.disk_usage(dest_path.parent)
        available = usage.free
        if expected > 0:
            needed = int(expected * 1.05)
            info(
                f"Expected: {expected / (1024**3):.2f} GiB | Available: {available / (1024**3):.2f} GiB"
            )
            if available < needed:
                error(
                    f"Insufficient disk space — need {needed / (1024**3):.2f} GiB, "
                    f"have {available / (1024**3):.2f} GiB"
                )
                return False
        else:
            info(f"Available disk space: {available / (1024**3):.2f} GiB")
            warn("Content-Length unknown — disk space cannot be verified.")
    except Exception:  # noqa: S110 - disk_usage is best-effort on exotic filesystems
        pass

    part_path = dest_path.with_suffix(dest_path.suffix + ".part")

    # Choose chunked or single-stream
    _threads = _download_threads()
    if ranges_supported and expected > MIN_CHUNK_SIZE * _threads:
        _debug(f"Using chunked download ({_threads} threads)")
        ok = _download_chunked(url, part_path, expected, _threads, dest_path.name)
        if not ok:
            part_path.unlink(missing_ok=True)
            return False
    else:
        if not ranges_supported:
            _debug("Server does not support Range requests — using single stream")
        else:
            _debug("File too small for chunked download — using single stream")
        ok = _download_single_stream(url, part_path, expected, dest_path.name)
        if not ok:
            return False

    # Verify file is not empty or obviously truncated
    if part_path.stat().st_size == 0:
        error(f"Download produced empty file: {dest_path.name}")
        part_path.unlink(missing_ok=True)
        return False

    if expected > 0 and part_path.stat().st_size < expected:
        error(
            f"Download truncated — got {part_path.stat().st_size / (1024**3):.2f} GiB "
            f"of expected {expected / (1024**3):.2f} GiB"
        )
        part_path.unlink(missing_ok=True)
        return False

    # Compute SHA-256 once — used for both verification and metadata
    sha256_hex = ""
    evidence: dict = {}
    verified = False
    spin_start(f"Hashing {dest_path.name}...")
    try:
        with contextlib.suppress(OSError):
            sha256_hex = _sha256_file(part_path)

        # Auto-verify checksum if config is available
        if not no_verify and distro_config and checksums_config is not None:
            from visync.verify import ChecksumUnavailable, verify_from_config

            spin_update(f"Verifying checksum for {dest_path.name}...")
            try:
                result = verify_from_config(
                    part_path,
                    distro_config,
                    checksums_config,
                    precomputed_hash=sha256_hex,
                    evidence=evidence,
                    iso_filename=dest_path.name,
                )
            except ChecksumUnavailable as e:
                warn(f"Could not verify {dest_path.name} — {e}")
                warn("Keeping downloaded file UNVERIFIED.")
                result = None
            if result is False:
                error(f"Checksum verification failed for {dest_path.name} — deleting")
                part_path.unlink(missing_ok=True)
                return False
            if result is True:
                verified = True
                success(f"Checksum verified: {dest_path.name}")
            else:
                warn(f"No checksum config for {dest_path.name} — installed UNVERIFIED")
    finally:
        spin_stop()

    if (
        not verified
        and drive_root is not None
        and dest_path.parent == drive_root
        and dest_path.exists()
    ):
        error(
            f"Keeping existing {dest_path.name}: refusing to replace it "
            "with an unverified download"
        )
        part_path.unlink(missing_ok=True)
        return False

    part_path.replace(dest_path)
    if drive_root and dest_path.parent != drive_root:
        success(f"Downloaded to staging: {dest_path.name}")
    else:
        success(f"Downloaded: {dest_path.name}")

    if outcome is not None:
        volume_id = get_iso_volume_id(dest_path)
        try:
            iso_size = dest_path.stat().st_size
        except OSError:
            iso_size = 0
        outcome.update(
            {
                "sha256": sha256_hex,
                "size": iso_size,
                "verified": verified,
                "version": (
                    extract_version_from_filename(dest_path.name) if volume_id else ""
                ),
                "variant_stem": _variant_stem(volume_id) if volume_id else "",
                "upstream_sha256": str(evidence.get("upstream_sha256") or ""),
                "upstream_source": str(evidence.get("upstream_source") or ""),
                "upstream_algo": str(evidence.get("upstream_algo") or ""),
                "signature": str(evidence.get("signature") or ""),
            }
        )

    return True


def _cleanup_old_versions(
    new_iso: Path, drive_root: Path | None = None, *, verified: bool = True
) -> None:
    """Scan the target directory and delete older ISOs of the same distribution variant.

    Uses volume ID for the new file only, then uses filename-based matching
    to find candidates. Only reads volume IDs for filename-matched candidates
    to confirm they are the same distro+variant before deletion.

    When *verified* is False the newer file was not checked against an upstream
    digest, so older same-variant images are retained as rollbacks and reported
    instead of deleted. An unverified replacement must never remove the last
    image known to be good.
    """
    _debug(f"Cleanup check for {new_iso.name}")
    try:
        new_vid = get_iso_volume_id(new_iso)
        if new_vid:
            new_distro = identify_distro(new_vid, new_iso.name)
            new_stem = _variant_stem(new_vid)
        else:
            new_distro = identify_distro("", new_iso.name)
            new_stem = _filename_variant_key(new_iso.name)

        if new_distro in ("Unknown OS", ""):
            return

        # Variant keys drop the architecture so a rebuild groups with its
        # predecessor, which means the key alone would let an aarch64 download
        # delete the x86_64 image of the same variant. Only an image of the
        # same architecture (or both unnamed) is an older build of this one.
        new_arch = extract_arch_from_filename(new_iso.name)
        target_dir = new_iso.parent

        for iso_path in find_installed_isos(target_dir):
            if iso_path == new_iso:
                continue

            try:
                # Cheap pre-filter on the filename key, so we only pay for a
                # volume-ID read on plausible candidates.
                if not same_variant_prefix(
                    new_stem, _filename_variant_key(iso_path.name)
                ):
                    continue
                if extract_arch_from_filename(iso_path.name) != new_arch:
                    continue

                # Confirm match by reading volume ID only for candidates
                old_vid = get_iso_volume_id(iso_path)
                if old_vid:
                    old_distro = identify_distro(old_vid, iso_path.name)
                    old_stem = _variant_stem(old_vid)
                else:
                    old_distro = identify_distro("", iso_path.name)
                    old_stem = _filename_variant_key(iso_path.name)

                if old_distro == new_distro and old_stem == new_stem:
                    if not verified:
                        warn(
                            f"Keeping previous image {iso_path.name}: "
                            f"{new_iso.name} is not verified against upstream"
                        )
                        continue
                    removed(f"Removing deprecated image: {iso_path.name}")
                    iso_path.unlink(missing_ok=True)
                    if drive_root:
                        remove_iso_metadata(drive_root, iso_path.name)
            except OSError:
                warn(f"Could not remove stale file: {iso_path.name}")
            except Exception:  # noqa: S110 - never let cleanup abort a sync
                pass
    except Exception:  # noqa: S110 - cleanup is best-effort
        pass


def _sweep_old_versions(drive_root: Path, clean: bool = False) -> None:
    """Scan all ISOs on the drive and remove older versions of the same distro+variant.

    Groups ISOs by (distro, variant_stem, architecture), sorts each group by
    version, and removes all but the newest in each group. Architecture is part
    of the group because variant stems drop it: without it the newest image of
    one architecture would sweep away every other architecture's image.
    With clean=False (default), only reports what would be deleted.
    """
    from collections import defaultdict

    _debug("Running sweep for stale ISOs")
    all_isos = find_installed_isos(drive_root)
    groups: dict[tuple[str, str, str], list[tuple[str, Path]]] = defaultdict(list)

    for iso_path in all_isos:
        vid = get_iso_volume_id(iso_path)
        if vid:
            distro = identify_distro(vid, iso_path.name)
            stem = _variant_stem(vid)
        else:
            distro = identify_distro("", iso_path.name)
            stem = _filename_variant_key(iso_path.name)
        version = extract_version_from_filename(iso_path.name) or "0"
        if distro and distro != "Unknown OS":
            arch = extract_arch_from_filename(iso_path.name)
            groups[(distro, stem, arch)].append((version, iso_path))

    for (distro, _stem, _arch), versions in groups.items():
        if len(versions) <= 1:
            continue
        versions.sort(key=lambda x: parse_version(x[0]) or ())
        _newest_version, _newest_path = versions[-1]
        for version, iso_path in versions[:-1]:
            if clean:
                try:
                    removed(f"Removing old {distro} {version}: {iso_path.name}")
                    iso_path.unlink(missing_ok=True)
                    remove_iso_metadata(drive_root, iso_path.name)
                except OSError as e:
                    warn(f"Could not remove {iso_path.name}: {e}")
            else:
                info(f"Would remove old {distro} {version}: {iso_path.name}")


# Tokens that identify the architecture rather than the distro variant. They are
# dropped from variant keys so a rebuild for a different arch is treated as the
# same variant. Mirrors _ARCH_TOKEN_RE in verify.py.
#
# The arch name is bracketed by separator classes rather than \b because
# filenames glue it to underscores ("pop-os_24.04_amd64_generic_24.iso"), where a
# trailing underscore counts as a word character and \bamd64\b would not match.
_ARCH_IN_KEY_RE = re.compile(
    r"(?:(?<=^)|(?<=[\s_\-.]))(?:x86[_-]?64|amd64|aarch64|arm64|armhfp"
    r"|i[36]86|riscv64|x86)(?=[\s_\-.]|$)",
    re.IGNORECASE,
)
# Version tokens: pure numbers, optionally dotted, tolerating a trailing
# separator left behind by a stripped arch token ("live-1.7."). The leading dot
# matters for elementary OS, whose build date is glued to the arch as
# "…-amd64.20260219"; without it the build date became part of the variant key
# and two builds of the same release never grouped for cleanup.
_VERSION_IN_KEY_RE = re.compile(r"^\.?\d+(?:\.\d+)*\.?$")
# Release-type words that appear in volume IDs but never distinguish a variant.
_RELEASE_WORD_RE = re.compile(
    r"^(?:lts|esd|point|pre|rc|beta|alpha|rc\d*)$", re.IGNORECASE
)
# Volume IDs sometimes abbreviate the distro name. CachyOS publishes
# "COS_260809" while its filename is "cachyos-desktop-linux-260809.iso", so
# without expanding the abbreviation the cleanup pre-filter rejects every
# candidate and old CachyOS builds are never removed. Only the leading token is
# expanded; the confirmation step still compares distro and full stem.
_VARIANT_TOKEN_ALIASES = {"cos": "cachyos"}


def variant_key(text: str) -> str:
    """Derive a stable distro-variant identity from arbitrary identifying text.

    Accepts either an ISO filename or an ISO 9660 volume ID and reduces both to
    the same distro+variant key, so two versions of one variant match while
    distinct variants (desktop vs server, KDE vs Workstation) never do.

    Architecture tokens, version tokens, and release-type words are removed, and
    all separator styles collapse to single hyphens. Unifying the two former
    implementations mattered because they disagreed: the volume-ID path kept
    ``amd64`` (its "protect the underscore" step is a no-op for every arch
    except x86_64) while the filename path stripped it, producing keys such as
    ``pop_os-amd64`` versus ``pop-os-generic``. That mismatch made the
    cleanup's filename prefix filter reject every Pop!_OS candidate, so old
    builds were never removed.

    Examples:
        'Pop_OS 24.04 amd64'                 -> 'pop-os'
        'pop-os_24.04_amd64_generic_24.iso'  -> 'pop-os-generic'
        'Ubuntu-Server 26.04.1 LTS amd64'    -> 'ubuntu-server'
        'ubuntu-24.04.1-live-server-amd64.iso' -> 'ubuntu-live-server'
        'COS_260809'                         -> 'cachyos'
    """
    stem = re.sub(r"\.(iso|img)$", "", text, flags=re.IGNORECASE)
    # Remove arch tokens with their surrounding separator so "…-amd64" does not
    # leave a dangling hyphen, then drop standalone version and release words.
    stem = _ARCH_IN_KEY_RE.sub(" ", stem)
    # openSUSE snapshot dates are the version of the snapshot: drop them so two
    # snapshots of one variant share a key and cleanup treats an old snapshot
    # as an old build of the same variant (the date itself is the version, as
    # extracted separately by verify.extract_version_from_filename).
    stem = re.sub(r"-?snapshot[0-9]{8}-?", " ", stem, flags=re.IGNORECASE)
    tokens = []
    for token in re.split(r"[\s_\-]+", stem.lower()):
        if not token:
            continue
        if _VERSION_IN_KEY_RE.match(token):
            continue
        if _RELEASE_WORD_RE.fullmatch(token):
            continue
        tokens.append(token)
    if tokens and tokens[0] in _VARIANT_TOKEN_ALIASES:
        tokens[0] = _VARIANT_TOKEN_ALIASES[tokens[0]]
    return "-".join(tokens)


def _variant_stem(volume_id: str) -> str:
    """Variant key for an ISO 9660 volume ID. Thin alias of variant_key()."""
    return variant_key(volume_id)


def _filename_variant_key(filename: str) -> str:
    """Variant key for a filename. Thin alias of variant_key()."""
    return variant_key(filename)


def same_variant_prefix(key_a: str, key_b: str) -> bool:
    """Cheap pre-filter: could two keys plausibly be the same variant?

    Used to avoid reading a volume ID from every ISO on the drive. Both sides
    are normalised keys, and the check keeps the original "filename starts with
    the first token" semantics: one leading token being a prefix of the other is
    enough to proceed. Exact equality alone would be too strict — the volume ID
    of an Arch ISO is ``ARCH_202610`` (key ``arch``) while its filename key is
    ``archlinux``, and requiring equality would silently stop cleanup.

    Normalising both sides is the fix: the previous raw comparison rejected
    ``pop_os`` versus ``pop-os`` because of the separator mismatch.
    """
    if not key_a or not key_b:
        return True
    first_a = key_a.split("-", 1)[0]
    first_b = key_b.split("-", 1)[0]
    return first_a.startswith(first_b) or first_b.startswith(first_a)


def _check_distro(
    entry_id: str, settings: dict, ventoy_root: Path, force: bool = False
) -> DistroCheck:
    """Scrape and version-check a single distro. Returns metadata for download decisions.

    A mirror we could not read yields UNREACHABLE (never CURRENT), so callers can
    report it and exit non-zero rather than pretending the distro is up to date.
    """
    clean_name = settings.get("clean_name", entry_id)
    _debug(f"Checking {clean_name} (force={force})")
    spin_update(clean_name)

    latest_filename, download_url = process_scraping_strategy(clean_name, settings)
    if not latest_filename:
        # Terse here; the full reason is collected and tabulated by the caller.
        warn(f"{clean_name} — unreachable (details below)")
        return _unreachable(
            entry_id, clean_name, str(settings.get("resolve_error") or "")
        )

    local_ventoy_files = find_installed_isos(ventoy_root)

    # Exact filename match — already up to date (skip check if --force).
    # Case-insensitive: Ventoy drives are typically FAT/exFAT (case-insensitive),
    # so 'Arch' and 'arch' are the same file there.
    if not force and any(
        f.name.lower() == latest_filename.lower() for f in local_ventoy_files
    ):
        success(f"{clean_name} is up to date")
        return DistroCheck(
            entry_id, clean_name, latest_filename, SyncStatus.CURRENT, None
        )

    # Version-based comparison: find best local candidate and compare.
    # The build revision (not the display release) is what decides an update,
    # and architecture is part of the candidate identity: an installed x86_64
    # image must never stand in for a missing aarch64 one.
    remote_version = extract_version_from_filename(latest_filename)
    if not remote_version:
        reason = f"no version in upstream filename {latest_filename!r}"
        warn(f"{clean_name} — {reason}")
        return _unreachable(entry_id, clean_name, reason)

    if not force:
        remote_key = _filename_variant_key(latest_filename)
        remote_arch = extract_arch_from_filename(latest_filename)
        same_distro = [
            f
            for f in local_ventoy_files
            if extract_version_from_filename(f.name)
            and _filename_variant_key(f.name) == remote_key
            and (not remote_arch or extract_arch_from_filename(f.name) == remote_arch)
        ]
        if same_distro:
            remote_build = extract_build_version(latest_filename)
            best_local = max(
                same_distro,
                key=lambda f: parse_version(extract_build_version(f.name)) or (0,),
            )
            local_build = extract_build_version(best_local.name)
            comparison = compare_versions(remote_build, local_build)
            if comparison <= 0:
                local_version = extract_version_from_filename(best_local.name)
                success(
                    f"{clean_name} is up to date (local {local_version}, upstream {remote_version})"
                )
                return DistroCheck(
                    entry_id, clean_name, latest_filename, SyncStatus.CURRENT, None
                )

    if force:
        warn(f"{clean_name} — force re-download")

    return DistroCheck(
        entry_id, clean_name, latest_filename, SyncStatus.STALE, download_url
    )


def _copy_with_progress(src: Path, dst: Path, filename: str) -> None:
    """Copy a file with a live progress bar.

    Used when moving an ISO from the staging buffer onto the Ventoy drive
    (different filesystems), where shutil.move would silently copy the whole
    file and look like a hard freeze.
    """
    total = src.stat().st_size
    with make_download_progress() as progress:
        task = progress.add_task(
            "copy to drive", filename=_esc(filename), total=total or None
        )
        copied = 0
        with src.open("rb") as rf, dst.open("wb") as wf:
            while True:
                chunk = rf.read(1024 * 1024)
                if not chunk:
                    break
                wf.write(chunk)
                copied += len(chunk)
                progress.update(task, completed=copied)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as file:
        while chunk := file.read(65536):
            digest.update(chunk)
    return digest.hexdigest()


def _place_on_drive(src: Path, drive_dest: Path, *, expected_sha256: str = "") -> None:
    """Put *src* at *drive_dest* without ever exposing a partial ISO.

    Same filesystem: rename swaps it in atomically. Different filesystem
    (the staging-buffer path): copy into a unique temporary file beside the
    destination, verify its size and hash, then atomically replace it. If the
    copy or the replace fails, the temporary file is removed and any existing
    same-named image is left untouched.
    """
    try:
        src.rename(drive_dest)
        return
    except OSError:
        pass

    fd, tmp_name = tempfile.mkstemp(
        dir=drive_dest.parent, prefix=f".{drive_dest.name}.", suffix=".part"
    )
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        info(f"Copying to Ventoy drive: {drive_dest.name}")
        _copy_with_progress(src, tmp_path, drive_dest.name)
        source_size = src.stat().st_size
        copied_size = tmp_path.stat().st_size
        if copied_size != source_size:
            raise OSError(
                f"copy verification failed: source {source_size}, dest {copied_size}"
            )
        source_hash = expected_sha256 or _sha256_file(src)
        copied_hash = _sha256_file(tmp_path)
        if copied_hash != source_hash:
            raise OSError(
                f"copy verification failed: source SHA-256 {source_hash}, "
                f"destination SHA-256 {copied_hash}"
            )
        tmp_path.replace(drive_dest)
    except BaseException:
        Path(tmp_path).unlink(missing_ok=True)
        raise


def _commit_iso_metadata(drive_root: Path, iso_path: Path, outcome: dict) -> None:
    """Write installation metadata for an ISO that is now in its final place."""
    sha256 = str(outcome.get("sha256") or "")
    if not sha256:
        return
    try:
        iso_size = iso_path.stat().st_size
    except OSError:
        iso_size = int(outcome.get("size") or 0)
    write_iso_metadata(
        drive_root=drive_root,
        filename=iso_path.name,
        variant_stem=str(outcome.get("variant_stem") or ""),
        version=str(outcome.get("version") or ""),
        sha256=sha256,
        size=iso_size,
        upstream_sha256=str(outcome.get("upstream_sha256") or ""),
        upstream_source=str(outcome.get("upstream_source") or ""),
        upstream_algo=str(outcome.get("upstream_algo") or ""),
        signature=str(outcome.get("signature") or ""),
    )
    _debug(f"Metadata written for {iso_path.name}")


def _discard_partial(part_file: Path, label: str) -> None:
    """Remove one in-flight .part file, reporting rather than raising on failure.

    Called on the cancellation path, so it must never turn a clean Ctrl-C into a
    second error.

    This replaced a blanket rglob sweep of every ``*.iso.part`` in the download
    directory and the drive. That sweep only ever ran from download.py's
    __main__ block, which the CLI does not execute, and it was the wrong tool
    anyway: it could delete a partial another visync run had in flight. Downloads
    are sequential, so there is exactly one partial to clean up.
    """
    try:
        if not part_file.exists():
            return
        part_file.unlink()
    except OSError as e:
        warn(f"Could not remove partial download {label}: {e}")
        return
    info(f"Discarded partial download: {_esc(label)}")


def sync_all_configured_distros(
    dry_run: bool = False,
    force: bool = False,
    clean: bool = False,
    config_path: Path | None = None,
    only: list[str] | None = None,
    drive_override: Path | None = None,
    use_buffer: bool = True,
    no_verify: bool = False,
    reset_visync: bool = False,
) -> tuple[Path | None, list[str], list[tuple[str, str]]]:
    """Iterate through user-defined scrapers to pull updates down safely.

    If *only* is provided, only sync those entry_ids.
    If *drive_override* is provided, use that as the Ventoy root.
    Set *use_buffer* to False to download directly to the Ventoy drive.
    Set *reset_visync* to allow the watchdog to wipe an over-budget .visync/;
    without it the watchdog only deep-cleans. The watchdog never runs on a
    dry run, which must not modify the drive at all.

    Returns ``(download_dir, downloaded_filenames, unreachable)`` where
    *unreachable* is a list of ``(clean_name, reason)`` for every distro whose
    upstream could not be read. This function never raises for a failed scrape;
    the caller decides whether to exit non-zero.
    """
    _debug(
        f"sync_all_configured_distros(dry_run={dry_run}, force={force}, clean={clean}, only={only})"
    )
    config = load_config(config_path)
    distro_scrapers = config.get("distros", {})
    iso_settings = config.get("iso", {})
    unreachable: list[tuple[str, str]] = []

    if not distro_scrapers:
        error("No distribution definitions configured inside [distros] block.")
        return None, [], [("config.toml", "no [distros] block is defined")]

    if drive_override:
        ventoy_root = drive_override
    else:
        drives = find_ventoy_drives()
        if not drives:
            error("No Ventoy drives found.")
            return None, [], [("(drive)", "no Ventoy drives found")]
        ventoy_root = drives[0]

    # The watchdog deep-cleans and can wipe .visync/, so it must never run on a
    # dry run — that command promises to leave the drive untouched.
    if not dry_run:
        visync_watchdog(ventoy_root, allow_wipe=reset_visync)
    if clean and dry_run:
        # Reporting candidates is read-only and lets --dry-run preview cleanup.
        _sweep_old_versions(ventoy_root, clean=False)
    elif clean:
        success("Cleaning old versions after successful sync")

    config_download_dir = iso_settings.get("download_dir", "").strip()
    if use_buffer:
        download_target_dir = (
            Path(config_download_dir) if config_download_dir else DEFAULT_STAGING_DIR
        )
        if not dry_run:
            download_target_dir.mkdir(parents=True, exist_ok=True)
        info(f"Buffer staging → {download_target_dir}")
    else:
        download_target_dir = ventoy_root
        info(f"Direct volume mode → {download_target_dir}")

    pending_downloads: list[tuple[str, str, str]] = []

    if only:
        configured = set(distro_scrapers)
        unknown = sorted(set(only) - configured)
        distro_scrapers = {k: v for k, v in distro_scrapers.items() if k in only}
        if unknown:
            # Usually an entry_id left in installed.json by a removed distro.
            warn(
                "Installed but no longer configured: "
                f"{', '.join(unknown)} — run 'visync search' for the current list"
            )
            unreachable.extend(
                (eid, "no longer configured in config.toml") for eid in unknown
            )
        if not distro_scrapers:
            if not unreachable:
                warn("None of the specified distros are configured.")
                unreachable.append(("(none)", "no requested distros are configured"))
            return None, [], unreachable

    spin_start("Syncing ISOs...")
    executor = concurrent.futures.ThreadPoolExecutor(max_workers=len(distro_scrapers))
    try:
        future_map = {
            executor.submit(
                _check_distro, entry_id, settings, ventoy_root, force
            ): entry_id
            for entry_id, settings in distro_scrapers.items()
        }
        deadline = time.monotonic() + SCRAPE_DEADLINE
        pending = set(future_map)
        while pending:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                for f in pending:
                    f.cancel()
                    timed_out_id = future_map[f]
                    error(f"{timed_out_id} timed out")
                    unreachable.append(
                        (timed_out_id, f"scrape exceeded {SCRAPE_DEADLINE}s deadline")
                    )
                break
            done, pending = concurrent.futures.wait(
                pending, timeout=min(remaining, 0.5)
            )
            for future in done:
                try:
                    check = future.result()
                except (TimeoutError, ConnectionResetError, OSError) as e:
                    failed_id = future_map[future]
                    error(f"{failed_id}: {e}")
                    unreachable.append((failed_id, str(e)))
                    continue
                except Exception as e:
                    failed_id = future_map[future]
                    error(f"{failed_id}: {e}")
                    unreachable.append((failed_id, f"{type(e).__name__}: {e}"))
                    continue
                if check.status is SyncStatus.UNREACHABLE:
                    unreachable.append((check.clean_name, check.reason))
                    continue
                if check.status is not SyncStatus.STALE or not check.download_url:
                    continue
                pending_downloads.append(
                    (check.download_url, check.latest_filename, check.entry_id)
                )
    finally:
        executor.shutdown(wait=False, cancel_futures=True)
        spin_stop()

    checksums_config = config.get("checksums", {})

    downloaded: list[str] = []
    verified_installs: list[Path] = []

    if dry_run:
        if pending_downloads:
            console.print()
            info(f"Would download {len(pending_downloads)} file(s):")
            for _url, filename, _ in pending_downloads:
                console.print(f"    [cyan]→[/cyan] {_esc(filename)}")
        elif unreachable:
            info("Nothing to download — but some distros could not be checked.")
        else:
            info("All ISOs are current — nothing to download.")
    else:
        for download_url, latest_filename, entry_id in pending_downloads:
            dest = download_target_dir / latest_filename
            part_file = dest.with_suffix(dest.suffix + ".part")
            distro_cfg = distro_scrapers.get(entry_id, {})
            outcome: dict = {}
            try:
                ok = download_iso(
                    download_url,
                    dest,
                    drive_root=ventoy_root,
                    distro_config=distro_cfg,
                    checksums_config=checksums_config,
                    no_verify=no_verify,
                    outcome=outcome,
                )
            except KeyboardInterrupt:
                # Ctrl-C leaves the partial file behind otherwise. Every other
                # failure path above unlinks it, and an interrupted download is
                # no different: the bytes are worthless, and on a Ventoy drive
                # or in the staging buffer they silently eat space that the next
                # ISO needs. The user asked to stop, so stop and tidy up.
                _discard_partial(part_file, latest_filename)
                raise
            except ValueError as e:
                error(f"Skipping {latest_filename}: {e}")
                part_file.unlink(missing_ok=True)
                unreachable.append((latest_filename, f"rejected: {e}"))
                continue
            except (TimeoutError, ConnectionResetError, OSError) as e:
                error(f"Failed syncing {latest_filename}: {e}")
                part_file.unlink(missing_ok=True)
                unreachable.append((latest_filename, f"download failed: {e}"))
                continue
            if not ok:
                part_file.unlink(missing_ok=True)
                unreachable.append((latest_filename, "download or verification failed"))
                continue
            verified = bool(outcome.get("verified"))
            if dest.parent != ventoy_root:
                drive_dest = ventoy_root / latest_filename
                if not verified and drive_dest.exists():
                    error(
                        f"Keeping existing {latest_filename}: refusing to replace "
                        "it with an unverified download"
                    )
                    dest.unlink(missing_ok=True)
                    unreachable.append(
                        (latest_filename, "unverified replacement refused")
                    )
                    continue
                try:
                    _place_on_drive(
                        dest,
                        drive_dest,
                        expected_sha256=str(outcome.get("sha256") or ""),
                    )
                except OSError as e:
                    error(f"Failed placing {latest_filename} on drive: {e}")
                    unreachable.append(
                        (latest_filename, f"could not place on drive: {e}")
                    )
                    continue
                success(f"Moved to Ventoy drive: {latest_filename}")
                try:
                    dest.unlink(missing_ok=True)
                except OSError as e:
                    warn(f"Could not remove staging copy {dest.name}: {e}")
            else:
                drive_dest = dest

            downloaded.append(latest_filename)
            # Metadata is committed only after the image is in its final place,
            # so a failed placement can never describe a file that is not there.
            _commit_iso_metadata(ventoy_root, drive_dest, outcome)
            if verified:
                verified_installs.append(drive_dest)

    # Do not prune rollback images until every selected distro has completed.
    # Only a replacement verified during this run authorizes cleanup for its
    # variant; an unverified download or an already-current result is not proof.
    if clean and not dry_run and not unreachable:
        for iso_path in verified_installs:
            _cleanup_old_versions(iso_path, ventoy_root, verified=True)

    return download_target_dir, downloaded, unreachable
