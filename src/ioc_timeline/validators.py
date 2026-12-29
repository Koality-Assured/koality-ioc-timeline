"""Shared deterministic validators for domain names and URLs."""

from __future__ import annotations

import ipaddress
import urllib.parse

MAX_URL_LENGTH = 2048
SUPPORTED_URL_SCHEMES = frozenset({"http", "https", "ftp"})

# Conservative set of unambiguous non-domain file extensions rejected as bare domains.
# Real gTLDs/ccTLDs such as .io, .app, .dev, .zip, .md, .sh are intentionally excluded.
IGNORED_FILE_EXTENSIONS = frozenset(
    {
        "bak",
        "bat",
        "bin",
        "bz2",
        "cfg",
        "conf",
        "cpp",
        "crt",
        "csr",
        "css",
        "csv",
        "db",
        "diff",
        "dll",
        "dylib",
        "exe",
        "gz",
        "html",
        "ini",
        "java",
        "jpeg",
        "jpg",
        "js",
        "json",
        "jsonl",
        "key",
        "lock",
        "log",
        "patch",
        "pdf",
        "pem",
        "pid",
        "png",
        "ps1",
        "pyc",
        "sarif",
        "so",
        "sql",
        "sqlite",
        "svg",
        "tar",
        "tmp",
        "toml",
        "ts",
        "tsv",
        "txt",
        "whl",
        "xml",
        "xz",
        "yaml",
        "yml",
    }
)


def is_alnum_ascii(ch: str) -> bool:
    """Return True if ``ch`` is an ASCII letter or digit."""
    return ("0" <= ch <= "9") or ("A" <= ch <= "Z") or ("a" <= ch <= "z")


def is_valid_domain_label(label: str) -> bool:
    """Validate a single RFC-shaped ASCII DNS label."""
    if not (1 <= len(label) <= 63):
        return False
    if not is_alnum_ascii(label[0]) or not is_alnum_ascii(label[-1]):
        return False
    return all(is_alnum_ascii(ch) or ch == "-" for ch in label)


def is_valid_domain(candidate: str) -> bool:
    """Validate a multi-label ASCII domain name excluding unambiguous file extensions."""
    if len(candidate) > 253:
        return False
    labels = candidate.split(".")
    if len(labels) < 2:
        return False
    if not all(is_valid_domain_label(label) for label in labels):
        return False
    tld = labels[-1].lower()
    if not (2 <= len(tld) <= 24) or not (tld.isascii() and tld.isalpha()):
        return False
    if tld in IGNORED_FILE_EXTENSIONS:
        return False
    return True


def validate_and_normalize_url(candidate: str) -> str | None:
    """Validate URL syntax via stdlib ``urlsplit`` and canonicalize scheme and host.

    Lowercases scheme and host (canonicalizing IPv6 literals to RFC 5952 form) while
    preserving path, query, and fragment case.
    """
    if not candidate or len(candidate) > MAX_URL_LENGTH:
        return None
    if any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in candidate):
        return None
    try:
        parsed = urllib.parse.urlsplit(candidate)
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    if scheme not in SUPPORTED_URL_SCHEMES:
        return None
    if not parsed.netloc:
        return None
    host = parsed.hostname
    if not host:
        return None

    try:
        port = parsed.port
    except ValueError:
        return None
    if port is not None and not (1 <= port <= 65535):
        return None

    canonical_host: str
    is_ipv6 = ":" in host
    if is_ipv6:
        try:
            addr6 = ipaddress.IPv6Address(host)
        except ipaddress.AddressValueError:
            return None
        mapped = (
            f"::ffff:{addr6.ipv4_mapped}"
            if addr6.ipv4_mapped is not None
            else str(addr6)
        )
        canonical_host = f"[{mapped}]"
    else:
        try:
            addr4 = ipaddress.IPv4Address(host)
            octets = host.split(".")
            if any(len(o) > 3 or (len(o) > 1 and o.startswith("0")) for o in octets):
                return None
            canonical_host = str(addr4)
        except ipaddress.AddressValueError:
            if not is_valid_domain(host):
                return None
            canonical_host = host.lower()

    userinfo = ""
    if "@" in parsed.netloc:
        raw_userinfo, _ = parsed.netloc.rsplit("@", 1)
        userinfo = f"{raw_userinfo}@"

    port_suffix = f":{port}" if port is not None else ""
    netloc = f"{userinfo}{canonical_host}{port_suffix}"
    return urllib.parse.urlunsplit(
        (scheme, netloc, parsed.path, parsed.query, parsed.fragment)
    )
