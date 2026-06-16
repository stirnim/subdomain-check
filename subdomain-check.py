#!/usr/bin/env python3
#
# Copyright (C) 2026 Daniel Stirnimann (daniel.stirnimann@switch.ch)
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

"""Find dangling CNAME and NS references in a list of hostnames.

See README.md for what is checked. Requires Python >= 3.9 and dnspython >= 2.3
(EDE support is needed for the dangling-NS detection).
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import sys
from pathlib import Path

import dns.asyncquery
import dns.edns
import dns.exception
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype

DEFAULT_RESOLVER = "1.1.1.1"
DEFAULT_TIMEOUT = 3.0
DEFAULT_CONCURRENCY = 32

# dns.edns.OptionType.EDE is 15; spell it out so the comparison is cheap and
# does not depend on the enum being importable on older dnspython releases.
EDE_OPTION_TYPE = 15
# RFC 8914 Extended DNS Error codes. Code 22 (No Reachable Authority) is the
# one we treat as a clear dangling-NS signal; the rest are surfaced verbatim.
EDE_NO_REACHABLE_AUTHORITY = 22
EDE_TEXT: dict[int, str] = {
    0: "Other",
    1: "Unsupported DNSKEY Algorithm",
    2: "Unsupported DS Digest Type",
    3: "Stale Answer",
    4: "Forged Answer",
    5: "DNSSEC Indeterminate",
    6: "DNSSEC Bogus",
    7: "Signature Expired",
    8: "Signature Not Yet Valid",
    9: "DNSKEY Missing",
    10: "RRSIGs Missing",
    11: "No Zone Key Bit Set",
    12: "NSEC Missing",
    13: "Cached Error",
    14: "Not Ready",
    15: "Blocked",
    16: "Censored",
    17: "Filtered",
    18: "Prohibited",
    19: "Stale NXDOMAIN Answer",
    20: "Not Authoritative",
    21: "Not Supported",
    22: "No Reachable Authority",
    23: "Network Error",
    24: "Invalid Data",
}

logger = logging.getLogger("subdomain-check")


def _ensure_dot(name: str) -> str:
    """Return ``name`` with a guaranteed single trailing dot."""
    return name if name.endswith(".") else name + "."


def normalize_name(token: str, origin: str | None) -> str | None:
    """Canonicalize one owner name to a lowercase, absolute FQDN.

    The input file may mix bare hostnames (``www``), fully qualified names
    (``www.example.com`` / ``www.example.com.``) and the zone-file ``@``. To
    deduplicate across those forms every name is reduced to the same absolute
    representation:

      * an absolute name (trailing dot) is taken as-is;
      * a relative name is qualified with ``origin`` -- but only if it does not
        already end in the origin, so ``www`` and ``www.example.com`` both
        collapse to ``www.example.com.`` instead of the latter doubling up to
        ``www.example.com.example.com.``;
      * without an ``origin`` a relative name is simply made absolute.

    Returns None for ``@`` when no origin is known, since it cannot be resolved.
    """
    name = token.strip().lower().rstrip(".")
    if not name:
        # A lone "." (root) or empty token: nothing resolvable here.
        return None if not token.strip() else _ensure_dot(token.strip().lower())

    if name == "@":
        return _ensure_dot(origin.lower()) if origin else None

    if token.strip().endswith("."):
        return _ensure_dot(name)

    if origin:
        origin_label = origin.lower().rstrip(".")
        if name == origin_label or name.endswith("." + origin_label):
            return _ensure_dot(name)
        return f"{name}.{_ensure_dot(origin_label)}"

    return _ensure_dot(name)


def parse_hostname_file(path: Path, origin: str | None) -> list[str]:
    """Read a hostname/RR list and return unique canonical FQDNs in order.

    Each non-empty, non-comment line contributes its first whitespace token:
    for a bare hostname that is the name itself; for a DNS resource record
    (``owner [ttl] [class] type rdata``) that is the owner name. The token is
    canonicalized with :func:`normalize_name` and the result deduplicated, so
    a name listed twice -- or once as a hostname and once as an RR -- is
    checked only once.
    """
    try:
        text = path.read_text()
    except OSError as exc:
        raise RuntimeError(f"Cannot open input file {path}: {exc}") from exc

    seen: dict[str, None] = {}
    for lineno, raw in enumerate(text.splitlines(), start=1):
        # A leading-whitespace line in zone-file syntax omits the owner (it is
        # inherited from the previous record); we cannot recover it here.
        if raw[:1].isspace():
            logger.debug("line %d: owner omitted, skipping", lineno)
            continue
        # Strip ";" zone-file comments and "#" comments.
        line = raw.split(";", 1)[0].split("#", 1)[0].strip()
        if not line or line.startswith("$"):
            continue

        token = line.split()[0]
        fqdn = normalize_name(token, origin)
        if fqdn is None:
            logger.debug("line %d: cannot canonicalize %r, skipping", lineno, token)
            continue
        if fqdn in seen:
            logger.debug("line %d: %s already seen, skipping", lineno, fqdn)
            continue
        seen[fqdn] = None

    return list(seen)


def extract_ede(response: dns.message.Message) -> list[tuple[int | None, str | None]]:
    """Return the (code, text) of every Extended DNS Error option in ``response``."""
    result: list[tuple[int | None, str | None]] = []
    for opt in response.options:
        if getattr(opt, "otype", None) != EDE_OPTION_TYPE:
            continue
        code = getattr(opt, "code", None)
        text = getattr(opt, "text", None)
        if code is None:
            # Fall back to decoding a generic option if EDEOption is unavailable.
            data = getattr(opt, "data", b"")
            if len(data) >= 2:
                code = int.from_bytes(data[:2], "big")
                text = data[2:].decode("utf-8", "replace") or None
        result.append((code, text))
    return result


def format_ede(edes: list[tuple[int | None, str | None]]) -> str:
    """Render EDE options as ``EDE <code> <label>[: <text>]``, comma-joined."""
    parts = []
    for code, text in edes:
        label = EDE_TEXT.get(code, "Unknown") if code is not None else "Unknown"
        part = f"EDE {code} {label}" if code is not None else "EDE (unparsable)"
        if text:
            part += f": {text}"
        parts.append(part)
    return ", ".join(parts)


def classify_response(response: dns.message.Message) -> tuple[str, str | None]:
    """Map a resolver response to a verdict for one hostname.

    Returns one of:
      * ``("ok", None)``              -- NOERROR, the name resolves.
      * ``("dangling_cname", chain)`` -- NXDOMAIN but the answer section holds a
        CNAME: the owner is still configured, only its target is gone.
      * ``("nxdomain", None)``        -- NXDOMAIN with no answer: the name itself
        does not exist.
      * ``("dangling_ns", ede)``      -- SERVFAIL carrying EDE 22 (No Reachable
        Authority): the name is a delegation whose authorities are gone.
      * ``("servfail", ede|None)``    -- any other SERVFAIL.
      * ``("other", detail)``         -- any other rcode.
    """
    rcode = response.rcode()
    edes = extract_ede(response)

    if rcode == dns.rcode.NOERROR:
        return ("ok", None)

    if rcode == dns.rcode.NXDOMAIN:
        # Per RFC 6604 the NXDOMAIN refers to the final name in the chain. If a
        # CNAME is present the source name is live but its target does not
        # exist -- a dangling CNAME.
        cnames = [
            f"{rrset.name.to_text().lower()} -> {rr.target.to_text().lower()}"
            for rrset in response.answer
            if rrset.rdtype == dns.rdatatype.CNAME
            for rr in rrset.items
        ]
        if cnames:
            return ("dangling_cname", "; ".join(cnames))
        if response.answer:
            return ("dangling_cname", "answer section present")
        return ("nxdomain", None)

    if rcode == dns.rcode.SERVFAIL:
        if any(code == EDE_NO_REACHABLE_AUTHORITY for code, _ in edes):
            return ("dangling_ns", format_ede(edes))
        return ("servfail", format_ede(edes) if edes else None)

    detail = dns.rcode.to_text(rcode)
    if edes:
        detail += f" ({format_ede(edes)})"
    return ("other", detail)


async def check_name(
    sem: asyncio.Semaphore,
    resolver_address: str,
    qname: str,
    timeout: float,
) -> tuple[str, str, str | None]:
    """Resolve ``qname``/A against the resolver and classify the response."""
    logger.debug("resolve %s A", qname)
    request = dns.message.make_query(qname, dns.rdatatype.A, use_edns=0, payload=1232)
    async with sem:
        try:
            response, _ = await dns.asyncquery.udp_with_fallback(
                request, resolver_address, timeout=timeout
            )
        except dns.exception.Timeout:
            return (qname, "timeout", None)
        except OSError as exc:
            return (qname, "error", str(exc))
    status, detail = classify_response(response)
    return (qname, status, detail)


async def check_names(
    names: list[str],
    resolver_address: str,
    timeout: float,
    concurrency: int,
) -> None:
    """Resolve every name concurrently and print the dangling references found."""
    sem = asyncio.Semaphore(concurrency)
    logger.debug(
        "dispatching %d checks against %s (concurrency=%d)",
        len(names), resolver_address, concurrency,
    )
    results = await asyncio.gather(
        *(check_name(sem, resolver_address, name, timeout) for name in names)
    )

    # Only the two dangling verdicts are a security signal and printed to
    # stdout. Everything else is logged at debug level only: a plain NXDOMAIN
    # is almost always a historical name from passive DNS that no longer
    # exists and poses no takeover risk, and the remaining cases (other
    # SERVFAILs, timeouts, odd rcodes) are resolution noise, not findings.
    for qname, status, detail in sorted(results):
        if status == "dangling_cname":
            print(f"Dangling CNAME for {qname}: target does not exist (NXDOMAIN; {detail})")
        elif status == "dangling_ns":
            print(f"Dangling NS for {qname}: authorities unreachable (SERVFAIL; {detail})")
        elif status == "ok":
            logger.debug("%s resolves", qname)
        elif status == "nxdomain":
            logger.debug("%s does not exist (NXDOMAIN), skipped", qname)
        elif status == "servfail":
            suffix = f" ({detail})" if detail else ""
            logger.debug("%s failed: SERVFAIL%s", qname, suffix)
        elif status == "timeout":
            logger.debug("%s timed out", qname)
        elif status == "error":
            logger.debug("%s failed: %s", qname, detail)
        else:
            logger.debug("%s returned %s", qname, detail)


def existing_file(value: str) -> Path:
    path = Path(value)
    if not path.is_file():
        raise argparse.ArgumentTypeError(f"file not found or not readable: {value}")
    return path


def positive_int(value: str) -> int:
    try:
        n = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"not an integer: {value}") from exc
    if n < 1:
        raise argparse.ArgumentTypeError(f"must be >= 1: {value}")
    return n


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="subdomain-check",
        description=__doc__.strip().splitlines()[0],
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "infile", type=existing_file,
        help="text file with one hostname (or DNS RR) per line",
    )
    parser.add_argument(
        "-o", "--origin",
        help="domain used to qualify relative names (e.g. example.com); "
             "names already absolute or already ending in the origin are left as-is",
    )
    parser.add_argument(
        "-r", "--resolver", default=DEFAULT_RESOLVER,
        help=f"recursive resolver IP, must support EDE (default: {DEFAULT_RESOLVER})",
    )
    parser.add_argument(
        "-t", "--timeout", type=float, default=DEFAULT_TIMEOUT,
        help=f"DNS query timeout in seconds (default: {DEFAULT_TIMEOUT})",
    )
    parser.add_argument(
        "-c", "--concurrency", type=positive_int, default=DEFAULT_CONCURRENCY,
        help=f"max concurrent DNS lookups (default: {DEFAULT_CONCURRENCY})",
    )
    parser.add_argument(
        "-v", "--verbose", action="store_true",
        help="verbose debug output, including each DNS name as it is looked up",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(levelname)s: %(message)s",
    )

    try:
        names = parse_hostname_file(args.infile, args.origin)
        logger.debug("read %d unique name(s) from %s", len(names), args.infile)
        if names:
            asyncio.run(
                check_names(names, args.resolver, args.timeout, args.concurrency)
            )
    except Exception as exc:
        if args.verbose:
            logger.exception("aborted")
        else:
            print(f"Error: {exc}, aborted!", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
