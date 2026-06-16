# subdomain-check

Takes a plain list of hostnames and finds the dangling ones — names whose
DNS configuration points at something that no longer exists. A name that no
longer resolves the way it was set up is a security risk: whoever can register
or claim the missing target can hijack the traffic or trust the name directs
to it (dangling-DNS / takeover).

This is the **offensive** counterpart to
[hostname-check](https://github.com/stirnim/hostname-check). It takes the
attacker's view: it works from a flat list of hostnames you already have —
for example output from a passive-DNS feed, a CT-log scrape, an inventory
export or a `dig`/zone dump — without any access to the zone, and inspects
what the resolver actually returns for each name to find takeover candidates.

For the **defensive** variant, look at
[hostname-check](https://github.com/stirnim/hostname-check): given a zone you
control (via AXFR or a zone file) it walks every record and flags the dangling
and mistyped references from the inside, before an attacker can.

For background on the attack this exploits — how dangling subdomains let an
attacker break DMARC, TLS certificate validation and other controls — see the
talk *Breaking Security Controls Using Subdomain Hijacking* (Daniel Stirnimann,
BSides Zürich 2017,
[slides](https://bsideszh.ch/wp-content/uploads/2017/10/bsideszh-Daniel.pdf)).

## What it checks

Every unique name is resolved with a `qtype A` query against a recursive
resolver, and the response is classified:

 * **Dangling CNAME** — the resolver returns `NXDOMAIN`, but the answer section
   still contains a `CNAME`. The source name is live and configured; only its
   target no longer exists. (Per RFC 6604 the `NXDOMAIN` refers to the final
   name in the chain.)
 * **Dangling NS** — the resolver returns `SERVFAIL` carrying Extended DNS
   Error **22 (No Reachable Authority)**. That means the name is a delegation
   whose authoritative name servers can no longer be reached — a lame
   delegation, and a prime takeover candidate.

Only those two verdicts are reported — they are the actual security signal.
Everything else is treated as noise and shown only with verbose mode: a
plain `NXDOMAIN` (no answer section) is almost always a historical name from
passive DNS that simply no longer exists and carries no takeover risk, and
other `SERVFAIL`s (with their EDE text), timeouts and odd rcodes are
resolution noise rather than findings.

Because the dangling-NS detection relies on Extended DNS Errors, the resolver
must support EDE. The default resolver is therefore **1.1.1.1** (Cloudflare),
which does. Lookups are issued concurrently via dnspython's async interface.

## Input format and deduplication

The input file has one entry per line. Each line may be either:

 * a bare hostname — `www.example.com` (with or without a trailing dot), or
 * a DNS resource record — `www  3600  IN  A  192.0.2.1`, in which case only
   the **owner name** (the first field) is used.

Lines beginning with `;`, `#` or `$` (zone-file directives), blank lines, and
lines that start with whitespace (zone-file owner-inheritance, which cannot be
resolved out of context) are ignored. A `;` also ends an inline comment.

Every name is canonicalized to a lowercase, absolute FQDN before checking, so
that names written in different forms deduplicate correctly:

 * an absolute name (trailing dot) is taken as-is;
 * a relative name is qualified with `--origin` — unless it already ends in the
   origin, so `www` and `www.example.com` both collapse to
   `www.example.com.` rather than the latter doubling up to
   `www.example.com.example.com.`;
 * without `--origin`, a relative name is simply made absolute as written.

A name listed more than once — or once as a hostname and once as an RR owner —
is checked only once.

## Requirements

 * [Python](https://www.python.org/) >= 3.9
 * [dnspython](https://www.dnspython.org/) >= 2.3 (for EDE support)

Install the dependencies, ideally into a virtualenv:

```sh
pip install -r requirements.txt
```

## Usage

```
subdomain-check INFILE [OPTIONS]

  INFILE                    text file with one hostname (or DNS RR) per line

OPTIONS:
  -o, --origin ORIGIN       domain used to qualify relative names
                            (e.g. example.com)
  -r, --resolver ADDRESS    recursive resolver IP, must support EDE
                            (default: 1.1.1.1)
  -t, --timeout SECONDS     DNS query timeout (default: 3.0)
  -c, --concurrency N       max concurrent DNS lookups (default: 32)
  -v, --verbose             verbose debug output, including each DNS name
                            as it is looked up
  -h, --help                show help and exit
```

Example:

```sh
subdomain-check hostnames.txt -o example.com
```

## Tests

Install the development dependencies and run the suite with pytest:

```sh
pip install -r requirements-dev.txt
pytest
```

## License

Licensed under the terms of the [MIT License](https://en.wikipedia.org/wiki/MIT_License).
