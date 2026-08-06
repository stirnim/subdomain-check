# subdomain-check

Takes a plain list of hostnames and reports the dangling ones, meaning names
whose DNS still points at a target that no longer exists. Whoever can register
or claim that missing target can hijack the traffic and the trust attached to
the name (dangling DNS / subdomain takeover).

This is the **offensive** counterpart to
[hostname-check](https://github.com/stirnim/hostname-check). It needs no access
to the zone: it works from any flat list of names you already have (passive DNS
feed, CT log scrape, inventory export, `dig` output, zone dump) and judges each
name by what the resolver returns. The **defensive** variant is
[hostname-check](https://github.com/stirnim/hostname-check), which walks a zone
you control (AXFR or zone file) and flags dangling and mistyped references from
the inside.

Background on the attack: *Breaking Security Controls Using Subdomain
Hijacking* (Daniel Stirnimann, BSides Zürich 2017,
[slides](https://bsideszh.ch/wp-content/uploads/2017/10/bsideszh-Daniel.pdf)).

## What it reports

Every unique name gets one `A` query against a recursive resolver. Two
responses are reported as findings:

 * **Dangling CNAME**: `NXDOMAIN` with a `CNAME` still in the answer section.
   The name itself is live and configured, only its target is gone. (Per
   RFC 6604 the `NXDOMAIN` refers to the last name in the chain.)
 * **Dangling NS**: `SERVFAIL` carrying Extended DNS Error
   **22 (No Reachable Authority)**. The name is a delegation whose
   authoritative name servers are unreachable, so a lame delegation and a
   prime takeover candidate.

Everything else is noise and only shown with `-v`. A plain `NXDOMAIN` without
an answer section is usually just a historical passive-DNS name with no
takeover risk; other `SERVFAIL`s (with their EDE text), timeouts and odd rcodes
are resolution failures, not findings.

Dangling-NS detection depends on Extended DNS Errors, so the resolver must
support EDE. The default is **1.1.1.1** (Cloudflare), which does. Lookups run
concurrently via dnspython's async interface.

## Input format

One entry per line, either:

 * a bare hostname, `www.example.com` (trailing dot optional), or
 * a DNS resource record, `www 3600 IN A 192.0.2.1`, of which only the
   **owner name** (first field) is used.

Ignored: blank lines, `$` directives, `;` and `#` comments (also inline), and
lines starting with whitespace, since zone-file owner inheritance cannot be
resolved out of context.

Names are canonicalized to lowercase absolute FQDNs, so different spellings of
the same name are checked only once:

 * absolute names (trailing dot) are taken as-is;
 * relative names are qualified with `--origin`, unless they already end in the
   origin, so `www` and `www.example.com` both collapse to
   `www.example.com.` instead of the latter becoming
   `www.example.com.example.com.`;
 * without `--origin`, a relative name is just made absolute as written.

## Requirements

 * [Python](https://www.python.org/) >= 3.9
 * [dnspython](https://www.dnspython.org/) >= 2.3 (for EDE support)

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

```
Dangling CNAME for shop.example.com.: target does not exist (NXDOMAIN; shop.example.com. -> example.myshopify.com.)
Dangling NS for old.example.com.: authorities unreachable (SERVFAIL; EDE 22 No Reachable Authority)
```

## Tests

```sh
pip install -r requirements-dev.txt
pytest
```

## License

Licensed under the terms of the [MIT License](https://en.wikipedia.org/wiki/MIT_License).
