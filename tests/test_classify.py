"""Tests for the response classifier (dangling CNAME / NS detection)."""
from __future__ import annotations

import dns.edns
import dns.message
import dns.rcode
import dns.rrset


def _response(rcode, *, answer=None, ede=None):
    query = dns.message.make_query("www.example.com.", "A")
    resp = dns.message.make_response(query)
    resp.set_rcode(rcode)
    if ede is not None:
        resp.use_edns(0, options=[dns.edns.EDEOption(ede)])
    if answer is not None:
        resp.answer.append(answer)
    return resp


def test_noerror_is_ok(sc):
    assert sc.classify_response(_response(dns.rcode.NOERROR)) == ("ok", None)


def test_nxdomain_without_answer(sc):
    status, _ = sc.classify_response(_response(dns.rcode.NXDOMAIN))
    assert status == "nxdomain"


def test_nxdomain_with_cname_is_dangling_cname(sc):
    cname = dns.rrset.from_text(
        "www.example.com.", 300, "IN", "CNAME", "gone.example.net."
    )
    status, detail = sc.classify_response(
        _response(dns.rcode.NXDOMAIN, answer=cname)
    )
    assert status == "dangling_cname"
    assert "www.example.com." in detail
    assert "gone.example.net." in detail


def test_servfail_with_ede22_is_dangling_ns(sc):
    status, detail = sc.classify_response(
        _response(dns.rcode.SERVFAIL, ede=22)
    )
    assert status == "dangling_ns"
    assert "EDE 22 No Reachable Authority" in detail


def test_servfail_with_other_ede(sc):
    status, detail = sc.classify_response(
        _response(dns.rcode.SERVFAIL, ede=23)
    )
    assert status == "servfail"
    assert "EDE 23 Network Error" in detail


def test_servfail_without_ede(sc):
    assert sc.classify_response(_response(dns.rcode.SERVFAIL)) == ("servfail", None)


def test_other_rcode(sc):
    status, detail = sc.classify_response(_response(dns.rcode.REFUSED))
    assert status == "other"
    assert "REFUSED" in detail
