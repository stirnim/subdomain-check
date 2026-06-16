"""Tests for the hostname/RR list parser and name canonicalization."""
from __future__ import annotations


def test_normalize_qualifies_relative(sc):
    assert sc.normalize_name("www", "example.com") == "www.example.com."


def test_normalize_absolute_left_as_is(sc):
    assert sc.normalize_name("www.example.com.", "example.com") == "www.example.com."


def test_normalize_does_not_double_origin(sc):
    # "www.example.com" already carries the origin, so it must not become
    # www.example.com.example.com.
    assert sc.normalize_name("www.example.com", "example.com") == "www.example.com."


def test_normalize_apex_at_sign(sc):
    assert sc.normalize_name("@", "example.com") == "example.com."
    assert sc.normalize_name("@", None) is None


def test_normalize_without_origin_makes_absolute(sc):
    assert sc.normalize_name("www.example.net", None) == "www.example.net."


def test_normalize_is_case_insensitive(sc):
    assert sc.normalize_name("WWW.Example.COM.", "example.com") == "www.example.com."


def test_parse_picks_owner_from_rr_lines(sc, tmp_path):
    f = tmp_path / "hosts.txt"
    f.write_text(
        "www\n"
        "mail.example.com.\t3600\tIN\tA\t192.0.2.1\n"
        "ftp 3600 IN CNAME some.target.example.net.\n"
    )
    assert sc.parse_hostname_file(f, "example.com") == [
        "www.example.com.",
        "mail.example.com.",
        "ftp.example.com.",
    ]


def test_parse_deduplicates_across_formats(sc, tmp_path):
    # The same name as a bare hostname, an FQDN and an RR owner collapses to one.
    f = tmp_path / "hosts.txt"
    f.write_text(
        "www\n"
        "www.example.com\n"
        "www.example.com.\n"
        "www.example.com. IN A 192.0.2.1\n"
    )
    assert sc.parse_hostname_file(f, "example.com") == ["www.example.com."]


def test_parse_skips_comments_blanks_and_directives(sc, tmp_path):
    f = tmp_path / "hosts.txt"
    f.write_text(
        "; a comment\n"
        "# another comment\n"
        "$ORIGIN example.com.\n"
        "\n"
        "www  ; trailing comment\n"
        "   inherited.owner.example.com.\n"  # leading whitespace: owner omitted
    )
    assert sc.parse_hostname_file(f, "example.com") == ["www.example.com."]
