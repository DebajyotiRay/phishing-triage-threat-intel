"""Tests for src/authentication.py (Phase 4, part A). Constructed and synthetic input only."""

from __future__ import annotations

import json
import random
import re
import sys
import time
from dataclasses import FrozenInstanceError, asdict
from pathlib import Path

import pytest

from src import dataset
from src.analyzer import analyze
from src.authentication import (
    DEFAULT_CONFIG,
    EVIDENCE_CLASSES,
    FAIL_RESULTS,
    AuthConfig,
    analyze_authentication,
)
from src.email_parser import parse_email

ROOT = Path(__file__).resolve().parents[1]
AUTH_SRC = ROOT / "src" / "authentication.py"

RECEIVED = "Received: from a.example (a.example [192.0.2.1]) by mx.example.net; Mon, 1 Jan 2026 00:00:00 +0000\n"
BASE = "From: Sam <sam@example.org>\nTo: you@example.net\nSubject: s\nDate: Mon, 1 Jan 2026 00:00:00 +0000\n"


def mail(top: str = "", rest: str = "", received: bool = True, base: str = BASE) -> bytes:
    return (top + (RECEIVED if received else "") + rest + base + "\nbody\n").encode()


def auth(top: str = "", rest: str = "", config: AuthConfig = DEFAULT_CONFIG, **kw):
    return analyze_authentication(parse_email(mail(top, rest, **kw)), config)


def ar(value: str) -> str:
    return "Authentication-Results: " + value + "\n"


SAMPLES = [(v, r) for v in dataset.VERSIONS for r in dataset.load_labels(v)["samples"]]
SAMPLE_BYTES = {(v, r["sample_id"]): (dataset.samples_path(v) / r["file"]).read_bytes() for v, r in SAMPLES}


# ----- agreement with the labelled dataset (consistency, not independent validation) ------------


@pytest.mark.parametrize("key", sorted(SAMPLE_BYTES))
def test_fixture_summary_and_findings_agree_with_labels(key):
    rec = next(r for v, r in SAMPLES if (v, r["sample_id"]) == key)
    report = analyze_authentication(parse_email(SAMPLE_BYTES[key]))
    assert {m: report.summary[m]["result"] for m in ("spf", "dkim", "dmarc")} == rec["expected_auth_claims"]
    mech = {"auth_fail_claimed", "auth_missing"}
    assert set(report.findings) == set(rec["expected_findings"]) & mech


def test_the_agreement_check_is_not_vacuous():
    reports = [analyze_authentication(parse_email(d)) for d in SAMPLE_BYTES.values()]
    results = {m: {r.summary[m]["result"] for r in reports} for m in ("spf", "dkim", "dmarc")}
    assert {"pass", "fail", "none", "softfail", "absent"} <= results["spf"]
    assert {"pass", "none", "absent"} <= results["dkim"]
    assert any("auth_fail_claimed" in r.findings for r in reports)
    assert any("auth_missing" in r.findings for r in reports)
    assert any(not r.findings for r in reports)


def test_no_claim_is_ever_independently_verified():
    for data in SAMPLE_BYTES.values():
        report = analyze_authentication(parse_email(data))
        assert all(c.evidence_class != "independently_verified" for c in report.claims)
        assert all(s.evidence_class != "independently_verified" for s in report.signatures)
    assert "independently_verified" in EVIDENCE_CLASSES  # reserved for part B


# ----- gaps found by the deliberate-breakage check ---------------------------------------------------


def test_an_invalid_result_is_kept_as_invalid_and_indeterminate_on_the_claim_itself():
    [c] = auth(ar("mx.example.net; spf=bogus")).claims
    assert (c.valid, c.result, c.evidence_class) == (False, "invalid", "missing_indeterminate")
    [d] = auth(ar("mx.good.example; spf=bogus"), config=TRUST).claims
    assert d.evidence_class == "missing_indeterminate"  # even a trusted receiver cannot make junk a result


def test_the_configured_trusted_names_are_matched_without_regard_to_case():
    cfg = AuthConfig(trusted_authserv_ids=frozenset({"MX.Good.Example"}))
    assert auth(ar("mx.good.example; spf=pass"), config=cfg).claims[0].evidence_class == "trusted_reported"


def test_any_aligned_pass_is_enough_for_claimed_aligned_pass():
    rep = auth(ar("mx.example.net; spf=pass smtp.mailfrom=other.example; dkim=pass header.d=example.org"))
    assert rep.alignment["claimed_aligned_pass"] == "yes"


def test_agent_identity_must_be_a_real_subdomain_of_the_signing_domain():
    tags = "v=1; a=rsa-sha256; d=example.org; i=@notexample.org; s=s; h=from; bh=x; b=y"
    assert "agent_identity_not_under_signing_domain" in auth("DKIM-Signature: " + tags + "\n").signatures[0].problems
    ok = "v=1; a=rsa-sha256; d=example.org; i=news@mail.example.org; s=s; h=from; bh=x; b=y"
    assert auth("DKIM-Signature: " + ok + "\n").signatures[0].problems == ()


def test_expiry_equal_to_the_signing_time_is_a_problem_and_later_is_not():
    base = "v=1; a=rsa-sha256; d=example.org; s=s; h=from; bh=x; b=y; t=100; x="
    assert "expires_before_signing_time" in auth("DKIM-Signature: " + base + "100\n").signatures[0].problems
    assert auth("DKIM-Signature: " + base + "101\n").signatures[0].problems == ()


def test_the_first_copy_of_a_repeated_tag_or_property_wins():
    sig = auth("DKIM-Signature: v=1; a=rsa-sha256; d=first.example; d=second.example; s=s; h=from; bh=x; b=y\n")
    assert sig.signatures[0].domain == "first.example"
    rep = auth(ar("mx.example.net; spf=pass smtp.mailfrom=a@first.example smtp.mailfrom=b@second.example"))
    assert rep.claims[0].identity_domain == "first.example"


def test_a_comment_separates_tokens_like_white_space():
    rep = auth(ar("mx.example.net; spf=pass(note)smtp.mailfrom=a@b.example"))
    assert rep.claims[0].result == "pass" and rep.claims[0].identity_domain == "b.example"
    assert rep.syntax_problems == ()


def test_quotes_around_a_property_value_are_removed():
    rep = auth(ar('mx.example.net; spf=pass smtp.mailfrom="a@b.example"'))
    assert rep.claims[0].identity_domain == "b.example"


def test_a_property_without_a_type_prefix_is_a_problem_and_is_not_stored():
    rep = auth(ar("mx.example.net; spf=pass foo=bar"))
    assert "authentication_results_bad_property" in rep.syntax_problems
    assert dict(rep.claims[0].properties) == {}


# ----- reading Authentication-Results -----------------------------------------------------------


@pytest.mark.parametrize("method,result", [
    (m, r)
    for m, rs in {
        "spf": ["none", "neutral", "pass", "policy", "fail", "softfail", "temperror", "permerror"],
        "dkim": ["none", "pass", "fail", "policy", "neutral", "temperror", "permerror"],
        "dmarc": ["none", "pass", "fail", "policy", "temperror", "permerror"],
    }.items()
    for r in rs
])
def test_every_valid_result_is_read(method, result):
    rep = auth(ar(f"mx.example.net; {method}={result}"))
    assert rep.summary[method]["result"] == result
    assert rep.claims[0].valid and rep.claims[0].evidence_class == "unverified_claim"


def test_upper_case_is_accepted():
    assert auth(ar("MX.Example.NET; SPF=PASS smtp.mailfrom=A@B.Example")).summary["spf"]["result"] == "pass"


def test_a_result_that_is_not_valid_for_the_method_is_indeterminate():
    rep = auth(ar("mx.example.net; dmarc=softfail; spf=bogus"))
    assert rep.summary["dmarc"] == {"result": "invalid", "evidence_class": "missing_indeterminate", "claims": 1, "conflict": False}
    assert rep.summary["spf"]["result"] == "invalid"
    assert {"dmarc_result_not_valid", "spf_result_not_valid"} <= set(rep.syntax_problems)
    assert "auth_missing" in rep.findings  # no valid claim
    assert "auth_fail_claimed" not in rep.findings  # an invalid result is not a failure claim


def test_none_and_empty_results_are_not_claims():
    assert auth(ar("mx.example.net; none")).claims == ()
    assert "auth_missing" in auth(ar("mx.example.net; none")).findings
    assert auth(ar("mx.example.net")).claims == ()


def test_version_number_after_the_receiver_is_accepted():
    rep = auth(ar("mx.example.net 1; spf=pass"))
    assert rep.claims[0].authserv_id == "mx.example.net" and rep.syntax_problems == ()


def test_bad_receiver_name_is_a_syntax_problem_and_claims_stay_unverified():
    rep = auth(ar("a b c; spf=pass"))
    assert "authentication_results_bad_authserv_id" in rep.syntax_problems
    assert rep.claims[0].evidence_class == "unverified_claim"


def test_a_single_token_that_is_not_a_host_name_is_a_bad_receiver():
    rep = auth(ar("mx@bad!; spf=pass"), config=AuthConfig(trusted_authserv_ids=frozenset({"mx@bad!"})))
    assert "authentication_results_bad_authserv_id" in rep.syntax_problems
    assert rep.claims[0].authserv_id == "" and rep.claims[0].evidence_class == "unverified_claim"


def test_comments_folding_and_quotes_are_handled():
    value = (
        "mx.example.net (Postfix; relay);\n\tspf=pass (domain of a@b.example designates 192.0.2.1; fail) "
        "smtp.mailfrom=a@b.example;\n\tdkim=fail reason=\"bad; sig (x)\" header.d=b.example"
    )
    rep = auth(ar(value))
    assert [(c.method, c.result) for c in rep.claims] == [("spf", "pass"), ("dkim", "fail")]
    assert rep.claims[0].identity_domain == "b.example"
    assert rep.syntax_problems == ()


def test_a_semicolon_or_claim_inside_a_comment_is_not_a_claim():
    rep = auth(ar("mx.example.net; spf=pass (x; dkim=pass; dmarc=pass)"))
    assert [c.method for c in rep.claims] == ["spf"]


def test_unbalanced_comment_or_quote_is_reported_not_fatal():
    rep = auth(ar("mx.example.net; spf=pass (never closed; dkim=pass"))
    assert "authentication_results_unbalanced_quote_or_comment" in rep.syntax_problems
    rep2 = auth(ar('mx.example.net; spf=pass reason="never closed; dkim=pass'))
    assert "authentication_results_unbalanced_quote_or_comment" in rep2.syntax_problems


def test_other_methods_are_listed_and_not_counted():
    rep = auth(ar("mx.example.net; arc=pass; iprev=pass policy.iprev=192.0.2.1; spf=pass"))
    assert rep.other_methods == ("arc", "iprev") and [c.method for c in rep.claims] == ["spf"]


def test_bad_entries_and_properties_are_problems_not_claims():
    rep = auth(ar("mx.example.net; junk; spf=pass nonsense smtp.mailfrom=a@b.example"))
    assert {"authentication_results_bad_result_entry", "authentication_results_bad_property"} <= set(rep.syntax_problems)
    assert rep.claims[0].identity_domain == "b.example"


def test_identity_domain_per_method():
    rep = auth(ar("mx.example.net; spf=pass smtp.mailfrom=<a@Mail.B.example>; dkim=pass header.i=@x.example; dmarc=pass header.from=o.example"))
    assert [(c.method, c.identity_domain) for c in rep.claims] == [
        ("spf", "mail.b.example"), ("dkim", "x.example"), ("dmarc", "o.example")]


def test_spf_falls_back_to_the_helo_domain_and_junk_gives_no_domain():
    assert auth(ar("mx.example.net; spf=pass smtp.helo=h.example")).claims[0].identity_domain == "h.example"
    assert auth(ar("mx.example.net; spf=pass smtp.mailfrom=not a host")).claims[0].identity_domain == ""


def test_long_property_values_are_capped():
    rep = auth(ar("mx.example.net; spf=pass smtp.mailfrom=" + "a" * 5000 + "@b.example"))
    assert all(len(v) <= DEFAULT_CONFIG.max_value_chars for _, v in rep.claims[0].properties)


# ----- Received-SPF -------------------------------------------------------------------------------


def test_received_spf_is_read_as_an_spf_claim():
    rep = auth("Received-SPF: softfail (mx.example.net: domain of transitioning) client-ip=192.0.2.9; "
               "envelope-from=a@b.example; helo=h.example; receiver=mx.example.net;\n")
    [c] = rep.claims
    assert (c.method, c.result, c.source, c.identity_domain, c.authserv_id) == ("spf", "softfail", "received-spf", "b.example", "mx.example.net")
    assert "auth_fail_claimed" in rep.findings and "auth_missing" not in rep.findings


def test_received_spf_with_an_unknown_result_is_indeterminate():
    rep = auth("Received-SPF: maybe client-ip=192.0.2.9\n")
    assert rep.claims[0].result == "invalid" and "spf_result_not_valid" in rep.syntax_problems
    assert "auth_missing" in rep.findings


# ----- evidence classes and provenance (SEC-05, AUTH-02) ---------------------------------------


TRUST = AuthConfig(trusted_authserv_ids=frozenset({"mx.good.example"}))


def test_by_default_every_claim_is_unverified():
    rep = auth(ar("mx.good.example; spf=pass; dkim=pass; dmarc=pass"))
    assert {c.evidence_class for c in rep.claims} == {"unverified_claim"}
    assert "no_claim_has_trusted_provenance" in rep.notes


def test_a_named_receiver_in_the_topmost_header_is_trusted():
    rep = auth(ar("mx.good.example; spf=pass; dmarc=pass"), config=TRUST)
    assert {c.evidence_class for c in rep.claims} == {"trusted_reported"}
    assert rep.summary["spf"]["evidence_class"] == "trusted_reported"
    assert "no_claim_has_trusted_provenance" not in rep.notes
    assert rep.trusted_authserv_ids == ("mx.good.example",)


def test_trust_matching_ignores_case():
    rep = auth(ar("MX.GOOD.Example; spf=pass"), config=TRUST)
    assert rep.claims[0].evidence_class == "trusted_reported"


def test_a_forged_header_naming_another_receiver_is_not_trusted():
    rep = auth(ar("mx.evil.example; spf=pass; dmarc=pass"), config=TRUST)
    assert {c.evidence_class for c in rep.claims} == {"unverified_claim"}


def test_a_header_below_a_received_header_is_not_trusted_even_with_a_trusted_name():
    rep = auth(top="", rest=ar("mx.good.example; spf=pass"), config=TRUST)
    assert rep.claims[0].evidence_class == "unverified_claim"
    assert "authentication_results_from_trusted_id_below_a_received_header" in rep.syntax_problems
    assert "authentication_results_repeat_from_trusted_id_not_trusted" not in rep.syntax_problems


def test_a_second_header_with_the_trusted_name_is_not_trusted():
    top = ar("mx.good.example; spf=fail") + ar("mx.good.example; spf=pass")
    rep = auth(top, config=TRUST)
    assert [c.evidence_class for c in rep.claims] == ["trusted_reported", "unverified_claim"]
    assert "authentication_results_repeat_from_trusted_id_not_trusted" in rep.syntax_problems
    assert "authentication_results_from_trusted_id_below_a_received_header" not in rep.syntax_problems
    assert rep.summary["spf"]["result"] == "fail"  # the trusted one wins
    assert "multiple_authentication_results_headers" in rep.notes


def test_a_trusted_header_with_no_received_header_at_all_counts_as_topmost():
    rep = auth(ar("mx.good.example; spf=pass"), config=TRUST, received=False)
    assert rep.claims[0].evidence_class == "trusted_reported"


def test_trusted_received_spf_needs_the_receiver_tag():
    named = auth("Received-SPF: pass receiver=mx.good.example; envelope-from=a@b.example\n", config=TRUST)
    anonymous = auth("Received-SPF: pass envelope-from=a@b.example\n", config=TRUST)
    assert named.claims[0].evidence_class == "trusted_reported"
    assert anonymous.claims[0].evidence_class == "unverified_claim"


def test_conflicting_results_in_one_class_are_flagged():
    rep = auth(ar("mx.a.example; spf=pass") + ar("mx.b.example; spf=fail"))
    assert rep.summary["spf"]["conflict"] is True and rep.summary["spf"]["result"] == "pass"  # topmost wins
    assert "auth_fail_claimed" in rep.findings  # any failed claim is still reported


# ----- DKIM-Signature ------------------------------------------------------------------------------

GOOD_SIG = ("DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.org; s=sel1; t=1700000000;\n"
            "\th=from:to:subject:date; bh=AAAA; b=BBBB\n")


def test_a_well_formed_signature_is_recorded_but_not_a_result():
    rep = auth(GOOD_SIG)
    [s] = rep.signatures
    assert (s.domain, s.selector, s.algorithm) == ("example.org", "sel1", "rsa-sha256")
    assert s.signed_headers == ("from", "to", "subject", "date") and s.covers_from is True
    assert s.problems == () and s.aligned_relaxed is True and s.aligned_strict is True
    assert s.evidence_class == "unverified_claim"
    assert rep.summary["dkim"]["result"] == "absent" and rep.claims == ()
    assert "dkim_signature_present_not_verified" in rep.notes
    assert "auth_missing" in rep.findings  # a signature is not a result


def test_signature_problems_are_named():
    cases = {
        "v=2; a=rsa-sha256; d=example.org; s=s; h=from; bh=x; b=y": "version_not_1",
        "v=1; a=rsa-sha256; d=example.org; h=from; bh=x; b=y": "missing_tag_s",
        "v=1; a=rsa-sha1; d=example.org; s=s; h=from; bh=x; b=y": "weak_algorithm_rsa_sha1",
        "v=1; a=md5-rot13; d=example.org; s=s; h=from; bh=x; b=y": "unknown_algorithm",
        "v=1; a=rsa-sha256; d=example.org; s=s; h=to:subject; bh=x; b=y": "from_header_not_signed",
        "v=1; a=rsa-sha256; d=not a host; s=s; h=from; bh=x; b=y": "domain_not_a_host_name",
        "v=1; a=rsa-sha256; d=example.org; i=@other.example; s=s; h=from; bh=x; b=y": "agent_identity_not_under_signing_domain",
        "v=1; a=rsa-sha256; d=example.org; s=s; h=from; bh=x; b=y; t=200; x=100": "expires_before_signing_time",
    }
    for tags, code in cases.items():
        rep = auth("DKIM-Signature: " + tags + "\n")
        assert code in rep.signatures[0].problems, (tags, rep.signatures[0].problems)
        assert "dkim_signature_has_syntax_or_policy_problems" in rep.notes


def test_body_length_limit_is_noted():
    rep = auth("DKIM-Signature: v=1; a=rsa-sha256; d=example.org; s=s; l=100; h=from; bh=x; b=y\n")
    assert rep.signatures[0].body_length_limited and "dkim_body_length_limit_in_use" in rep.notes


def test_signature_alignment_relaxed_and_strict():
    rep = auth("DKIM-Signature: v=1; a=rsa-sha256; d=mail.example.org; s=s; h=from; bh=x; b=y\n")
    s = rep.signatures[0]
    assert s.aligned_relaxed is True and s.aligned_strict is False
    other = auth("DKIM-Signature: v=1; a=rsa-sha256; d=other.example; s=s; h=from; bh=x; b=y\n").signatures[0]
    assert other.aligned_relaxed is False and other.aligned_strict is False


def test_a_dkim_pass_claim_with_no_matching_signature_is_noted_not_judged():
    rep = auth(ar("mx.example.net; dkim=pass header.d=example.org"))
    assert "dkim_pass_claimed_without_a_signature_header_for_that_domain" in rep.notes
    assert "auth_fail_claimed" not in rep.findings
    both = auth(ar("mx.example.net; dkim=pass header.d=example.org") + GOOD_SIG)
    assert "dkim_pass_claimed_without_a_signature_header_for_that_domain" not in both.notes


# ----- alignment as claimed ------------------------------------------------------------------------


def test_alignment_of_spf_and_dkim_claims_with_the_from_domain():
    rep = auth(ar("mx.example.net; spf=pass smtp.mailfrom=bounce.example.org; dkim=pass header.d=example.org; "
                  "dmarc=pass header.from=example.org"))
    a = rep.alignment
    assert a["from_domain"] == "example.org"
    assert a["spf"][0]["relaxed"] is True and a["spf"][0]["strict"] is False
    assert a["dkim"][0]["relaxed"] is True and a["dkim"][0]["strict"] is True
    assert a["dmarc"][0]["matches_from"] is True and a["claimed_aligned_pass"] == "yes"


def test_a_pass_that_is_not_aligned_is_reported_as_such():
    rep = auth(ar("mx.example.net; spf=pass smtp.mailfrom=other.example; dkim=pass header.d=third.example"))
    assert rep.alignment["claimed_aligned_pass"] == "no"


def test_alignment_is_indeterminate_without_a_pass_and_a_domain():
    assert auth(ar("mx.example.net; spf=fail smtp.mailfrom=other.example")).alignment["claimed_aligned_pass"] == "indeterminate"
    assert auth().alignment["claimed_aligned_pass"] == "indeterminate"
    assert auth(ar("mx.example.net; spf=pass")).alignment["claimed_aligned_pass"] == "indeterminate"


def test_a_dmarc_claim_about_another_from_domain_is_noted():
    rep = auth(ar("mx.example.net; dmarc=pass header.from=bank.example"))
    assert rep.alignment["dmarc"][0]["matches_from"] is False
    assert "dmarc_claim_names_a_different_from_domain" in rep.notes


def test_two_from_domains_make_alignment_unknown():
    base = "From: a@one.example, b@two.example\nTo: you@example.net\nSubject: s\n"
    rep = analyze_authentication(parse_email(mail(ar("mx.example.net; spf=pass smtp.mailfrom=one.example"), base=base)))
    assert rep.alignment["from_domain"] == "" and rep.alignment["spf"][0]["relaxed"] is None
    assert "more_than_one_from_domain_alignment_unknown" in rep.notes


def test_spf_domain_that_differs_from_return_path_is_noted():
    rest = "Return-Path: <bounce@rp.example>\n"
    rep = auth(ar("mx.example.net; spf=pass smtp.mailfrom=other.example"), rest)
    assert "spf_claim_domain_differs_from_return_path" in rep.notes


# ----- findings: observations, never verdicts -------------------------------------------------------


def test_the_failure_set_is_the_one_the_dataset_uses():
    assert FAIL_RESULTS == {"fail", "softfail", "permerror", "temperror"}


@pytest.mark.parametrize("result", ["fail", "softfail", "permerror", "temperror"])
def test_each_failure_result_sets_auth_fail_claimed(result):
    assert "auth_fail_claimed" in auth(ar(f"mx.example.net; spf={result}")).findings


def test_passes_and_none_set_no_failure_finding():
    rep = auth(ar("mx.example.net; spf=pass; dkim=none; dmarc=pass"))
    assert rep.findings == ()


def test_a_message_with_no_authentication_evidence_invents_nothing():
    rep = auth()
    assert rep.claims == () and rep.findings == ("auth_missing",)
    for m in ("spf", "dkim", "dmarc"):
        assert rep.summary[m] == {"result": "absent", "evidence_class": "missing_indeterminate", "claims": 0, "conflict": False}
    assert "authentication_results_header_absent" in rep.notes


def test_received_spf_alone_is_not_missing():
    rep = auth("Received-SPF: pass envelope-from=a@b.example\n")
    assert "auth_missing" not in rep.findings
    assert rep.summary["spf"]["result"] == "pass" and rep.summary["dkim"]["result"] == "absent"


def test_one_failure_does_not_flag_the_message_in_the_provisional_report():
    report = analyze(mail(ar("mx.example.net; spf=fail; dkim=fail; dmarc=fail")))
    assert report["authentication"]["findings"] == ["auth_fail_claimed"]
    assert report["provisional_flag"] == "no_rule_fired" and report["fired_rule_ids"] == []


# ----- limits, robustness, immutability --------------------------------------------------------------


def test_more_headers_than_the_limit_are_ignored_and_recorded():
    rep = auth("".join(ar("mx.example.net; spf=pass") for _ in range(30)))
    assert "max_headers_per_kind" in rep.limits_hit and len(rep.claims) == DEFAULT_CONFIG.max_headers_per_kind


def test_the_claim_limit_is_enforced():
    cfg = AuthConfig(max_claims=2)
    rep = auth(ar("mx.example.net; spf=pass; dkim=pass; dmarc=pass"), config=cfg)
    assert len(rep.claims) == 2 and "max_claims" in rep.limits_hit


def test_adversarial_headers_are_handled_quickly():
    big = 16000
    evil = ["(" * big, ")" * big, '"' * big, ";" * big, "a=" * (big // 2), "\\" * big, "( " * (big // 2)]
    top = "".join(ar("mx.example.net; spf=pass " + e) for e in evil)
    top += "".join("DKIM-Signature: " + e + "\n" for e in evil) + "".join("Received-SPF: " + e + "\n" for e in evil)
    start = time.monotonic()
    rep = auth(top)
    assert time.monotonic() - start < 3.0
    json.dumps(asdict(rep))


def test_random_headers_never_raise():
    rng = random.Random(11)
    alphabet = list('abcdefg=;()"\\ \t.-@/0123456789')
    for _ in range(300):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randrange(1, 300)))
        for name in ("Authentication-Results", "Received-SPF", "DKIM-Signature"):
            rep = auth(f"{name}: {text}\n")
            assert rep.summary["spf"]["result"] in {"absent", "invalid", "none", "neutral", "pass", "policy", "fail", "softfail", "temperror", "permerror"}


def test_a_segment_of_only_quotes_is_a_syntax_problem_not_a_crash():
    rep = auth(ar('mx.example.net; ""; spf=pass'))
    assert "authentication_results_bad_result_entry" in rep.syntax_problems
    assert [c.method for c in rep.claims] == ["spf"]


def test_reports_are_immutable_and_json_ready():
    rep = auth(ar("mx.example.net; spf=pass") + GOOD_SIG)
    with pytest.raises(FrozenInstanceError):
        rep.findings = ()  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        rep.claims[0].result = "fail"  # type: ignore[misc]
    json.dumps(rep.to_dict())


def test_analysis_is_deterministic():
    for data in SAMPLE_BYTES.values():
        p = parse_email(data)
        assert analyze_authentication(p) == analyze_authentication(p)


# ----- the report and the command --------------------------------------------------------------------


def test_every_fixture_report_has_an_authentication_section():
    for data in SAMPLE_BYTES.values():
        rep = analyze(data)
        a = rep["authentication"]
        assert set(a["summary"]) == {"spf", "dkim", "dmarc"}
        assert a["statement"].startswith("Read from the headers")
        json.dumps(rep)


def test_rejected_and_error_reports_have_no_authentication_section():
    assert analyze(b"")["authentication"] is None


def test_an_authentication_limit_makes_the_report_partial():
    rep = analyze(mail("".join(ar("mx.example.net; spf=pass") for _ in range(30))))
    assert rep["status"] == "partial" and rep["authentication"]["limits_hit"] == ["max_headers_per_kind"]


def test_the_trusted_option_reaches_the_report():
    rep = analyze(mail(ar("mx.good.example; spf=pass")), auth_config=TRUST)
    assert rep["authentication"]["claims"][0]["evidence_class"] == "trusted_reported"


def test_the_command_trusts_only_named_receivers(tmp_path, capsys):
    from src import triage

    path = tmp_path / "m.eml"
    path.write_bytes(mail(ar("mx.good.example; spf=pass")))
    assert triage.main([str(path)]) == 0
    assert json.loads(capsys.readouterr().out)["authentication"]["claims"][0]["evidence_class"] == "unverified_claim"
    assert triage.main([str(path), "--trusted-authserv", "MX.good.example"]) == 0
    assert json.loads(capsys.readouterr().out)["authentication"]["claims"][0]["evidence_class"] == "trusted_reported"
    assert triage.main([str(path), "--trusted-authserv", "bad host!"]) == 2
    assert "plain host names" in capsys.readouterr().err


# ----- offline, no files, no labels (behaviour and source) -------------------------------------------

_EVENTS: list[str] = []
_ACTIVE = [False]
_WATCHED = ("open", "socket.", "subprocess.", "os.system", "os.exec", "os.spawn", "os.posix_spawn", "ctypes.")


def _hook(event: str, args: tuple) -> None:
    if _ACTIVE[0] and event.startswith(_WATCHED):
        _EVENTS.append(event)


sys.addaudithook(_hook)


def test_authentication_analysis_opens_no_file_socket_or_program():
    parsed = [parse_email(d) for d in SAMPLE_BYTES.values()]
    for p in parsed:  # warm up
        analyze_authentication(p)
    _EVENTS.clear()
    _ACTIVE[0] = True
    try:
        for p in parsed:
            analyze_authentication(p)
    finally:
        _ACTIVE[0] = False
    assert _EVENTS == []


def test_scrambled_labels_change_nothing(monkeypatch):
    before = {k: analyze_authentication(parse_email(d)) for k, d in SAMPLE_BYTES.items()}

    def junk(*a, **k):
        raise AssertionError("the module touched the dataset")

    for name in ("load_labels", "load_split", "labels_path", "split_path", "samples_path", "joined_records"):
        monkeypatch.setattr(dataset, name, junk)
    assert before == {k: analyze_authentication(parse_email(d)) for k, d in SAMPLE_BYTES.items()}


ALLOWED_IMPORTS = {"__future__", "re", "dataclasses", ".email_parser", ".ioc_extractor"}
BANNED = ("open(", "subprocess", "socket", "import os", "from os", "pathlib", "urllib", "requests", "dns",
          "eval(", "exec(", "__import__", "pickle", "shutil", "tempfile", "ctypes", "src.dataset", ".dataset",
          "labels", "'verdict'", '"verdict"', "splits", "data/labels", "time.")


def _code() -> str:
    text = re.sub(r'""".*?"""', "", AUTH_SRC.read_text(encoding="utf-8"), flags=re.S)
    return "\n".join(line.split("  #")[0] for line in text.splitlines() if not line.lstrip().startswith("#"))


def test_only_allowed_modules_are_imported():
    imported = set(re.findall(r"^\s*(?:import|from)\s+([\w.]+)", AUTH_SRC.read_text(encoding="utf-8"), flags=re.M))
    assert imported <= ALLOWED_IMPORTS, imported - ALLOWED_IMPORTS


def test_no_network_dns_or_file_tokens_in_the_source():
    code = _code()
    assert [t for t in BANNED if t in code] == []


def test_the_module_imports_no_dns_or_signature_library():
    text = AUTH_SRC.read_text(encoding="utf-8")
    assert not re.search(r"^\s*(import|from)\s+(dns|dkim|spf|dnspython|pydkim|pyspf)\b", text, flags=re.M)


# ----- documentation matches the code ----------------------------------------------------------------


def test_documented_limits_match_the_code():
    doc = (ROOT / "docs" / "authentication.md").read_text(encoding="utf-8")
    table = dict(re.findall(r"^\|\s*`(max_\w+)`\s*\|\s*([\d_.,]+)\s*\|", doc, flags=re.M))
    fields = {k: v for k, v in asdict(DEFAULT_CONFIG).items() if k.startswith("max_")}
    assert set(table) == set(fields)
    for name, value in fields.items():
        assert float(table[name].replace(",", "")) == float(value), name


def test_documented_evidence_classes_match_the_code():
    doc = (ROOT / "docs" / "authentication.md").read_text(encoding="utf-8")
    for cls in EVIDENCE_CLASSES:
        assert f"`{cls}`" in doc
