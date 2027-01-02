"""Tests for the risk score (Phase 6, RISK-01 to RISK-07, milestone M2).

M2 in plain words: missing data never raises the score, and no indicator is counted twice.
Every message here is invented. Nothing touches the network or the label files.
"""

from __future__ import annotations

import copy
import json
from dataclasses import replace
from pathlib import Path

import pytest

from src.analyzer import analyze
from src.lookalike import DEFAULT_BRANDS, SYNTHETIC_BRANDS
from src.risk_scoring import (
    CATEGORIES,
    DEFAULT_POLICY,
    FAMILIES,
    GROUPS,
    RULE_SPECS,
    STATEMENT,
    Policy,
    PolicyError,
    language_facts,
    policy_from_dict,
    score_email,
    score_report,
)

ROOT = Path(__file__).resolve().parents[1]
SHA = "a" * 64
AUTH_BLOCK = (
    "Authentication-Results: mx.example.net; spf=pass smtp.mailfrom=sender.example; "
    "dkim=pass header.d=sender.example; dmarc=pass header.from=sender.example\r\n"
)


def eml(
    *,
    from_="Dana <dana@sender.example>",
    to="casey@example.net",
    return_path=None,
    reply_to=None,
    auth=AUTH_BLOCK,
    body="Hello, the meeting moved to Friday.\r\n",
    html=None,
    attachment=None,
    subject="Hello",
) -> bytes:
    h = []
    if return_path:
        h.append(f"Return-Path: <{return_path}>")
    h.append("Received: from mail.sender.example (mail.sender.example [203.0.113.5]) by mx.example.net with ESMTP id 1; Tue, 01 Dec 2026 09:00:00 +0000")
    if auth:
        h.append(auth.strip())
    h += [f"From: {from_}", f"To: {to}", f"Subject: {subject}", "Date: Tue, 01 Dec 2026 09:00:00 +0000", "Message-ID: <1@sender.example>", "MIME-Version: 1.0"]
    if reply_to:
        h.append(f"Reply-To: {reply_to}")
    if attachment or html:
        b = "BOUND"
        h.append(f'Content-Type: multipart/mixed; boundary="{b}"')
        parts = [f"--{b}\r\nContent-Type: text/plain; charset=us-ascii\r\n\r\n{body}"]
        if html:
            parts.append(f"--{b}\r\nContent-Type: text/html; charset=us-ascii\r\n\r\n{html}\r\n")
        if attachment:
            parts.append(
                f'--{b}\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename="{attachment}"\r\n'
                "Content-Transfer-Encoding: base64\r\n\r\nU1lOVEhFVElD\r\n"
            )
        return ("\r\n".join(h) + "\r\n\r\n" + "".join(parts) + f"--{b}--\r\n").encode()
    h.append('Content-Type: text/plain; charset="us-ascii"')
    return ("\r\n".join(h) + "\r\n\r\n" + body).encode()


def fake_report(**ind) -> dict:
    """A minimal triage report, so that one rule at a time can be driven."""
    indicators = {
        "urls": [], "link_pairs": [], "hostnames": [], "ips": [], "email_addresses": [], "attachments": [],
        "unusual_schemes": [], "from_registered_domain": "sender.example", "return_path_registered_domain": "",
        "return_path_is_bulk_service": False, "findings": [],
    }
    indicators.update(ind)
    return {"status": "ok", "input": {"sha256": SHA}, "indicators": indicators, "authentication": {"claims": []}}


def claim(result="pass", method="spf", evidence="unverified_claim", valid=True):
    return {"method": method, "result": result, "valid": valid, "evidence_class": evidence}


def url(host="a.example", rd=None, **kw):
    d = {"url": f"https://{host}/", "host": host, "registered_domain": rd or host, "scheme": "https", "has_userinfo": False, "has_query": False}
    d.update(kw)
    return d


def ti(*lookups, sha=SHA):
    return {"input": {"sha256": sha}, "lookups": [dict(x) for x in lookups]}


def look(status, value="bad.example", kind="domain", provider="virustotal", **kw):
    d = {"status": status, "indicator": value, "indicator_type": kind, "provider": provider}
    d.update(kw)
    return d


def by_id(report):
    return {r["rule_id"]: r for r in report["rules"]}


LANG_ALL = {"text_available": True, "urgency": 0, "credential": 0, "payment": 0}


# ----- structure and statement ---------------------------------------------------------------


def test_report_has_every_required_part():
    r = score_email(eml())
    for key in (
        "score", "category", "reasons", "supporting_indicators", "missing_evidence", "threat_intel",
        "recommended_action", "statement", "formula", "policy", "rules", "groups", "evidence_coverage", "limitations",
    ):
        assert key in r
    assert r["category"] in CATEGORIES
    assert r["statement"] == STATEMENT
    assert "not a probability" in r["statement"]
    assert "triage aid" in r["statement"]


def test_statement_never_calls_the_score_calibrated_or_a_probability_of_phishing():
    low = STATEMENT.lower()
    assert "not a probability" in low
    assert "not been statistically calibrated" in low


def test_every_rule_appears_in_every_report_in_a_fixed_order():
    ids = [s.rule_id for s in RULE_SPECS]
    for data in (eml(), eml(attachment="a.pdf.exe")):
        assert [r["rule_id"] for r in score_email(data)["rules"]] == ids


def test_report_is_deterministic_and_json_safe():
    a = score_email(eml(attachment="invoice.pdf.exe"))
    b = score_email(eml(attachment="invoice.pdf.exe"))
    assert a == b
    assert json.loads(json.dumps(a)) == a


def test_score_is_an_int_within_range():
    r = score_email(eml(attachment="invoice.pdf.exe", reply_to="x@other.example", return_path="b@third.example"))
    assert isinstance(r["score"], int) and 0 <= r["score"] <= r["score_max"]


def test_report_never_contains_message_text_subject_or_display_name():
    data = eml(
        from_='"Zebra Quokka" <dana@sender.example>',
        subject="Zygomorphic secret subject",
        body="Please verify your password, Xylophone9 immediately. The wire transfer is urgent.\r\n",
    )
    dump = json.dumps(score_email(data))
    for secret in ("Zebra", "Quokka", "Zygomorphic", "Xylophone9", "wire transfer is urgent"):
        assert secret not in dump
    assert "text not stored" in dump


# ----- rule documentation (RISK-02) ------------------------------------------------------------


def test_every_rule_is_documented_in_the_code_and_the_methodology_file():
    doc = (ROOT / "docs" / "risk_scoring.md").read_text(encoding="utf-8")
    assert len({s.rule_id for s in RULE_SPECS}) == len(RULE_SPECS)
    for s in RULE_SPECS:
        for field_ in ("detects", "why", "evidence_required", "limitations", "false_positives"):
            assert getattr(s, field_).strip(), (s.rule_id, field_)
        assert s.group in GROUPS
        assert s.weight >= 0 and s.max_count >= 1
        assert s.rule_id in doc and s.name in doc


def test_default_policy_covers_every_rule_and_group():
    assert set(DEFAULT_POLICY.weights) == {s.rule_id for s in RULE_SPECS}
    assert set(DEFAULT_POLICY.group_caps) == set(GROUPS)
    assert DEFAULT_POLICY.describe()["weights"]["RS-11"] == 25


def test_no_weight_is_negative_so_nothing_can_lower_a_score():
    assert all(w >= 0 for w in DEFAULT_POLICY.weights.values())
    assert all(w >= 0 for w in DEFAULT_POLICY.lookalike_kind_weights.values())


def test_docs_state_the_same_weights_and_thresholds_as_the_code():
    doc = (ROOT / "docs" / "risk_scoring.md").read_text(encoding="utf-8")
    assert f"medium_at = {DEFAULT_POLICY.medium_at}" in doc
    assert f"high_at = {DEFAULT_POLICY.high_at}" in doc
    for s in RULE_SPECS:
        row = [line for line in doc.splitlines() if line.startswith(f"| {s.rule_id} ")]
        assert row, s.rule_id
        assert f"| {s.weight:g} |" in row[0], s.rule_id


# ----- the formula and the categories --------------------------------------------------------


def test_single_rule_points_equal_weight():
    r = score_report(fake_report(attachments=[{"sha256": "b" * 64, "risky_extension": True, "double_extension": False, "hidden_characters": False}]))
    assert by_id(r)["RS-11"]["state"] == "fired"
    assert r["score"] == 25


def test_score_is_sum_of_reason_points_when_no_group_is_capped():
    r = score_email(eml(attachment="invoice.pdf.exe", reply_to="x@other.example"))
    assert not any(g["capped"] for g in r["groups"])
    assert r["score"] == round(sum(x["points"] for x in r["reasons"]))


def test_reason_points_add_up_to_the_score_even_when_a_group_is_capped():
    urls = [url("1.2.3.4", "", has_query=True, has_userinfo=True)]
    rep = fake_report(urls=urls, unusual_schemes=["data"], link_pairs=[{"mismatch": True, "text_host": "a.example", "href_host": "b.example", "text_host_defanged": "a[.]example", "href_host_defanged": "b[.]example"}])
    r = score_report(rep)
    link = next(g for g in r["groups"] if g["group"] == "link")
    assert link["capped"] and link["points_applied"] == 30
    assert round(sum(x["points"] for x in r["reasons"])) == r["score"]


@pytest.mark.parametrize("score_points,expected", [(0, "low"), (19, "low"), (20, "medium"), (44, "medium"), (45, "high"), (100, "high")])
def test_category_thresholds_at_the_boundaries(score_points, expected):
    # drive the score exactly with one rule whose weight is set to the wanted number
    pol = policy_from_dict({"weights": {"RS-11": score_points}, "group_caps": {"attachment": 100}, "min_checked_families": 0})
    rep = fake_report(attachments=[{"sha256": "b" * 64, "risky_extension": True}])
    r = score_report(rep, policy=pol)
    assert r["score"] == score_points
    assert r["category"] == expected


def test_thresholds_are_configurable():
    pol = policy_from_dict({"medium_at": 5, "high_at": 10, "min_checked_families": 0})
    rep = fake_report(urls=[url(has_query=True)], link_pairs=[])
    assert score_report(rep, policy=pol)["category"] == "low"  # 2 points
    rep2 = fake_report(urls=[url(has_query=True, has_userinfo=True)])
    assert score_report(rep2, policy=pol)["category"] == "high"  # 2 + 15 in a group capped at 30


def test_score_is_limited_to_max_score():
    caps = {g: 30 for g in GROUPS}
    pol = policy_from_dict({"max_score": 30, "medium_at": 10, "high_at": 20, "weights": {"RS-11": 30, "RS-14": 30}, "group_caps": caps})
    rep = fake_report(attachments=[{"sha256": "b" * 64, "risky_extension": True}])
    r = score_report(rep, enrichment=ti(look("detections_found")), policy=pol)
    assert r["score"] == 30


def test_a_fully_loaded_message_cannot_exceed_100():
    rep = fake_report(
        urls=[url("1.2.3.4", "", has_query=True, has_userinfo=True), url("paypa1.com")],
        link_pairs=[{"mismatch": True, "text_host": "a.example", "href_host": "b.example"}],
        unusual_schemes=["data"],
        attachments=[{"sha256": "b" * 64, "risky_extension": True}],
        email_addresses=[{"address": "x@y.example", "registered_domain": "y.example", "sources": ["Reply-To"]}],
        return_path_registered_domain="other.example",
        findings=["sender_returnpath_mismatch", "reply_to_differs_from_from"],
        from_registered_domain="paypa1.com",
    )
    rep["authentication"]["claims"] = [claim("fail", "dmarc", "trusted_reported")]
    extras = {"display_name": {"brands": ["paypal"], "shows_other_address": True}, "language": {"text_available": True, "urgency": 3, "credential": 3, "payment": 3}}
    r = score_report(rep, extras=extras, enrichment=ti(look("detections_found"), look("detections_found", "c.example")))
    assert r["score"] <= 100
    assert r["category"] == "high"


# ----- M2, part 1: missing data never raises the score (RISK-04) --------------------------------


FAILURES = ["api_error", "rate_limited", "missing_key", "not_eligible", "not_queried", "no_report_found"]


@pytest.mark.parametrize("status", FAILURES + ["zero_detections", "records_found"])
def test_a_lookup_that_is_not_a_detection_never_changes_the_score(status):
    data = eml(attachment="invoice.pdf.exe", reply_to="x@other.example")
    rep = analyze(data)
    sha = rep["input"]["sha256"]
    without = score_report(rep)["score"]
    with_ = score_report(rep, enrichment=ti(look(status), look(status, "c" * 64, "file_sha256"), sha=sha))["score"]
    assert with_ == without


@pytest.mark.parametrize("status", FAILURES)
def test_failed_lookups_are_listed_as_missing_evidence_not_as_risk(status):
    rep = analyze(eml())
    r = score_report(rep, enrichment=ti(look(status), sha=rep["input"]["sha256"]))
    assert r["score"] == 0
    assert any(m["kind"] == "threat_intel" for m in r["missing_evidence"])
    assert by_id(r)["RS-14"]["state"] != "fired"


def test_removing_authentication_headers_never_raises_the_score():
    with_auth = score_email(eml(attachment="a.pdf.exe"))
    without = score_email(eml(attachment="a.pdf.exe", auth=""))
    assert without["score"] <= with_auth["score"]
    assert any(m["kind"] == "authentication" for m in without["missing_evidence"])
    assert by_id(without)["RS-12"]["state"] == "not_applicable"


def test_missing_authentication_alone_is_not_high_risk():
    r = score_email(eml(auth=""))
    assert r["score"] == 0
    assert r["category"] != "high"


def test_a_message_with_no_links_attachments_or_headers_scores_zero_and_is_inconclusive():
    r = score_email(b"From: a@sender.example\r\nSubject: x\r\n\r\nhi\r\n")
    assert r["score"] == 0
    assert r["category"] == "inconclusive"
    assert len(r["missing_evidence"]) >= 3


def test_no_enrichment_is_reported_and_scores_zero():
    r = score_email(eml())
    assert r["threat_intel"]["status"] == "not_provided"
    assert by_id(r)["RS-14"]["state"] == "not_applicable"


def test_every_input_removed_in_turn_never_raises_the_score():
    """Monotonic check: take a loaded message, remove one kind of information at a time."""
    full = fake_report(
        urls=[url(has_query=True)],
        link_pairs=[{"mismatch": True, "text_host": "a.example", "href_host": "b.example"}],
        attachments=[{"sha256": "b" * 64, "risky_extension": True}],
        email_addresses=[{"address": "x@y.example", "registered_domain": "y.example", "sources": ["Reply-To"]}],
        findings=["reply_to_differs_from_from"],
    )
    full["authentication"]["claims"] = [claim("fail")]
    extras = {"display_name": {"brands": [], "shows_other_address": False}, "language": {"text_available": True, "urgency": 1, "credential": 0, "payment": 0}}
    base = score_report(full, extras=extras)["score"]
    assert base > 0
    variants = []
    for key, empty in (("urls", []), ("link_pairs", []), ("attachments", []), ("email_addresses", []), ("findings", []), ("from_registered_domain", "")):
        v = copy.deepcopy(full)
        v["indicators"][key] = empty
        variants.append((v, extras))
    v = copy.deepcopy(full)
    v["authentication"] = {}
    variants.append((v, extras))
    variants.append((full, None))
    variants.append((full, {"language": {"text_available": False}}))
    for rep, ex in variants:
        assert score_report(rep, extras=ex)["score"] <= base


def test_rejected_or_broken_input_is_inconclusive_with_no_score():
    for data in (b"", b"\x00" * 10):
        r = score_email(data)
        if r["status"] in ("rejected", "error"):
            assert r["score"] is None and r["category"] == "inconclusive"
    r = score_report({"status": "rejected", "input": {"sha256": None}})
    assert r["score"] is None and r["category"] == "inconclusive"
    assert r["missing_evidence"]


@pytest.mark.parametrize("bad", [None, 5, "text", [], {}, {"status": "ok"}, {"status": "ok", "indicators": 5}, {"status": "ok", "indicators": {"urls": 5}}])
def test_score_report_never_raises_on_garbage(bad):
    r = score_report(bad)  # type: ignore[arg-type]
    assert r["category"] == "inconclusive" or r["score"] is not None
    assert r["statement"] == STATEMENT
    json.dumps(r)


def test_partial_parse_with_a_low_score_is_inconclusive_but_never_downgrades_a_higher_one():
    rep = fake_report()
    rep["status"] = "partial"
    r = score_report(rep, policy=replace(DEFAULT_POLICY, min_checked_families=0))
    assert r["category"] == "inconclusive"
    assert any("size or time limit" in x for x in r["category_reasons"])
    rep2 = fake_report(attachments=[{"sha256": "b" * 64, "risky_extension": True}])
    rep2["status"] = "partial"
    assert score_report(rep2)["category"] == "medium"


def test_inconclusive_needs_too_little_evidence_not_a_low_score_alone():
    # three families checked (sender, links, attachments) -> low, not inconclusive
    rep = fake_report(urls=[url()], attachments=[{"sha256": "b" * 64}])
    r = score_report(rep)
    assert len(r["evidence_coverage"]["checked"]) == 3
    assert r["category"] == "low"
    # two families -> inconclusive
    rep = fake_report(urls=[url()])
    assert score_report(rep)["category"] == "inconclusive"


def test_evidence_families_are_all_named():
    r = score_report(fake_report())
    assert set(r["evidence_coverage"]["checked"]) | set(r["evidence_coverage"]["not_checked"]) == set(FAMILIES)


# ----- M2, part 2: no indicator is counted twice -----------------------------------------------


def test_the_same_link_domain_in_many_links_counts_once():
    one = score_report(fake_report(urls=[url("rnicrosoft.com")]))
    many = score_report(fake_report(urls=[url("rnicrosoft.com", path_marker=i) for i in range(5)]))
    assert one["score"] == many["score"]
    assert by_id(many)["RS-05"]["distinct_indicators"] == 1


def test_sender_domain_is_not_counted_again_as_a_link_domain():
    rep = fake_report(from_registered_domain="rnicrosoft.com", urls=[url("rnicrosoft.com")])
    r = score_report(rep)
    assert by_id(r)["RS-04"]["state"] == "fired"
    assert by_id(r)["RS-05"]["state"] == "not_fired"
    assert r["score"] == 30


def test_two_look_alike_link_domains_are_capped_by_max_count_and_group_cap():
    rep = fake_report(urls=[url("rnicrosoft.com"), url("paypa1.com"), url("g00gle.com"), url("amazom.com")])
    r = score_report(rep)
    assert by_id(r)["RS-05"]["distinct_indicators"] == 2
    lookalike = next(g for g in r["groups"] if g["group"] == "lookalike")
    assert lookalike["points_applied"] <= 35


def test_look_alike_sender_and_link_together_stay_under_the_group_cap():
    rep = fake_report(from_registered_domain="rnicrosoft.com", urls=[url("paypa1.com"), url("g00gle.com")])
    r = score_report(rep)
    assert r["score"] <= 35


def test_a_trusted_failure_replaces_the_unverified_failure_rule():
    rep = fake_report()
    rep["authentication"]["claims"] = [claim("fail", "spf", "trusted_reported"), claim("fail", "dkim", "unverified_claim")]
    r = score_report(rep)
    rules = by_id(r)
    assert rules["RS-13"]["state"] == "fired" and rules["RS-12"]["state"] == "not_fired"
    assert r["score"] == 12


def test_several_failed_checks_count_once():
    rep = fake_report()
    rep["authentication"]["claims"] = [claim("fail", "spf"), claim("fail", "dkim"), claim("softfail", "dmarc")]
    assert score_report(rep)["score"] == 4


def test_a_pass_is_never_subtracted_and_adds_nothing():
    rep = fake_report()
    rep["authentication"]["claims"] = [claim("pass", "spf"), claim("pass", "dkim"), claim("pass", "dmarc")]
    assert score_report(rep)["score"] == 0
    rep["authentication"]["claims"] = [claim("fail", "spf"), claim("pass", "dkim"), claim("pass", "dmarc")]
    assert score_report(rep)["score"] == 4


def test_invalid_claims_are_ignored():
    rep = fake_report()
    rep["authentication"]["claims"] = [claim("fail", valid=False)]
    r = score_report(rep)
    assert r["score"] == 0 and by_id(r)["RS-12"]["state"] == "not_applicable"


def test_same_indicator_flagged_by_two_services_counts_once():
    one = score_report(fake_report(), enrichment=ti(look("detections_found", provider="virustotal")))
    two = score_report(fake_report(), enrichment=ti(look("detections_found", provider="virustotal"), look("detections_found", provider="abuseipdb")))
    assert one["score"] == two["score"] == 25
    assert by_id(two)["RS-14"]["distinct_indicators"] == 1


def test_two_distinct_flagged_indicators_count_twice_up_to_the_cap():
    r = score_report(fake_report(), enrichment=ti(look("detections_found", "a.example"), look("detections_found", "b.example"), look("detections_found", "c.example")))
    assert by_id(r)["RS-14"]["distinct_indicators"] == 3
    assert r["score"] == 40  # 2 x 25 = 50 is limited by the group cap of 40


def test_threat_intel_on_an_attachment_and_its_risky_name_are_different_evidence():
    rep = fake_report(attachments=[{"sha256": "b" * 64, "risky_extension": True}])
    r = score_report(rep, enrichment=ti(look("detections_found", "b" * 64, "file_sha256")))
    assert r["score"] == 50  # name heuristic (25) + outside reputation (25): separate groups


def test_link_oddities_stay_in_one_group():
    urls = [url("1.2.3.4", "", has_query=True, has_userinfo=True)]
    r = score_report(fake_report(urls=urls, unusual_schemes=["data"]))
    link = next(g for g in r["groups"] if g["group"] == "link")
    assert link["points_before_cap"] == 15 + 10 + 5 + 2 and link["points_applied"] == 30


def test_language_groups_together_and_cannot_reach_medium_alone():
    extras = {"language": {"text_available": True, "urgency": 5, "credential": 5, "payment": 5}}
    r = score_report(fake_report(), extras=extras, policy=replace(DEFAULT_POLICY, min_checked_families=0))
    assert r["score"] == 12
    assert r["category"] == "low"


def test_each_language_family_fires_at_most_once():
    extras = {"language": {"text_available": True, "urgency": 7, "credential": 0, "payment": 0}}
    assert score_report(fake_report(), extras=extras)["score"] == 4


# ----- individual rules -------------------------------------------------------------------------


def test_return_path_rule_respects_the_bulk_service_flag():
    base = dict(return_path_registered_domain="mailer.example", findings=["sender_returnpath_mismatch"])
    assert by_id(score_report(fake_report(**base)))["RS-01"]["state"] == "fired"
    assert by_id(score_report(fake_report(return_path_is_bulk_service=True, **base)))["RS-01"]["state"] == "not_fired"
    assert by_id(score_report(fake_report()))["RS-01"]["state"] == "not_applicable"


def test_reply_to_rule():
    em = [{"address": "x@y.example", "registered_domain": "y.example", "sources": ["Reply-To"]}]
    r = score_report(fake_report(email_addresses=em, findings=["reply_to_differs_from_from"]))
    assert by_id(r)["RS-02"]["state"] == "fired" and r["score"] == 10
    assert by_id(score_report(fake_report(email_addresses=em)))["RS-02"]["state"] == "not_fired"


def test_display_name_rule_needs_the_raw_message_and_says_so_when_missing():
    r = score_report(fake_report())
    assert by_id(r)["RS-03"]["state"] == "not_applicable"
    assert any(m["kind"] == "display_name" for m in r["missing_evidence"])
    r2 = score_report(fake_report(), extras={"display_name": {"brands": ["paypal"], "shows_other_address": False}})
    assert by_id(r2)["RS-03"]["state"] == "fired" and r2["score"] == 10


def test_display_name_through_the_whole_pipeline():
    r = score_email(eml(from_='"PayPal Support" <help@mailer-service.example>'))
    assert by_id(r)["RS-03"]["state"] == "fired"
    r2 = score_email(eml(from_='"Dana Whitfield" <help@mailer-service.example>'))
    assert by_id(r2)["RS-03"]["state"] == "not_fired"


def test_lookalike_sender_kinds_have_their_own_weights():
    weights = {}
    for dom in ("paypa1.com", "paypall.com", "paypal-support.example"):
        r = score_report(fake_report(from_registered_domain=dom))
        weights[dom] = r["score"]
    assert weights == {"paypa1.com": 30, "paypall.com": 25, "paypal-support.example": 12}


def test_lookalike_of_the_recipient_domain():
    em = [{"address": "a@example-corp.com", "registered_domain": "example-corp.com", "sources": ["To"]}]
    r = score_report(fake_report(from_registered_domain="examp1e-corp.com", email_addresses=em))
    assert by_id(r)["RS-04"]["state"] == "fired" and r["score"] == 20


def test_brand_list_is_configurable():
    rep = fake_report(from_registered_domain="orchardcloud-hr.example")
    assert by_id(score_report(rep))["RS-04"]["state"] == "not_fired"
    pol = replace(DEFAULT_POLICY, brands=DEFAULT_BRANDS + SYNTHETIC_BRANDS)
    assert by_id(score_report(rep, policy=pol))["RS-04"]["state"] == "fired"


def test_ip_address_links_only_count_when_public():
    assert by_id(score_report(fake_report(urls=[url("8.8.8.8", "")])))["RS-08"]["state"] == "fired"
    assert by_id(score_report(fake_report(urls=[url("192.168.1.5", "")])))["RS-08"]["state"] == "not_fired"
    assert by_id(score_report(fake_report(urls=[url("10.0.0.1", "")])))["RS-08"]["state"] == "not_fired"


def test_no_links_makes_link_rules_not_applicable_and_missing():
    r = score_report(fake_report())
    for rid in ("RS-05", "RS-06", "RS-07", "RS-08", "RS-09", "RS-10"):
        assert by_id(r)[rid]["state"] == "not_applicable"
    assert any(m["kind"] == "links" for m in r["missing_evidence"])


def test_attachment_rule_through_the_whole_pipeline():
    assert by_id(score_email(eml(attachment="invoice.pdf.exe")))["RS-11"]["state"] == "fired"
    assert by_id(score_email(eml(attachment="notes.pdf")))["RS-11"]["state"] == "not_fired"
    assert by_id(score_email(eml()))["RS-11"]["state"] == "not_applicable"


def test_language_rules_through_the_whole_pipeline():
    bad = score_email(eml(body="URGENT: verify your password now or your account will be suspended. Use the wire transfer below.\r\n"))
    r = by_id(bad)
    assert r["RS-15"]["state"] == "fired" and r["RS-16"]["state"] == "fired" and r["RS-17"]["state"] == "fired"
    good = by_id(score_email(eml(body="Lunch on Thursday?\r\n")))
    assert good["RS-15"]["state"] == "not_fired"


def test_language_in_html_only_messages_is_read_too():
    r = score_email(eml(body="see html", html="<p>Please verify your account today</p>"))
    assert by_id(r)["RS-16"]["state"] == "fired"


def test_language_facts_counts_only_and_handles_empty():
    assert language_facts("")["text_available"] is False
    assert language_facts("   \n")["text_available"] is False
    facts = language_facts("Act now! Final notice. Verify your account.")
    assert facts["urgency"] == 2 and facts["credential"] == 1 and facts["payment"] == 0
    assert all(isinstance(v, (int, bool)) for v in facts.values())


@pytest.mark.parametrize("text", ["The schedule is attached.", "Thanks for your help yesterday.", "See you at the offsite.", "Invoice numbers are in the spreadsheet."])
def test_plain_business_text_fires_no_language_rule(text):
    facts = language_facts(text)
    assert facts["urgency"] == facts["credential"] == facts["payment"] == 0


def test_huge_text_is_cut_off_not_scanned_in_full():
    facts = language_facts("a" * 5_000_000 + " act now")
    assert facts["urgency"] == 0


# ----- threat-intel input handling ---------------------------------------------------------------


def test_detections_add_points_and_show_supporting_indicators():
    r = score_report(fake_report(), enrichment=ti(look("detections_found", "bad.example")))
    assert r["score"] == 25
    assert r["threat_intel"]["status"] == "detections_found"
    assert {"type": "domain", "value_defanged": "bad[.]example", "rule_ids": ["RS-14"]} in r["supporting_indicators"]


def test_synthetic_lookups_are_never_scored():
    r = score_report(fake_report(), enrichment=ti(look("detections_found", synthetic=True)))
    assert r["score"] == 0
    assert r["threat_intel"]["synthetic_ignored"] == 1
    assert any("synthetic" in m["detail"] for m in r["missing_evidence"])


def test_enrichment_for_another_message_is_ignored():
    r = score_report(fake_report(), enrichment=ti(look("detections_found"), sha="b" * 64))
    assert r["score"] == 0 and r["threat_intel"]["status"] == "not_for_this_message"


@pytest.mark.parametrize("bad", [{}, {"input": {"sha256": SHA}}, {"input": {"sha256": SHA}, "lookups": 5}, {"input": {"sha256": SHA}, "lookups": [1, None, "x", {"status": 5}, {}]}, 5, []])
def test_malformed_enrichment_never_raises_or_scores(bad):
    r = score_report(fake_report(), enrichment=bad)  # type: ignore[arg-type]
    assert r["score"] == 0
    json.dumps(r)


def test_only_status_and_indicator_identity_are_read_from_a_lookup():
    item = look("detections_found", detail={"malicious": 99, "anything": "else"}, note="ignored")
    a = score_report(fake_report(), enrichment=ti(item))["score"]
    item2 = look("detections_found", detail={})
    assert score_report(fake_report(), enrichment=ti(item2))["score"] == a


def test_unknown_status_is_not_scored():
    r = score_report(fake_report(), enrichment=ti(look("totally_new_status")))
    assert r["score"] == 0


def test_a_mix_of_failures_and_one_detection_scores_only_the_detection():
    r = score_report(fake_report(), enrichment=ti(look("api_error", "a.example"), look("rate_limited", "b.example"), look("detections_found", "c.example")))
    assert r["score"] == 25
    assert any("failed or were skipped" in m["detail"] for m in r["missing_evidence"])


# ----- policy -----------------------------------------------------------------------------------


def test_weight_zero_turns_a_rule_off():
    pol = policy_from_dict({"weights": {"RS-11": 0}})
    rep = fake_report(attachments=[{"sha256": "b" * 64, "risky_extension": True}])
    assert score_report(rep, policy=pol)["score"] == 0
    assert by_id(score_report(rep, policy=pol))["RS-11"]["state"] == "fired"  # still reported, just worth nothing


def test_group_cap_can_be_changed():
    pol = policy_from_dict({"group_caps": {"attachment": 10}})
    rep = fake_report(attachments=[{"sha256": "b" * 64, "risky_extension": True}])
    assert score_report(rep, policy=pol)["score"] == 10


def test_lookalike_kind_weights_and_link_factor_can_be_changed():
    pol = policy_from_dict({"lookalike_kind_weights": {"homoglyph_of_brand": 10}})
    assert score_report(fake_report(from_registered_domain="paypa1.com"), policy=pol)["score"] == 10
    pol = policy_from_dict({"link_lookalike_factor": 0.5})
    assert score_report(fake_report(urls=[url("paypa1.com")]), policy=pol)["score"] == 15


def test_rs04_weight_is_a_ceiling_on_the_kind_weight():
    pol = policy_from_dict({"weights": {"RS-04": 15}})
    assert score_report(fake_report(from_registered_domain="paypa1.com"), policy=pol)["score"] == 15


@pytest.mark.parametrize(
    "bad",
    [
        {"medium_at": 50, "high_at": 40},
        {"medium_at": 20, "high_at": 20},
        {"medium_at": 0},
        {"high_at": 101},
        {"max_score": 0},
        {"weights": {"RS-11": -1}},
        {"weights": {"RS-11": 101}},
        {"weights": {"RS-99": 1}},
        {"weights": {"RS-11": True}},
        {"weights": {"RS-11": "5"}},
        {"group_caps": {"nope": 1}},
        {"group_caps": {"link": -5}},
        {"lookalike_kind_weights": {"nope": 1}},
        {"link_lookalike_factor": 2},
        {"min_checked_families": 99},
        {"min_checked_families": -1},
        {"typo_key": 1},
        {"weights": 5},
    ],
)
def test_invalid_policies_are_refused(bad):
    with pytest.raises(PolicyError):
        policy_from_dict(bad)


def test_policy_from_non_mapping_is_refused():
    with pytest.raises(PolicyError):
        policy_from_dict([1, 2])  # type: ignore[arg-type]


def test_partial_policy_changes_only_what_it_names():
    pol = policy_from_dict({"weights": {"RS-11": 5}})
    assert pol.weights["RS-11"] == 5
    assert pol.weights["RS-06"] == DEFAULT_POLICY.weights["RS-06"]
    assert DEFAULT_POLICY.weights["RS-11"] == 25  # the default is not changed


def test_policy_is_described_in_every_report():
    r = score_report(fake_report(), policy=policy_from_dict({"policy_id": "mine", "medium_at": 10}))
    assert r["policy"]["policy_id"] == "mine" and r["policy"]["thresholds"]["medium_at"] == 10


def test_min_checked_families_is_configurable():
    pol = policy_from_dict({"min_checked_families": 1})
    assert score_report(fake_report(), policy=pol)["category"] == "low"


# ----- actions ------------------------------------------------------------------------------------


def test_every_category_has_a_distinct_action_and_low_is_not_a_clearance():
    actions = set()
    for points, cfg in ((0, {}), (20, {}), (45, {})):
        pol = policy_from_dict({"weights": {"RS-11": points}, "group_caps": {"attachment": 100}, "min_checked_families": 0})
        rep = fake_report(attachments=[{"sha256": "b" * 64, "risky_extension": True}])
        actions.add(score_report(rep, policy=pol)["recommended_action"])
    actions.add(score_report(fake_report())["recommended_action"])  # inconclusive
    assert len(actions) == 4
    low = score_report(fake_report(), policy=policy_from_dict({"min_checked_families": 0}))["recommended_action"]
    assert "not a clearance" in low


def test_the_high_action_says_not_to_click():
    pol = policy_from_dict({"weights": {"RS-11": 50}, "group_caps": {"attachment": 100}, "min_checked_families": 0})
    r = score_report(fake_report(attachments=[{"sha256": "b" * 64, "risky_extension": True}]), policy=pol)
    assert r["category"] == "high" and "Do not open" in r["recommended_action"]


# ----- supporting indicators are defanged ----------------------------------------------------------


def test_supporting_indicators_and_evidence_are_defanged():
    r = score_email(eml(attachment="invoice.pdf.exe", reply_to="x@other.example"))
    dump = json.dumps(r["supporting_indicators"]) + json.dumps([x["evidence"] for x in r["reasons"]])
    assert "other[.]example" in dump
    assert "other.example" not in dump
    assert "http://" not in dump and "https://" not in dump


# ----- added after the first breakage check -----------------------------------------------------


def test_max_count_limits_distinct_indicators_before_the_group_cap():
    pol = policy_from_dict({"group_caps": {"threat_intel": 100}})
    r = score_report(fake_report(), enrichment=ti(look("detections_found", "a.example"), look("detections_found", "b.example"), look("detections_found", "c.example")), policy=pol)
    assert r["score"] == 50  # 2 indicators count, the third does not


def test_rules_that_need_an_input_are_not_applicable_without_it():
    r = score_report(fake_report())
    assert by_id(r)["RS-02"]["state"] == "not_applicable"
    assert by_id(r)["RS-01"]["state"] == "not_applicable"


def test_an_authentication_result_of_none_is_not_a_failure():
    rep = fake_report()
    rep["authentication"]["claims"] = [claim("none", "dkim"), claim("neutral", "spf"), claim("none", "dmarc")]
    r = score_report(rep)
    assert r["score"] == 0 and by_id(r)["RS-12"]["state"] == "not_fired"


def test_no_report_found_does_not_count_as_a_checked_family():
    r = score_report(fake_report(), enrichment=ti(look("no_report_found")))
    assert "threat_intel" not in r["evidence_coverage"]["checked"]
    r2 = score_report(fake_report(), enrichment=ti(look("zero_detections")))
    assert "threat_intel" in r2["evidence_coverage"]["checked"]
    assert r2["score"] == 0


def test_only_the_recipient_lines_define_recipient_domains():
    em = [{"address": "a@example-corp.com", "registered_domain": "example-corp.com", "sources": ["Reply-To"]}]
    r = score_report(fake_report(from_registered_domain="examp1e-corp.com", email_addresses=em))
    assert by_id(r)["RS-04"]["state"] == "not_fired"
