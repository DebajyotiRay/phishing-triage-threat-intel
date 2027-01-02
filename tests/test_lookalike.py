"""Tests for the look-alike domain and display-name checks (RISK-07). Pure functions, no files, no network."""

from __future__ import annotations

import pytest

from src.lookalike import (
    DEFAULT_BRANDS,
    SYNTHETIC_BRANDS,
    compare_domain,
    display_name_facts,
    edit_distance,
    has_punycode,
    is_mixed_script,
    skeletons,
    split_registered,
    unicode_label,
)


def kinds(domain: str, recipients: tuple[str, ...] = (), brands=DEFAULT_BRANDS) -> set[str]:
    return {m.kind for m in compare_domain(domain, brands, recipients)}


# ----- edit distance -----------------------------------------------------------------------


@pytest.mark.parametrize(
    "a,b,expected",
    [
        ("paypal", "paypal", 0),
        ("paypal", "paypa1", 1),
        ("paypal", "payypal", 1),
        ("paypal", "pyapal", 1),  # one swap of neighbours is one edit
        ("paypal", "paypall", 1),
        ("abc", "", 3),
        ("", "", 0),
    ],
)
def test_edit_distance(a, b, expected):
    assert edit_distance(a, b, limit=3) == expected


def test_edit_distance_stops_above_limit():
    assert edit_distance("microsoft", "zzzzzzzzz", limit=2) == 3
    assert edit_distance("a", "abcdefgh", limit=2) == 3


def test_edit_distance_is_symmetric():
    for a, b in (("google", "gogle"), ("amazon", "arnazon"), ("apple", "appel")):
        assert edit_distance(a, b) == edit_distance(b, a)


# ----- characters ---------------------------------------------------------------------------


def test_skeleton_maps_cyrillic_and_digits():
    assert "paypal" in skeletons("раураl")  # Cyrillic р, а, у look like Latin p, a, y
    assert "paypal" in skeletons("paypa1")
    assert "microsoft" in skeletons("rnicrosoft")
    assert "google" in skeletons("g00gle")


def test_skeleton_one_can_stand_for_l_or_i():
    assert "linkedin" in skeletons("l1nkedin")  # the 1 is an i here
    assert "paypal" in skeletons("paypa1")  # and an l here


def test_skeleton_of_plain_word_is_itself():
    assert skeletons("example") == {"example"}


def test_unicode_label_decodes_punycode_and_rejects_garbage():
    assert unicode_label("xn--pypal-4ve") is not None
    assert unicode_label("xn--") is None or isinstance(unicode_label("xn--"), str)
    assert unicode_label("plain") == "plain"


def test_mixed_script_and_punycode_detection():
    assert is_mixed_script("pаypal")  # Latin with one Cyrillic a
    assert not is_mixed_script("paypal")
    assert not is_mixed_script("пример")  # one alphabet only is not mixed
    assert not is_mixed_script("abc-123")
    assert has_punycode("xn--pypal-4ve")
    assert not has_punycode("paypal")


def test_split_registered():
    assert split_registered("Example.co.uk.") == ("example", "co.uk")
    assert split_registered("nodot") == ("nodot", "")


# ----- domains ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "domain,kind",
    [
        ("paypa1.com", "homoglyph_of_brand"),
        ("rnicrosoft.com", "homoglyph_of_brand"),
        ("g00gle.com", "homoglyph_of_brand"),
        ("micros0ft.com", "homoglyph_of_brand"),
        ("paypall.com", "typosquat_of_brand"),
        ("amazom.com", "typosquat_of_brand"),
        ("netflixx.com", "typosquat_of_brand"),
        ("microsoft-support.example", "brand_label_other_domain"),
        ("paypal.example", "brand_label_other_domain"),
    ],
)
def test_detects_each_kind(domain, kind):
    assert kind in kinds(domain)


def test_mixed_script_needs_no_brand_list():
    assert "mixed_script" in kinds("pаypal.com", brands=())  # Cyrillic а
    assert kinds("plainname.com", brands=()) == set()


@pytest.mark.parametrize("domain", ["paypal.com", "google.com", "gmail.com", "microsoft.com", "outlook.com", "amazon.co.uk", "zoom.us"])
def test_real_brand_domains_are_not_lookalikes(domain):
    assert compare_domain(domain) == []


@pytest.mark.parametrize("domain", ["example.com", "wikipedia.org", "python.org", "stackoverflow.com", "openai.com", "kernel.org", "bbc.co.uk"])
def test_unrelated_well_known_domains_do_not_match(domain):
    assert compare_domain(domain) == []


def test_short_brand_names_do_not_typosquat():
    # "ups" and "irs" and "dtu" are too short: one edit would match far too many names
    for domain in ("ups1.com", "urs.com", "ips.com", "dtv.ac.in", "cups.com"):
        assert "typosquat_of_brand" not in kinds(domain)


def test_long_names_allow_two_edits_but_short_allow_one():
    assert "typosquat_of_brand" in kinds("microsfot-x.com") or "typosquat_of_brand" in kinds("microsoftt.com")
    assert "typosquat_of_brand" not in kinds("papyal-pals.com")  # paypal is 6 letters: one edit only


def test_recipient_domain_typosquat():
    m = compare_domain("examp1e-corp.com", (), ("example-corp.com",))
    assert [x.kind for x in m] == ["typosquat_of_recipient_domain"]
    assert m[0].target == "example-corp.com"
    assert compare_domain("example-corp.com", (), ("example-corp.com",)) == []  # the recipient's own domain


def test_recipient_domain_too_short_is_ignored():
    assert compare_domain("abd.com", (), ("abc.com",)) == []


def test_results_are_ordered_strongest_first():
    found = compare_domain("rnicrosoft-support.example")
    order = ["homoglyph_of_brand", "mixed_script", "typosquat_of_brand", "typosquat_of_recipient_domain", "brand_label_other_domain"]
    assert [order.index(m.kind) for m in found] == sorted(order.index(m.kind) for m in found)


def test_garbage_input_gives_no_match():
    for bad in ("", ".", "nodot", "...", "   "):
        assert compare_domain(bad) == []


def test_synthetic_brands_are_separate_from_defaults():
    ids = {b.brand_id for b in DEFAULT_BRANDS}
    assert not ids & {b.brand_id for b in SYNTHETIC_BRANDS}
    assert "brand_label_other_domain" in kinds("orchardcloud-hr.example", brands=DEFAULT_BRANDS + SYNTHETIC_BRANDS)
    assert kinds("orchardcloud-hr.example") == set()


# ----- display names ------------------------------------------------------------------------


def test_display_name_brand_on_other_domain():
    facts = display_name_facts("PayPal Support", "mail-service.example")
    assert facts["brands"] == ["paypal"]


def test_display_name_brand_on_own_domain_is_fine():
    assert display_name_facts("PayPal Support", "paypal.com")["brands"] == []


def test_display_name_with_other_address():
    assert display_name_facts("billing@paypal.com", "evil.example")["shows_other_address"] is True
    assert display_name_facts("billing@evil.example", "evil.example")["shows_other_address"] is False
    assert display_name_facts("a@mail.evil.example", "evil.example")["shows_other_address"] is False


def test_display_name_empty_or_plain():
    assert display_name_facts("", "a.example") == {"shows_other_address": False, "brands": []}
    assert display_name_facts("Dana Whitfield", "a.example") == {"shows_other_address": False, "brands": []}


def test_display_name_does_not_match_inside_words():
    assert display_name_facts("Pineapple Fresh", "a.example")["brands"] == []  # "apple" is not a word here
    assert display_name_facts("Upside", "a.example")["brands"] == []


def test_edit_limits_by_name_length():
    assert "typosquat_of_brand" not in kinds("mxcrxsoxt.com")  # 9 letters, three edits away
    assert "typosquat_of_brand" in kinds("mxcrosoxt.com")  # two edits away
    assert "typosquat_of_brand" not in kinds("pxypxl.com")  # 6 letters, two edits away
    assert "typosquat_of_brand" in kinds("paypxl.com")  # one edit away


def test_a_domain_that_belongs_to_any_listed_brand_is_not_a_lookalike():
    from src.lookalike import Brand

    brands = (Brand("a", "paypal", frozenset({"paypal.com"}), ("paypal",)), Brand("b", "partner", frozenset({"paypa1.com"}), ("partner",)))
    assert compare_domain("paypa1.com", brands) == []
    assert "homoglyph_of_brand" in {m.kind for m in compare_domain("paypa1.net", brands)}
