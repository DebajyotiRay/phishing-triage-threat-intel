#!/usr/bin/env python3
"""Deterministic generator for the synthetic fixtures (Phase 2, part B).

Writes:
    data/samples/synthetic/syn-NNNN.eml   the emails (CRLF line endings)
    data/labels/labels_v1.json            ground-truth labels (DATA-01, DATA-02)
    data/splits/split_v1.json             dev/test split and frozen test manifest

    python scripts/make_fixtures.py           write the files
    python scripts/make_fixtures.py --check   compare with the files on disk

Standard library only. The output does not depend on the Python version: the
messages are assembled by hand, and every "random" choice comes from SHA-256,
never from the random module.

Everything here is fictional. Organisations use the reserved .example top-level
domain, people and recipients are invented, and every IP address is in a
documentation range (RFC 5737). No real brand, person or address appears.
Attachments hold a short marker text, never real file content.

The same reserved top-level domain is used for every organisation, whatever its
verdict, so the domain suffix cannot leak the label.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import sys
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]

DATASET_ID = "phishing-triage-synthetic"
SCHEMA_VERSION = "1.0"
ATTACK_VERSION = "v20.2"
SPLIT_ID = "split_v1"
CREATED = "2027-01-01"

AUTHSERV = "mx.example.net"
NETS = ("192.0.2", "198.51.100", "203.0.113")  # RFC 5737 documentation ranges
RCPT_DOMAINS = ("example.com", "example.net", "example.org")
PEOPLE = (
    "Avery Stone", "Jordan Lee", "Riley Chen", "Sam Okafor",
    "Taylor Brooks", "Morgan Diaz", "Casey Patel", "Quinn Harper",
)
BASE = datetime(2026, 12, 1, 8, 0, 0, tzinfo=timezone.utc)

PROTECTED_DOMAINS = [
    "brightwaterbank.example", "cedarline.example", "lakesidelibrary.example",
    "maplefinch.example", "orchardcloud.example", "pinecrestpayroll.example",
]
PROTECTED_NAMES = ["Morgan Ellis"]

URL_RE = re.compile(r"https?://[^\s\"'<>]+")
ADDR_RE = re.compile(r"<([^<>@\s]+@[^<>\s]+)>")


def dh(key: str, mod: int) -> int:
    """Deterministic integer in [0, mod) from a key."""
    return int(hashlib.sha256(key.encode("ascii")).hexdigest()[:12], 16) % mod


def hx(key: str, n: int) -> str:
    """Deterministic lowercase hex string of length n."""
    return hashlib.sha256(key.encode("ascii")).hexdigest()[:n]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def fold(name: str, value: str, width: int = 76) -> str:
    lines, cur = [], name + ":"
    for tok in value.split(" "):
        if len(cur) + 1 + len(tok) > width:
            lines.append(cur)
            cur = "\t" + tok
        else:
            cur += " " + tok
    lines.append(cur)
    return "\r\n".join(lines)


def crlf(text: str) -> str:
    return text.strip("\n").replace("\r\n", "\n").replace("\n", "\r\n")


# --------------------------------------------------------------------------
# Scenario definitions. Each scenario has two groups: "a" goes to the dev
# split, "b" to the test split. Each group is one template sent twice.
# Placeholders: {rcpt_first} {token} {num} {inv} {acct}
# --------------------------------------------------------------------------

PASS3 = {"spf": "pass", "dkim": "pass", "dmarc": "pass"}

GROUPS = [
    # ---------------- credential_link (malicious) ----------------
    dict(
        group="g-cred-a", scenario="credential_link", verdict="malicious", split="dev",
        techniques=["T1566.002"],
        rationale="Link text shows the bank's real site but the link goes to a different, look-alike domain with a session token; urgent account threat.",
        tpl=dict(
            from_name="Brightwater Bank Security", from_addr="alerts@brightwaterbank-secure.example",
            helo="mail.brightwaterbank-secure.example",
            subject="Action required: confirm your account details",
            text=(
                "Dear customer,\n\nWe noticed unusual activity on your account. To keep your account "
                "active you must confirm your details within 24 hours.\n\n"
                "Sign in here: https://brightwaterbank-secure.example/verify?session={token}\n\n"
                "If you do not act, your access will be suspended.\n\nBrightwater Bank Security Team"
            ),
            html=(
                "<html><body>\n<p>Dear customer,</p>\n<p>We noticed unusual activity on your account. "
                "To keep your account active you must confirm your details within 24 hours.</p>\n"
                "<p><a href=\"https://brightwaterbank-secure.example/verify?session={token}\">"
                "https://www.brightwaterbank.example/login</a></p>\n"
                "<p>If you do not act, your access will be suspended.</p>\n"
                "<p>Brightwater Bank Security Team</p>\n</body></html>"
            ),
            auth=dict(spf="pass", dkim="none", dmarc="none", dkim_d=None),
            findings=["display_href_mismatch", "lookalike_sender_domain", "urgency_language", "url_query_string"],
        ),
        variants=[dict(), dict(from_addr="security@brightwaterbank-secure.example")],
    ),
    dict(
        group="g-cred-b", scenario="credential_link", verdict="malicious", split="test",
        techniques=["T1566.002"],
        rationale="Fake delivery notice from a look-alike domain asks the reader to follow a link and pay a fee; deadline pressure.",
        tpl=dict(
            from_name="Cedarline Delivery", from_addr="tracking@cedarline-delivery.example",
            helo="smtp.cedarline-delivery.example",
            subject="Delivery on hold: action needed for parcel CL-{num}",
            text=(
                "Hello,\n\nYour parcel CL-{num} could not be delivered because the address is incomplete. "
                "Confirm your address and pay the small redelivery fee to release it.\n\n"
                "https://cedarline-delivery.example/pay/{num}?r={token}\n\n"
                "Parcels not claimed within 3 days are returned."
            ),
            auth=dict(spf="pass", dkim="none", dmarc="none", dkim_d=None),
            findings=["lookalike_sender_domain", "urgency_language", "url_query_string"],
        ),
        variants=[dict(), dict(auth=dict(spf="none", dkim="none", dmarc="none", dkim_d=None))],
    ),
    # ---------------- attachment_double_ext (malicious) ----------------
    dict(
        group="g-att-a", scenario="attachment_double_ext", verdict="malicious", split="dev",
        techniques=["T1566.001"],
        rationale="Invoice email from a look-alike billing domain with an attachment named like a PDF but ending in .exe.",
        tpl=dict(
            from_name="Pinecrest Billing", from_addr="billing@pinecrestpayroll-billing.example",
            helo="out.pinecrestpayroll-billing.example",
            subject="Invoice {inv} attached",
            text="Hello,\n\nPlease find invoice {inv} attached. Payment is due today.\n\nRegards,\nBilling Department",
            attachments=[("invoice_{inv}.pdf.exe", "application/octet-stream")],
            auth=dict(spf="pass", dkim="none", dmarc="none", dkim_d=None),
            findings=["risky_attachment_name", "lookalike_sender_domain", "urgency_language"],
        ),
        variants=[dict(), dict(from_addr="accounts@pinecrestpayroll-billing.example")],
    ),
    dict(
        group="g-att-b", scenario="attachment_double_ext", verdict="malicious", split="test",
        techniques=["T1566.001"],
        rationale="Scanner-style email from a look-alike domain with a macro-enabled document attachment and a prompt to enable editing.",
        tpl=dict(
            from_name="Document Scanner", from_addr="scanner@orchardcloud-docs.example",
            helo="relay.orchardcloud-docs.example",
            subject="Scanned document {num}",
            text="Your scanned document is attached. Enable editing to view the content.",
            attachments=[("scan_{num}.docm", "application/vnd.ms-word.document.macroEnabled.12")],
            auth=dict(spf="pass", dkim="none", dmarc="none", dkim_d=None),
            findings=["risky_attachment_name", "lookalike_sender_domain"],
        ),
        variants=[dict(), dict(from_addr="copier@orchardcloud-docs.example")],
    ),
    # ---------------- spoofed_sender_auth_fail (malicious) ----------------
    dict(
        group="g-spoof-a", scenario="spoofed_sender_auth_fail", verdict="malicious", split="dev",
        techniques=["T1684.002"],
        rationale="Claims to be the organisation's payroll address, but SPF and DMARC fail, the envelope sender is a relay domain, and replies go to a different domain.",
        tpl=dict(
            from_name="Orchard Cloud Payroll", from_addr="payroll@orchardcloud.example",
            rp="bounce@relay-mailer.example", reply_to="payroll-desk@orchardcloud-hr.example",
            helo="relay-mailer.example",
            subject="Updated direct deposit form",
            text=(
                "Hello,\n\nWe are updating payroll records. Reply to this message with your new bank "
                "account details before Friday so your next payment is not delayed.\n\nPayroll Team"
            ),
            auth=dict(spf="fail", dkim="none", dmarc="fail", dkim_d=None, spf_domain="relay-mailer.example"),
            findings=["auth_fail_claimed", "sender_returnpath_mismatch", "reply_to_differs_from_from",
                      "credential_or_sensitive_request", "urgency_language"],
        ),
        variants=[dict(), dict(from_addr="hr-payroll@orchardcloud.example")],
    ),
    dict(
        group="g-spoof-b", scenario="spoofed_sender_auth_fail", verdict="malicious", split="test",
        techniques=["T1684.002"],
        rationale="Forged help-desk sender: authentication fails, the envelope sender is an unrelated relay, and the message asks for a password.",
        tpl=dict(
            from_name="Cedarline IT Service Desk", from_addr="helpdesk@cedarline.example",
            rp="mailer@bulkmail-relay.example", helo="bulkmail-relay.example",
            subject="Mailbox storage full",
            text=(
                "Your mailbox is almost full and will stop receiving mail today. Reply with your "
                "username and current password so we can move your mailbox to the new server.\n\nIT Service Desk"
            ),
            auth=dict(spf="fail", dkim="none", dmarc="fail", dkim_d=None, spf_domain="bulkmail-relay.example"),
            findings=["auth_fail_claimed", "sender_returnpath_mismatch",
                      "credential_or_sensitive_request", "urgency_language"],
        ),
        variants=[dict(), dict(from_addr="servicedesk@cedarline.example")],
    ),
    # ---------------- lookalike_domain_bec (malicious) ----------------
    dict(
        group="g-bec-a", scenario="lookalike_domain_bec", verdict="malicious", split="dev",
        techniques=["T1684.001"],
        rationale="Supplier impersonation from a look-alike domain that passes its own authentication; asks to send payment to a new account.",
        tpl=dict(
            from_name="Dana Whitfield", from_addr="dana.whitfield@maplefinch-outfitters.example",
            helo="mail.maplefinch-outfitters.example",
            subject="Updated bank details for invoice {inv}",
            text=(
                "Hi {rcpt_first},\n\nOur bank has changed. Please send the payment for invoice {inv} to "
                "the new account below instead of the old one, before the payment run today. Please keep "
                "this between us until the payment is done.\n\nNew account: 0000-SYNTH-{acct}\n\nThanks,\nDana"
            ),
            auth=dict(spf="pass", dkim="pass", dmarc="pass", dkim_d="maplefinch-outfitters.example"),
            findings=["lookalike_sender_domain", "payment_request_or_change", "urgency_language"],
        ),
        variants=[dict(), dict(from_addr="d.whitfield@maplefinch-outfitters.example")],
    ),
    dict(
        group="g-bec-b", scenario="lookalike_domain_bec", verdict="malicious", split="test",
        techniques=["T1684.001"],
        rationale="Executive name on a one-character look-alike domain asks for an urgent favour involving a payment.",
        tpl=dict(
            from_name="Morgan Ellis", from_addr="morgan.ellis@orchardc1oud.example",
            helo="mail.orchardc1oud.example",
            subject="Quick favour, are you at your desk?",
            text=(
                "{rcpt_first}, are you available? I need you to handle a payment today and I am in "
                "meetings so email only. Reply as soon as you see this.\n\nMorgan"
            ),
            auth=dict(spf="pass", dkim="none", dmarc="none", dkim_d=None),
            findings=["lookalike_sender_domain", "display_name_impersonation",
                      "payment_request_or_change", "urgency_language"],
        ),
        variants=[dict(), dict(from_addr="m.ellis@orchardc1oud.example")],
    ),
    # ---------------- ambiguous_bulk_or_forwarded (suspicious) ----------------
    dict(
        group="g-amb-a", scenario="ambiguous_bulk_or_forwarded", verdict="suspicious", split="dev",
        techniques=[],
        rationale="Promotional mail with a deadline, a redirector link and a sending domain that resembles the brand. Could be a real campaign sent through a marketing domain; cannot be settled without knowing who owns that domain.",
        tpl=dict(
            from_name="Maple & Finch Deals", from_addr="deals@maplefinch-mail.example",
            helo="send.maplefinch-mail.example", list_unsub="unsubscribe@maplefinch-mail.example",
            subject="48 hours only: members save 40%",
            text=(
                "Members save 40% on outdoor gear for the next 48 hours.\n\n"
                "Shop the sale: https://mf-deals.example/r/{token}\n\nMaple & Finch Outfitters"
            ),
            html=(
                "<html><body>\n<p>Members save 40% on outdoor gear for the next 48 hours.</p>\n"
                "<p><a href=\"https://mf-deals.example/r/{token}\">Shop the sale</a></p>\n"
                "<p>Maple &amp; Finch Outfitters</p>\n</body></html>"
            ),
            auth=dict(spf="pass", dkim="none", dmarc="none", dkim_d=None),
            findings=["urgency_language", "url_shortener_or_redirector", "lookalike_sender_domain"],
        ),
        variants=[dict(), dict(from_addr="members@maplefinch-mail.example")],
    ),
    dict(
        group="g-amb-b", scenario="ambiguous_bulk_or_forwarded", verdict="suspicious", split="test",
        techniques=[],
        rationale="Forwarded message with no authentication evidence. The link points at the supplier's own domain, but the original message cannot be checked.",
        tpl=dict(
            from_name="Priya Nair", from_addr="priya.nair@orchardcloud.example",
            helo="mail.orchardcloud.example", auth=None,
            subject="Fwd: portal update",
            text=(
                "Hi {rcpt_first},\n\nForwarding this from the supplier. Can you check the link and tell "
                "me if it is the right portal?\n\n---------- Forwarded message ----------\n"
                "From: Accounts <accounts@maplefinch.example>\nSubject: Portal update\n\n"
                "Please use the supplier portal to confirm your details: "
                "https://portal.maplefinch.example/confirm/{token}"
            ),
            findings=["auth_missing"],
        ),
        variants=[dict(), dict(from_addr="p.nair@orchardcloud.example")],
    ),
    # ---------------- benign_newsletter ----------------
    dict(
        group="g-news-a", scenario="benign_newsletter", verdict="benign", split="dev",
        techniques=[],
        rationale="Library newsletter from its own domain with several tracking links on the same organisation's hosts; authentication passes and is aligned.",
        tpl=dict(
            from_name="Lakeside Library", from_addr="news@lakesidelibrary.example",
            helo="mail.lakesidelibrary.example", list_unsub="unsubscribe@lakesidelibrary.example",
            subject="Lakeside Library: January events",
            text=(
                "January at Lakeside Library\n\nStory time: https://events.lakesidelibrary.example/story-time?ref=newsletter\n"
                "Book club: https://events.lakesidelibrary.example/book-club?ref=newsletter\n"
                "Opening hours: https://www.lakesidelibrary.example/hours\n\nSee you soon."
            ),
            html=(
                "<html><body>\n<h1>January at Lakeside Library</h1>\n"
                "<p><a href=\"https://events.lakesidelibrary.example/story-time?ref=newsletter\">Story time</a></p>\n"
                "<p><a href=\"https://events.lakesidelibrary.example/book-club?ref=newsletter\">Book club</a></p>\n"
                "<p><a href=\"https://www.lakesidelibrary.example/hours\">Opening hours</a></p>\n"
                "<p>See you soon.</p>\n</body></html>"
            ),
            auth=dict(PASS3, dkim_d="lakesidelibrary.example"),
            findings=["url_query_string"],
        ),
        variants=[dict(), dict(from_addr="events@lakesidelibrary.example")],
    ),
    dict(
        group="g-news-b", scenario="benign_newsletter", verdict="benign", split="test",
        techniques=[],
        rationale="Product update from the company's own domain with click-tracking links on a host it owns; authentication passes and is aligned.",
        tpl=dict(
            from_name="Orchard Cloud Updates", from_addr="updates@orchardcloud.example",
            helo="mail.orchardcloud.example", list_unsub="unsubscribe@orchardcloud.example",
            subject="What's new in Orchard Cloud: December release",
            text=(
                "The December release is out.\n\nRead the release notes: "
                "https://click.orchardcloud.example/c/{token}?ref=email\n\nThe Orchard Cloud team"
            ),
            html=(
                "<html><body>\n<p>The December release is out.</p>\n"
                "<p><a href=\"https://click.orchardcloud.example/c/{token}?ref=email\">Read the release notes</a></p>\n"
                "<p>The Orchard Cloud team</p>\n</body></html>"
            ),
            auth=dict(PASS3, dkim_d="orchardcloud.example"),
            findings=["url_query_string", "url_shortener_or_redirector"],
        ),
        variants=[dict(), dict(from_addr="product@orchardcloud.example")],
    ),
    # ---------------- benign_service_notification ----------------
    dict(
        group="g-svc-a", scenario="benign_service_notification", verdict="benign", split="dev",
        techniques=[],
        rationale="Statement notice from the bank's own domain with aligned, passing authentication and a link to the bank's own site. Same brand as a phishing group, different domain.",
        tpl=dict(
            from_name="Brightwater Bank", from_addr="no-reply@brightwaterbank.example",
            helo="mail.brightwaterbank.example",
            subject="Your December statement is ready",
            text=(
                "Hello {rcpt_first},\n\nYour statement for December is now available. Sign in to the "
                "Brightwater Bank website or app to view it. We will never ask for your password by email.\n\n"
                "https://www.brightwaterbank.example/statements\n\nBrightwater Bank"
            ),
            auth=dict(PASS3, dkim_d="brightwaterbank.example"),
            findings=[],
        ),
        variants=[dict(), dict(from_addr="statements@brightwaterbank.example")],
    ),
    dict(
        group="g-svc-b", scenario="benign_service_notification", verdict="benign", split="test",
        techniques=[],
        rationale="Password-reset notice from the company's own domain with a time limit and a token in the link, which is normal for this kind of message; authentication passes and is aligned.",
        tpl=dict(
            from_name="Cedarline Logistics", from_addr="no-reply@cedarline.example",
            helo="mail.cedarline.example",
            subject="Reset your Cedarline password",
            text=(
                "We received a request to reset your password. Use the link below within 1 hour. If you "
                "did not ask for this, ignore this message.\n\n"
                "https://account.cedarline.example/reset?token={token}\n\nCedarline Logistics"
            ),
            auth=dict(PASS3, dkim_d="cedarline.example"),
            findings=["urgency_language", "url_query_string"],
        ),
        variants=[dict(), dict(from_addr="accounts@cedarline.example")],
    ),
    # ---------------- benign_personal_business ----------------
    dict(
        group="g-biz-a", scenario="benign_personal_business", verdict="benign", split="dev",
        techniques=[],
        rationale="Plain person-to-person business note with no links or attachments and passing authentication.",
        tpl=dict(
            from_name="Priya Nair", from_addr="priya.nair@cedarline.example",
            helo="mail.cedarline.example",
            subject="Notes from today's call",
            text=(
                "Hi {rcpt_first},\n\nThanks for your time today. As agreed, I will send the updated "
                "schedule next week and you will review the budget figures.\n\nBest,\nPriya"
            ),
            auth=dict(PASS3, dkim_d="cedarline.example"),
            findings=[],
        ),
        variants=[dict(), dict(from_addr="p.nair@cedarline.example")],
    ),
    dict(
        group="g-biz-b", scenario="benign_personal_business", verdict="benign", split="test",
        techniques=[],
        rationale="Meeting note with a link on the sender's partner host and a plain PDF-named attachment; authentication passes. A link and an attachment are not enough to call a message malicious.",
        tpl=dict(
            from_name="Jonas Weber", from_addr="jonas.weber@lakesidelibrary.example",
            helo="mail.lakesidelibrary.example",
            subject="Agenda and room link for Thursday",
            text=(
                "Hi {rcpt_first},\n\nThe agenda is attached. The room link for Thursday is "
                "https://meet.orchardcloud.example/room/{num}\n\nJonas"
            ),
            attachments=[("agenda.pdf", "application/pdf")],
            auth=dict(PASS3, dkim_d="lakesidelibrary.example"),
            findings=[],
        ),
        variants=[dict(), dict(from_addr="j.weber@lakesidelibrary.example")],
    ),
]


# --------------------------------------------------------------------------
# Message assembly
# --------------------------------------------------------------------------

def build_message(key: str, spec: dict):
    """Return (eml_bytes, info) for one variant. Pure function of key and spec."""
    first, last = PEOPLE[dh(key + "r", len(PEOPLE))].split()
    rcpt_name = f"{first} {last}"
    rcpt_addr = f"{first.lower()}.{last.lower()}@{RCPT_DOMAINS[dh(key + 'rd', 3)]}"
    ctx = dict(
        rcpt_first=first, token=hx(key + "t", 10), num=str(1000 + dh(key + "n", 9000)),
        inv=str(2000 + dh(key + "i", 8000)), acct=hx(key + "a", 4).upper(),
    )

    from_addr = spec["from_addr"]
    from_domain = from_addr.split("@")[1]
    rp = spec.get("rp", from_addr)
    rp_domain = rp.split("@")[1]
    helo = spec["helo"]
    reply_to = spec.get("reply_to")
    ip_b = f"{NETS[dh(key + 'nb', 3)]}.{1 + dh(key + 'hb', 254)}"
    ip_a = f"{NETS[dh(key + 'na', 3)]}.{1 + dh(key + 'ha', 254)}"
    when = BASE + timedelta(days=dh(key + "d", 25), hours=dh(key + "h", 10),
                            minutes=dh(key + "m", 60), seconds=dh(key + "s", 60))

    hdr = [f"Return-Path: <{rp}>"]
    hdr.append(fold("Received", f"from {helo} ({helo} [{ip_b}]) by {AUTHSERV} with ESMTPS id "
                                f"{hx(key + 'q1', 10)}; {format_datetime(when)}"))
    hdr.append(fold("Received", f"from app01.{helo} (app01.{helo} [{ip_a}]) by {helo} with ESMTP id "
                                f"{hx(key + 'q2', 10)}; {format_datetime(when - timedelta(minutes=1))}"))

    auth = spec.get("auth")
    if auth:
        spf_dom = auth.get("spf_domain", rp_domain)
        dkim_part = "dkim=none" if auth["dkim"] == "none" else f"dkim={auth['dkim']} header.d={auth['dkim_d']}"
        hdr.append(fold("Authentication-Results",
                        f"{AUTHSERV}; spf={auth['spf']} smtp.mailfrom={spf_dom}; {dkim_part}; "
                        f"dmarc={auth['dmarc']} header.from={from_domain}"))
        claims = {"spf": auth["spf"], "dkim": auth["dkim"], "dmarc": auth["dmarc"]}
    else:
        claims = {"spf": "absent", "dkim": "absent", "dmarc": "absent"}

    hdr.append(fold("From", f"\"{spec['from_name']}\" <{from_addr}>"))
    hdr.append(fold("To", f"\"{rcpt_name}\" <{rcpt_addr}>"))
    if reply_to:
        hdr.append(fold("Reply-To", f"<{reply_to}>"))
    hdr.append(fold("Subject", spec["subject"].format(**ctx)))
    hdr.append(f"Date: {format_datetime(when)}")
    hdr.append(f"Message-ID: <{hx(key + 'm', 16)}@{spec.get('msgid_domain', rp_domain)}>")
    if spec.get("list_unsub"):
        hdr.append(f"List-Unsubscribe: <mailto:{spec['list_unsub']}>")
    hdr.append("MIME-Version: 1.0")

    text = crlf(spec["text"].format(**ctx))
    html = crlf(spec["html"].format(**ctx)) if spec.get("html") else None
    atts = []
    for fn_tpl, ctype in spec.get("attachments", []):
        fn = fn_tpl.format(**ctx)
        data = ("SYNTHETIC FIXTURE - NOT A REAL FILE: " + fn + "\r\n").encode("ascii")
        atts.append((fn, ctype, data))

    part_txt = 'Content-Type: text/plain; charset="us-ascii"\r\nContent-Transfer-Encoding: 7bit\r\n\r\n'
    part_htm = 'Content-Type: text/html; charset="us-ascii"\r\nContent-Transfer-Encoding: 7bit\r\n\r\n'
    if atts:
        b = "=_mix_" + hx(key + "b", 10)
        hdr.append(f'Content-Type: multipart/mixed; boundary="{b}"')
        body = f"--{b}\r\n{part_txt}{text}\r\n"
        for fn, ctype, data in atts:
            b64 = base64.encodebytes(data).decode("ascii").replace("\n", "\r\n")
            body += (f"--{b}\r\nContent-Type: {ctype}; name=\"{fn}\"\r\n"
                     f"Content-Disposition: attachment; filename=\"{fn}\"\r\n"
                     f"Content-Transfer-Encoding: base64\r\n\r\n{b64}")
        body += f"--{b}--\r\n"
    elif html:
        b = "=_alt_" + hx(key + "b", 10)
        hdr.append(f'Content-Type: multipart/alternative; boundary="{b}"')
        body = f"--{b}\r\n{part_txt}{text}\r\n--{b}\r\n{part_htm}{html}\r\n--{b}--\r\n"
    else:
        hdr.append('Content-Type: text/plain; charset="us-ascii"')
        hdr.append("Content-Transfer-Encoding: 7bit")
        body = text + "\r\n"

    raw = ("\r\n".join(hdr) + "\r\n\r\n" + body)
    data = raw.encode("ascii")

    urls = []
    for u in URL_RE.findall(text + "\r\n" + (html or "")):
        if u not in urls:
            urls.append(u)
    hostnames = []
    for u in urls:
        h = urlsplit(u).hostname
        if h and h not in hostnames:
            hostnames.append(h)
    addrs = []
    for a in [rp, from_addr, rcpt_addr] + ([reply_to] if reply_to else []):
        a = a.lower()
        if a not in addrs:
            addrs.append(a)
    iocs = {
        "urls": urls,
        "hostnames": hostnames,
        "ips": [ip_b, ip_a],
        "email_addresses": addrs,
        "attachments": [{"filename": fn, "sha256": sha256_bytes(d)} for fn, _c, d in atts],
    }
    return data, iocs, claims


def build_all() -> dict:
    """Return {relative_path: bytes} for every generated file."""
    items = []
    for g in GROUPS:
        for i, ov in enumerate(g["variants"]):
            spec = {**g["tpl"], **ov}
            key = f"{g['group']}-{i}"
            data, iocs, claims = build_message(key, spec)
            items.append((key, g, spec, data, iocs, claims))
    items.sort(key=lambda t: hx(t[0] + "id", 16))  # IDs do not follow scenario or split order

    files, records, dev, test = {}, [], [], []
    manifest = {}
    for n, (key, g, spec, data, iocs, claims) in enumerate(items, start=1):
        sid = f"syn-{n:04d}"
        files[f"data/samples/synthetic/{sid}.eml"] = data
        rec = {
            "sample_id": sid,
            "schema_version": SCHEMA_VERSION,
            "synthetic": True,
            "file": f"{sid}.eml",
            "sha256": sha256_bytes(data),
            "verdict": g["verdict"],
            "scenario": g["scenario"],
            "group_id": g["group"],
            "attack_techniques": list(g["techniques"]),
            "expected_iocs": iocs,
            "expected_findings": list(spec["findings"]),
            "expected_auth_claims": claims,
            "rationale": g["rationale"],
        }
        records.append(rec)
        if g["split"] == "test":
            test.append(sid)
            manifest[sid] = {"eml_sha256": rec["sha256"], "label_sha256": sha256_bytes(canonical(rec).encode("ascii"))}
        else:
            dev.append(sid)

    labels = {
        "dataset_id": DATASET_ID,
        "schema_version": SCHEMA_VERSION,
        "attack_version": ATTACK_VERSION,
        "generated_by": "scripts/make_fixtures.py",
        "protected_domains": PROTECTED_DOMAINS,
        "protected_names": PROTECTED_NAMES,
        "samples": records,
    }
    split = {
        "split_id": SPLIT_ID,
        "schema_version": SCHEMA_VERSION,
        "created": CREATED,
        "method": "group-based: every group_id is assigned whole to one side; each scenario has one dev group and one test group",
        "frozen": True,
        "freeze_note": "Written before any scoring rule exists. Never edit; a changed test set needs a new split_id.",
        "dev": sorted(dev),
        "test": sorted(test),
        "test_manifest": dict(sorted(manifest.items())),
        "test_digest_sha256": sha256_bytes(canonical(dict(sorted(manifest.items()))).encode("ascii")),
    }
    files["data/labels/labels_v1.json"] = (json.dumps(labels, indent=2, ensure_ascii=True) + "\n").encode("ascii")
    files["data/splits/split_v1.json"] = (json.dumps(split, indent=2, ensure_ascii=True) + "\n").encode("ascii")
    return files


def main(argv) -> int:
    files = build_all()
    if "--check" in argv:
        bad = 0
        for rel, data in files.items():
            p = ROOT / rel
            if not p.exists() or p.read_bytes() != data:
                print("DIFFERS:", rel)
                bad += 1
        print("checked", len(files), "files;", bad, "differ")
        return 1 if bad else 0
    for rel, data in files.items():
        p = ROOT / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    print("wrote", len(files), "files")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
