# Risk scoring methodology (Phase 6)

Status: policy `risk-policy-0.1`, report schema `0.1`. Requirements covered: RISK-01 to RISK-07.
Code: `src/risk_scoring.py` (engine), `src/lookalike.py` (look-alike checks), `src/score.py` (command line),
`scripts/score_fixtures.py` (development-split evaluation). Tests: `tests/test_risk_scoring.py`, `tests/test_lookalike.py`.

## 1. What the score is, and is not

> This score is a triage aid made by adding hand-chosen rule weights. It is not a probability, it has not been statistically calibrated, and it is not a verdict. A low score does not mean a message is safe and a high score does not prove it is malicious. Missing information and failed lookups are never counted as evidence of risk.

The number is a sum of weights that a person chose. Nobody fitted it to data, so it has no probability
meaning, and "score 40" does not mean "40 percent likely to be phishing". It exists to sort a queue and to
show *why* a message was sorted that way. The reasons matter more than the number.

## 2. The formula

```
points(rule)  = weight x min(distinct indicators, max_count)      if the rule fired, else 0
group(g)      = min(cap_g, sum of points(rule) for rules in g)
score         = min(max_score, sum of group(g))                    (max_score = 100)
category      = high   if score >= high_at
                medium if score >= medium_at
                low    otherwise
                ... and low becomes "inconclusive" when fewer than min_checked_families of the
                    6 evidence families could be checked, or the parse stopped at a limit
```

Defaults: medium_at = 20, high_at = 45, min_checked_families = 3, max_score = 100.

Rules of the design:

1. **Only positive evidence earns points.** No weight is negative. A passing authentication result, a
   "zero detections" answer or a quiet rule never lowers a score, because each of them is easy for an
   attacker to produce.
2. **Missing information earns nothing (RISK-04).** A rule that lacks its input is `not_applicable`. A missing
   authentication header, a failed or skipped lookup and a message without links are listed under
   `missing_evidence`, and none of them adds a point. Missing data can only push a *low* score to
   `inconclusive`, never to medium or high.
3. **No indicator is counted twice.** Three mechanisms: (a) points count *distinct* indicators, so ten links
   to one domain are one indicator; (b) rules that look at one topic share a group cap (for example all link
   oddities share 30 points); (c) related rules are exclusive or skip each other: RS-13 replaces RS-12 for the
   same failure, RS-05 skips the sender's own domain (RS-04 already covered it), and two services flagging
   one indicator count once. Evidence of different kinds about the same object (an attachment's name and its
   outside reputation) is counted in different groups on purpose, because they are independent.
4. **Reliability is not equal.** Weights are larger for evidence that is hard to produce by accident (a
   look-alike domain, a risky attachment name, an outside detection) and small for evidence that is common
   in real mail (query strings, urgency words, unverified authentication text).
5. **Authentication is a claim.** The headers are read as text in the saved message, classified by the
   evidence classes of Phase 4, and never checked against DNS. Only a claim from a receiver you declared
   trusted (`--trusted-authserv`) gets the larger weight.
6. **The policy is data.** Weights, caps, thresholds and the brand list live in a frozen `Policy`. A JSON
   file can change them (`--policy`); unknown keys and out-of-range numbers are refused.

## 3. Thresholds and categories (RISK-03)

medium_at = 20
high_at = 45

| Category | Meaning |
|---|---|
| low | Score below `medium_at`, and enough of the message could be checked. Not a clearance. |
| medium | Score from `medium_at` up to below `high_at`. Read the reasons before deciding. |
| high | Score at or above `high_at`. Treat as suspected phishing; confirm before blocking. |
| inconclusive | The score is low but fewer than `min_checked_families` evidence families could be checked, or the analysis stopped at a size or time limit, or the message could not be analysed at all (then there is no score). |

Evidence families: sender (a usable From domain), links, attachments, authentication (a valid claim),
threat intelligence (a definite answer: detections, zero detections or records), language (text available).

A category never goes *down* because information is missing: a message with a medium or high score keeps it.

## 4. Group caps and look-alike weights

| Group | Cap |
|---|---|
| sender_identity | 20 |
| lookalike | 35 |
| link | 30 |
| attachment | 30 |
| authentication | 12 |
| threat_intel | 40 |
| language | 12 |

RS-04 and RS-05 take their weight from the kind of resemblance (RS-05 times the link factor 0.6). The RS-04
and RS-05 entries in the weights table are ceilings on that value.

| Look-alike kind | Weight |
|---|---|
| homoglyph_of_brand | 30 |
| mixed_script | 30 |
| typosquat_of_brand | 25 |
| typosquat_of_recipient_domain | 20 |
| brand_label_other_domain | 12 |

## 5. Rule table

| Rule | Name | Group | Weight | Max count |
|---|---|---|---|---|
| RS-01 | return_path_differs_from_sender | sender_identity | 10 | 1 |
| RS-02 | reply_to_differs_from_sender | sender_identity | 10 | 1 |
| RS-03 | display_name_impersonation | sender_identity | 10 | 1 |
| RS-04 | lookalike_sender_domain | lookalike | 30 | 1 |
| RS-05 | lookalike_link_domain | lookalike | 30 | 2 |
| RS-06 | link_text_shows_other_host | link | 20 | 1 |
| RS-07 | link_has_userinfo | link | 15 | 1 |
| RS-08 | link_to_ip_address | link | 10 | 1 |
| RS-09 | unusual_link_scheme | link | 5 | 1 |
| RS-10 | link_has_query_string | link | 2 | 1 |
| RS-11 | risky_attachment_name | attachment | 25 | 1 |
| RS-12 | authentication_failure_claimed_unverified | authentication | 4 | 1 |
| RS-13 | authentication_failure_from_trusted_receiver | authentication | 12 | 1 |
| RS-14 | threat_intel_detections | threat_intel | 25 | 2 |
| RS-15 | urgency_language | language | 4 | 1 |
| RS-16 | credential_request_language | language | 8 | 1 |
| RS-17 | payment_request_language | language | 6 | 1 |

## 6. Rule documentation (RISK-02)

### RS-01 return_path_differs_from_sender

- **Group:** sender_identity. **Weight:** 10. **Counts up to:** 1 distinct indicator(s).
- **What it detects:** The bounce address (Return-Path) is on a different registered domain than the From address, and is not a known bulk-mail service.
- **Why it adds risk:** Someone sending in another organisation's name often has to use their own envelope address.
- **Evidence required:** A From domain and a Return-Path domain in the message.
- **Limitations:** Headers can be written by anyone. A message with no Return-Path is not applicable, not a hit.
- **Potential false positives:** Mailing lists, forwarding, ticketing tools and small bulk senders that are not on the known-service list.

### RS-02 reply_to_differs_from_sender

- **Group:** sender_identity. **Weight:** 10. **Counts up to:** 1 distinct indicator(s).
- **What it detects:** Replies would go to a different registered domain than the From address.
- **Why it adds risk:** Attackers who cannot receive mail at the spoofed address ask for the reply to go elsewhere.
- **Evidence required:** A From domain and a Reply-To address.
- **Limitations:** Reply-To is free text in the headers. Not applicable without a Reply-To.
- **Potential false positives:** Help desks, shared mailboxes, newsletters and contact forms that route replies to a team address.

### RS-03 display_name_impersonation

- **Group:** sender_identity. **Weight:** 10. **Counts up to:** 1 distinct indicator(s).
- **What it detects:** The display name names a known brand, or shows a different address, while the sender's real domain is not the brand's.
- **Why it adds risk:** A display name is the part people read, and it is not checked by anything.
- **Evidence required:** A From display name and a From domain. Needs the raw message (not only the report).
- **Limitations:** Only the brands in the policy brand list are recognised. The display name is never trusted or logged.
- **Potential false positives:** Real employees or agents who write a brand into their name, forwarding services and resellers ('Jane via Acme').

### RS-04 lookalike_sender_domain

- **Group:** lookalike. **Weight:** 30. **Counts up to:** 1 distinct indicator(s).
- **What it detects:** The sender's registered domain resembles a brand or the recipient's own domain: look-alike letters, mixed alphabets, a one- or two-letter change, or a brand name inside another name. Weight depends on the kind (see the policy).
- **Why it adds risk:** Look-alike domains are a common way to impersonate a trusted name without spoofing it.
- **Evidence required:** A From registered domain, and a brand list or a recipient domain to compare with.
- **Limitations:** Only brands on the list are known. A look-alike is a resemblance, not proof of intent.
- **Potential false positives:** Short names, unrelated companies with similar names, regional domains of the same brand, and names in the policy brand list that are common words.

### RS-05 lookalike_link_domain

- **Group:** lookalike. **Weight:** 30. **Counts up to:** 2 distinct indicator(s).
- **What it detects:** A link points to a registered domain that resembles a brand or the recipient's domain. The sender's own domain is not counted again (RS-04 covers it). Weight is the RS-04 weight for the kind times the policy link factor.
- **Why it adds risk:** A link is where the victim acts, so a look-alike there matters even when the sender name looks fine.
- **Evidence required:** At least one link with a registered domain.
- **Limitations:** Same limits as RS-04. Links inside the message are read as text and never visited.
- **Potential false positives:** Tracking or redirect domains of real brands, partner sites, and marketing sites with brand words in the name.

### RS-06 link_text_shows_other_host

- **Group:** link. **Weight:** 20. **Counts up to:** 1 distinct indicator(s).
- **What it detects:** A link's visible text looks like an address on one host but the link goes to another.
- **Why it adds risk:** It is the classic way to make a bad link look good.
- **Evidence required:** At least one link whose visible text looks like an address.
- **Limitations:** Only checks text that looks like an address.
- **Potential false positives:** Tracking redirects from real mailing tools, and safe-link rewriting by mail gateways.

### RS-07 link_has_userinfo

- **Group:** link. **Weight:** 15. **Counts up to:** 1 distinct indicator(s).
- **What it detects:** A link contains a user name part before the host (https://name@host), which can hide the real host behind a familiar name.
- **Why it adds risk:** The first part looks like a host to a quick reader, but is ignored by the browser.
- **Evidence required:** At least one link.
- **Limitations:** Rare in real mail, so the rule fires rarely.
- **Potential false positives:** Some old automated systems put credentials in links.

### RS-08 link_to_ip_address

- **Group:** link. **Weight:** 10. **Counts up to:** 1 distinct indicator(s).
- **What it detects:** A link goes to a public IP address instead of a name.
- **Why it adds risk:** Real services and brands nearly always use names.
- **Evidence required:** At least one link.
- **Limitations:** Private and reserved addresses are not counted.
- **Potential false positives:** Internal tools, device set-up pages and test systems.

### RS-09 unusual_link_scheme

- **Group:** link. **Weight:** 5. **Counts up to:** 1 distinct indicator(s).
- **What it detects:** A link or reference uses a scheme other than http, https or mailto.
- **Why it adds risk:** Schemes such as data: or javascript: can carry content or code instead of a web page.
- **Evidence required:** At least one such reference.
- **Limitations:** The extractor lists the schemes it sees; the meaning of a scheme is not checked.
- **Potential false positives:** Phone (tel:), app and calendar links.

### RS-10 link_has_query_string

- **Group:** link. **Weight:** 2. **Counts up to:** 1 distinct indicator(s).
- **What it detects:** A link carries a query string after a question mark.
- **Why it adds risk:** Phishing kits put the victim's address in the query. This is a weak hint: most real mail has query strings.
- **Evidence required:** At least one link.
- **Limitations:** Very weak on its own, so the weight is small.
- **Potential false positives:** Almost all marketing and notification mail, which tracks clicks this way.

### RS-11 risky_attachment_name

- **Group:** attachment. **Weight:** 25. **Counts up to:** 1 distinct indicator(s).
- **What it detects:** An attachment has an executable or script extension, a document-like name before a risky extension, or hidden or right-to-left characters in its name.
- **Why it adds risk:** The name is what the reader trusts, and these patterns hide the real type.
- **Evidence required:** At least one attachment.
- **Limitations:** Only the name is looked at. A harmless name can hold harmful content. The file is never opened.
- **Potential false positives:** Installers and scripts sent on purpose between engineers, and archives sent by legitimate senders.

### RS-12 authentication_failure_claimed_unverified

- **Group:** authentication. **Weight:** 4. **Counts up to:** 1 distinct indicator(s).
- **What it detects:** An Authentication-Results header in the message says SPF, DKIM or DMARC failed, and the header's origin is not trusted.
- **Why it adds risk:** A failed check can mean spoofing, but the header itself can be forged or added by anyone.
- **Evidence required:** A valid authentication claim with a failing result.
- **Limitations:** Weak on purpose: the header text is unverified. Missing headers earn nothing. A pass earns nothing and is never subtracted.
- **Potential false positives:** Forwarded mail (SPF often fails), mailing lists, and mis-set-up senders.

### RS-13 authentication_failure_from_trusted_receiver

- **Group:** authentication. **Weight:** 12. **Counts up to:** 1 distinct indicator(s).
- **What it detects:** Like RS-12, but the failing claim came from a receiver you declared as trusted. Replaces RS-12 when it fires, so the same failure is never counted twice.
- **Why it adds risk:** A receiver you run and trust is better evidence than text in a message.
- **Evidence required:** A failing claim with evidence class trusted_reported (needs --trusted-authserv).
- **Limitations:** Only as good as the configured trusted receiver. Nothing is checked against DNS.
- **Potential false positives:** The same as RS-12: forwarding, lists and mis-set-up senders.

### RS-14 threat_intel_detections

- **Group:** threat_intel. **Weight:** 25. **Counts up to:** 2 distinct indicator(s).
- **What it detects:** An outside service reported detections or abuse reports for an indicator of this message (a domain, an IP or an attachment hash). Each distinct indicator counts once, however many services flag it.
- **Why it adds risk:** Outside reputation is independent of how the message looks.
- **Evidence required:** An enrichment report for this message with at least one lookup whose status is detections_found.
- **Limitations:** One service is not a verdict. Only the status is read. Lookups marked synthetic are not scored. no_report_found, zero_detections, records_found and every failure status earn nothing and are never treated as safe or as risky.
- **Potential false positives:** Shared hosting or cloud domains with old abuse reports, and very common files that a few engines flag.

### RS-15 urgency_language

- **Group:** language. **Weight:** 4. **Counts up to:** 1 distinct indicator(s).
- **What it detects:** The text contains pressure phrases (act now, account will be closed, final notice, within 24 hours).
- **Why it adds risk:** Pressure pushes a reader to act before thinking.
- **Evidence required:** Message text (needs the raw message).
- **Limitations:** A short phrase list, English only. Fires at most once. Text is never stored.
- **Potential false positives:** Real security alerts, billing reminders and event reminders use the same words.

### RS-16 credential_request_language

- **Group:** language. **Weight:** 8. **Counts up to:** 1 distinct indicator(s).
- **What it detects:** The text asks the reader to verify, confirm or enter a password, login, code or personal or card details.
- **Why it adds risk:** Credential theft is the aim of most phishing.
- **Evidence required:** Message text (needs the raw message).
- **Limitations:** English only, a short list, and it cannot tell who is asking.
- **Potential false positives:** Real password-reset mail, multi-factor notices and bank alerts.

### RS-17 payment_request_language

- **Group:** language. **Weight:** 6. **Counts up to:** 1 distinct indicator(s).
- **What it detects:** The text asks for a payment, a gift card, a wire, or a change of bank details.
- **Why it adds risk:** Payment redirection is the aim of invoice fraud and business email compromise.
- **Evidence required:** Message text (needs the raw message).
- **Limitations:** English only and a short list.
- **Potential false positives:** Real invoices, supplier notices and payroll mail.

## 7. Look-alike domains (RISK-07)

`src/lookalike.py` compares a registered domain with a brand list and with the recipient's own domain.
Kinds, strongest first: **homoglyph** (look-alike letters such as Cyrillic "а" or digits such as "1" for "l",
"rn" for "m"), **mixed script** (letters from different alphabets in one name; needs no brand list),
**typosquat** (one edit from a brand name of 5 to 8 letters, two edits for 9 or more; a swap of neighbouring
letters counts as one edit; names under 5 letters are never matched by edit distance), the same check against
the recipient's own domain, and **brand name on another domain** (`brand-support.example`). A brand used as a
whole word inside a longer name is decided before typo distance, so `brand-hr` is never called a typo.
A domain that really belongs to a brand in the list is never a look-alike of it.

Limits: the shipped list has 30 brands, so most targets are not recognised. A look-alike of a
*supplier or partner* (the usual business-email-compromise case) is only found if that name is put in the
brand list. Development showed this directly (section 9).

## 8. Threat-intelligence input

The score reads the enrichment file made by `python -m src.enrich` and uses **only** each lookup's `status`,
`indicator_type`, `indicator`, `provider` and `synthetic` fields. Only `detections_found` earns points.
`no_report_found` (unknown), `zero_detections` (not proof of safety), `records_found` (the service has scans,
no judgement) and every failure status (`api_error`, `rate_limited`, `missing_key`, `not_eligible`,
`not_queried`) earn nothing. An enrichment file whose message hash differs from the scored message is ignored.
Lookups marked `synthetic` (the offline mock) are never scored, because they are not intelligence.

## 9. What the development messages showed (descriptive, not accuracy)

Policy `risk-policy-0.1` on the 16 development messages of dataset v2 (`python scripts/score_fixtures.py`).
The frozen test half and all real data were not used. Counts, with the two invented brands in the list:

| verdict | low | medium | high | inconclusive |
|---|---|---|---|---|
| malicious | 2 | 6 | 0 | 0 |
| suspicious | 2 | 0 | 0 | 0 |
| benign | 6 | 0 | 0 | 0 |

Reading it honestly:

- 6 of 8 malicious messages reached medium, none reached high, 2 stayed low. All 6 benign messages stayed low.
  With 16 messages this shows the rules *behave as designed*; it says nothing about accuracy on real mail.
- **The two look-alike business-email-compromise messages scored 6 (low).** They come from a look-alike of a
  partner's domain, and every authentication check passes. The only thing the rules see is the bank-detail
  wording. Nothing in a brand list, in headers or in links tells them apart from real mail. This is a real
  limitation of content-free rules, and the report still says "low is not a clearance". The fix is outside
  this phase (a list of known partners, or a learned model in Phase 7).
- Two benign newsletters picked up points (12 and 6) from a return-path difference, query strings and an
  unverified authentication failure. Neither reached medium. Those are the documented false-positive
  patterns of RS-01, RS-10 and RS-12.
- The look-alike rules fire on the fixtures only because the invented brand names were added to the brand
  list. On real mail they fire only for names in the list.
- **Changes made after looking at development results**, so the results above are not blind: (1) two generic
  payment-change phrases were added to RS-17 after the business-email-compromise messages scored zero;
  (2) a brand used as a whole word inside a longer name is now decided before typo distance (found by a unit
  test, which lowered one development score from 47 to 39, high to medium). No weight or threshold was
  changed after seeing results.

## 10. Example reports

`docs/examples/` holds four real outputs on development messages (made with
`python -m src.score <file> --synthetic-brands --out docs/examples`): a medium score from an attachment and a
look-alike brand name, a medium score from a mismatched link, a missed look-alike business-email-compromise
message (low), and a benign newsletter that collected two weak hits but stayed low.

## 11. Limits of the whole approach

- Hand-chosen weights and thresholds, checked on 16 synthetic messages, are a design, not a measurement.
  Phase 12 measures the frozen splits with baselines and per-class results.
- English phrases only, a short list, and no attempt to judge tone or context.
- Nothing inspects a link's destination or a file's content. Nothing verifies authentication against DNS.
- No rule knows the recipient's organisation beyond the domains in the To and Cc lines.
- The score is not calibrated, so a later statistical model (Phase 7) is compared with it, not merged into it.
