# Authentication analysis (Phase 4, part A: offline)

`src/authentication.py` reads the SPF, DKIM and DMARC evidence that a saved email
carries in its own headers and says how far each piece can be trusted. It checks
nothing against the outside world. There is no DNS lookup, no network use and no
signature check in this part. Independent checks are part B and are not built yet.

## 1. What it can and cannot verify offline (AUTH-03)

| Question | Offline from a saved `.eml` |
|---|---|
| What did the headers say? | Yes. It reads `Authentication-Results`, `Received-SPF` and `DKIM-Signature` headers and reports exactly what they claim. |
| Is a claim syntactically valid? | Yes. Invalid results and malformed headers are named and treated as indeterminate. |
| Did a trusted receiver say it? | Only if you name the receiver (`--trusted-authserv`). Even then the header must be that receiver's topmost one, above every `Received` header. The program cannot prove who wrote a header. |
| Does a claim's domain line up with the From domain? | Yes, as claimed: relaxed (same registered domain) and strict (same host). Nothing is verified. |
| Does a DKIM signature header look well formed? | Yes: required tags, algorithm, whether From is signed, expiry against signing time. |
| Is a DKIM signature valid? | No. That needs the signer's public key from DNS and the exact original message bytes. |
| Did the sending server have permission under SPF? | No. That needs the connecting IP at delivery time and a DNS lookup. A saved message does not prove which IP connected. |
| What is the DMARC policy of the sender's domain? | No. That needs a DNS lookup. |

## 2. Evidence classes (AUTH-02)

| Class | Meaning | Produced by part A |
|---|---|---|
| `trusted_reported` | A valid claim in the topmost header of a receiver you named, above every `Received` header | Only when you name a receiver |
| `unverified_claim` | A valid claim of unknown provenance. This is the default for every claim | Yes |
| `independently_verified` | Checked by this program against DNS and the original message | Never in part A |
| `missing_indeterminate` | No claim, or a claim that is not valid syntax | Yes |

A claim in a message from the internet can be forged by the sender, so by default
nothing is better than `unverified_claim` (SEC-05).

## 3. What the report says

- `summary`: per method the chosen result, its class, how many claims, and whether
  claims of the same class disagree. `absent` means no claim, and is not a result.
- `claims` and `signatures`: each claim with its source header, receiver name,
  domain and length-limited properties, and each `DKIM-Signature` with its tags.
  A signature is a signature, not a result: it never makes a DKIM pass.
- `alignment`: the From domain and, for each claim or signature, relaxed and strict
  alignment, plus `claimed_aligned_pass` (`yes`, `no` or `indeterminate`).
- `findings`: `auth_fail_claimed` (a valid claim of `fail`, `softfail`, `permerror`
  or `temperror`) and `auth_missing` (no valid claim of any kind). They are observations.
- `notes`: observation codes such as `no_claim_has_trusted_provenance`,
  `dkim_pass_claimed_without_a_signature_header_for_that_domain`,
  `dmarc_claim_names_a_different_from_domain`. None is a verdict.

One failed mechanism does not make a message malicious (AUTH-04), and a missing
result is never evidence either way (SEC-06, SEC-11). The three provisional rules
of Phase 3b do not read the authentication section.

## 4. Limits

| Limit | Default | What it bounds |
|---|---|---|
| `max_headers_per_kind` | 20 | how many `Authentication-Results`, `Received-SPF` and `DKIM-Signature` headers are read, each kind counted separately |
| `max_claims` | 100 | how many claims are kept |
| `max_value_chars` | 200 | the length of any one stored property value |

A limit that is hit is listed in `limits_hit` and the report status becomes `partial`.
The parser already caps one header at 16,384 characters and the header count at 500.
The readers are single passes over the text, so time grows with length, not faster.

### Measured speed on adversarial headers

Measured in the cloud workspace (Python 3.13), one run each, on a message with 20
`Authentication-Results`, 20 `DKIM-Signature` and 20 `Received-SPF` headers of about
16,000 characters each (the parser's per-header limit), time for the analysis alone:

| Header content | Seconds | Claims kept |
|---|---|---|
| unclosed `(` repeated | 0.041 | 40 |
| `"` repeated | 0.054 | 40 |
| `;` repeated | 0.110 | 40 |
| `a=` repeated | 0.095 | 40 |
| `\` repeated | 0.092 | 40 |
| `( ` repeated | 0.049 | 40 |

## 5. Known gaps

- The receiver trust rule is a heuristic: a configured name, the topmost header with
  that name, above every `Received` header. A mail system that does not strip headers
  with its own name on arrival could still be fooled; only independent checks fix that.
- `Received-SPF` is matched to a trusted receiver through its `receiver=` tag only.
- `ARC` headers and methods other than SPF, DKIM and DMARC are listed, not analysed.
- Alignment uses the public-suffix snapshot bundled with `tldextract`; unknown
  suffixes such as `.example` fall back to the last two labels.
- Agreement with the labelled dataset (all 64 samples: results and both findings)
  shows consistency with definitions written in Phase 2, not independent validation.
- The synthetic samples contain only the simplest `Authentication-Results` form.
  Comments, quotes, several headers, `Received-SPF` and `DKIM-Signature` are tested
  with constructed messages only. Nothing here has run on real mail.
