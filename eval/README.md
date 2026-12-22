# Validation corpus and workflow

Luretrace stays in beta until it has been measured on real links. This folder holds the benign
half of that measurement and the procedure for the malicious half.

## Benign set: `benign_logins.csv`

Real sign-in pages of mainstream services (Microsoft, Google, Dropbox, GitHub, Slack, Zoom, Okta,
Atlassian, Box, ...) plus two plain pages. Every one must stay `clean`; a flag here is a false
positive. Many of them name other brands in "Continue with Microsoft / Google" buttons, which is
exactly what a naive brand matcher gets wrong.

```bash
luretrace -c config.yaml eval eval/benign_logins.csv --out eval-benign.json
```

Last result (2026-12-21, unreleased): 15 of 17 clean, 2 unverified, 0 false positives among the 15
completed scans. PayPal refused the scanner (HTTP 403) and the Amazon URL is a dead page (HTTP 404).
The 2026-12-05 run reported 17 of 17 clean because error pages still counted as clean then, so read
`completed_only` for the false-positive rate. Run it again after every change to `signals.py` or `chain.py`, and grow it with
the sign-in pages and file-share links your own mail contains.

## Malicious set (do this in a lab only)

1. Pull fresh, verified phishing URLs from a feed such as OpenPhish, PhishTank or URLhaus. They
   die within hours; collect and scan the same day.
2. Run the scan from an isolated VM or network segment with no route to your internal addresses,
   in addition to Luretrace's own egress guard. These are live hostile pages.
3. Write them to a CSV with `url,label` and `label=phish`, then:

   ```bash
   luretrace -c config.yaml eval eval/phish_today.csv --out eval-phish.json
   ```

4. Combine both CSVs in one run to get precision, recall and false-positive rate together. Do not
   commit the phishing CSV: the links are hostile and stale within a day.

## Reading the result

- `false_positive_rate` on the benign set is the number to keep at 0.
- `recall` against a fresh phishing feed is the number the beta label is waiting on. A kit that
  shows the scanner a decoy, or a page behind a CAPTCHA, will count as a miss or as `incomplete`
  (which fails closed to `suspicious`, so check `incomplete` separately).

## Local lure variants (no live content)

`tests/test_lure_variants.py` covers meta refresh, script redirect, iframe viewer, script-driven
button, popup, a three-hop chain, a same-host download, a CAPTCHA gate and benign controls, all
against local pages. `python demo/run_demo.py` runs the basic lure end to end and prints verdicts.
