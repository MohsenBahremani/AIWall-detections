# Contributing to AIWall-detections

This repo turns [AIWall](https://github.com/MohsenBahremani/AIWall) audit lines into Wazuh, Sigma, and Loki detections. It does not enforce policy. Enforcement stays in the gateway.

Good first issue: [#1](https://github.com/MohsenBahremani/AIWall-detections/issues/1). The other two starter issues are on [AIWall](https://github.com/MohsenBahremani/AIWall/issues/1) and [AIWall-redteam](https://github.com/MohsenBahremani/AIWall-redteam/issues/1).

## Check

Python 3.12.

```bash
pip install -r requirements.txt
python3 validation/validate_rules.py
```

That run must keep every alert rule firing on the labelled sample corpus.

## Rules

- Match `decision` and `reason`. Do not match `policy_id`; operators rename policies.
- Do not renumber an existing Wazuh rule. Alert routing and the coverage matrix key off the id.
- Sample lines contain no real secrets and no raw prompts.
- A new reason needs a core contract-test update and a sample line in the same change. The reason list is closed.

External contributions use a [Developer Certificate of Origin](https://developercertificate.org/) sign-off (`git commit -s`). No CLA.

The walkthrough of one injection block through rule 107217 is [Detecting prompt injection in your own AI gateway](https://github.com/MohsenBahremani/AIWall/blob/main/docs/detecting-prompt-injection.md).
