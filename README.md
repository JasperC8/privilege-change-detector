# Privilege Change Detector

Which Windows group additions need a second look? Match sensitive changes against an approved maintenance register and show the operator, affected user, host and ticket.

## Try it

Use Python 3.11 or newer from this folder. The tool runs offline using the standard library. On Windows you can replace `python` with `py`.

```sh
python privilege.py
python privilege.py --json
python privilege.py examples/events.csv examples/approvals.csv
python -m unittest -v
```

## Walk through a case

The four sample records produce two sensitive changes. Taylor added Riley to Domain Admins at 02:35 Brisbane time with no matching approval. Review this first. Alex added Sam to Administrators during CHG-17. The Staff change and account update fall outside this rule.

## Matching rules

Use the exact headers shown in examples. Supply flattened Windows event exports with time zones, short group names and consistent host and account identifiers. The approvals file should contain only approved changes. The actor performs the action and the member receives access.

- Check security group additions 4728, 4732 and 4756 against the SENSITIVE set in privilege.py.
- A ticket matches the host, actor, member and group ignoring case. The start is inclusive and the end exclusive. One ticket can cover multiple matching records.
- HIGH means no matching approval. REVIEW means an approved change outside 08:00 to 18:00 on weekdays in Brisbane (UTC+10). INFO covers the remaining approved changes.

This exercise reads CSV exports, without connecting to Active Directory. Missing records or renamed groups affect coverage. A matching ticket is context for review. In production, use stable group identifiers and check the authoritative change system.

## Handling data

The examples are fictional. Only review authorised data. Keep real inputs and reports outside the repository. Check staged files before committing.
