# ADR-0002: CDE in a dedicated OU and account, not just a dedicated VPC

**Status:** Accepted

## Context
A VPC is a network boundary. It is not an IAM boundary. If the CDE shares an account
with non-CDE workloads, every IAM principal in that account is potentially
connected-to or in scope, and so are the account's logging and config settings.

## Decision
- The CDE lives in `pay-cde-prod` under `Workloads/PCI-CDE`.
- `scp:cde-no-internet` is attached at the OU, so it applies to every future CDE account.
- Public entry terminates in a separate `pay-edge` account (PCI-Connected).

## Consequences
- ✅ The account boundary becomes the IAM, billing, logging and blast-radius boundary that QSAs recognize.
- ✅ SCPs make "add an IGW for debugging" impossible, not just against policy.
- ⚠️ Cross-account networking (TGW) and more accounts to manage. Mitigated by account vending in [architecture.md §7](../architecture.md).
