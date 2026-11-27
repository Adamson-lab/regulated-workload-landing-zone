# ADR-0003: S3 Object Lock COMPLIANCE mode for audit logs

**Status:** Accepted

## Context
In GOVERNANCE mode, a principal with `s3:BypassGovernanceRetention` can delete
locked objects. An attacker who compromises an admin, or an insider, can erase their
trail. PCI 10.3.3 requires logs to be protected from modification. HIPAA 164.312(c)(1)
requires integrity protection.

## Decision
COMPLIANCE mode, 2190 days (6 years) for audit logs and 2555 days for evidence.
In COMPLIANCE mode nobody, including the root user, can shorten retention or delete
a version before it expires.

## Consequences
- ✅ Strongest available integrity guarantee. Check `LOG-ARCHIVE-OBJECT-LOCK` rejects GOVERNANCE.
- ⚠️ Storage cost is fixed for the retention period. Lifecycle tiering (Glacier IR → Deep Archive) keeps it to cents per GB-year.
- ⚠️ A mis-set retention cannot be undone. Changes require the plan gate plus a security approver.
