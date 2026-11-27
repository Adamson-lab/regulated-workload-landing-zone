# ADR-0001: One unified control catalog instead of three framework programs

**Status:** Accepted

## Context
PCI DSS, HIPAA and SOC 2 overlap heavily: encryption, logging, access control,
change management. Run as three separate programs, each builds its own control,
names it differently and collects its own evidence. Three auditors then ask for the
same CloudTrail configuration in three different formats.

## Decision
`controls/catalog.yaml` is the single source of truth. Each control has:
- one implementation (`tf:` module, `scp:` policy, `ci:` or `engine:` component)
- zero or more automated checks bound to it
- clause mappings for every framework it satisfies

Tests enforce the bindings. A check without a control, or a control referencing a
module that doesn't exist, fails CI.

## Consequences
- ✅ 20 controls cover 94 clause mappings, so effort is spent once.
- ✅ Every finding carries its clause references automatically.
- ⚠️ The mappings are an interpretation. They must be reviewed with assessors annually, and CODEOWNERS of `controls/` includes GRC.
