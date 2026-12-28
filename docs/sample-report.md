# Atlas customer portal

Scope • Web application \& API · atlas.example

## Executive summary

This fictional assessment covers the Atlas staging portal and its API. Prioritize tenant isolation in exports and protection of payout settings. The review used synthetic customer records and excluded payment processors, production data and load testing.

4 active · 2 verified fixed · CVSS v3.1 base scores

Active findings include open items and those awaiting verification. Scores describe technical severity. Business exposure and existing controls also inform remediation priority.

## Findings at a glance

TB-002 · Unauthorized payout changes · High 7.1 · In review\
TB-001 · Cross-tenant invoice access · Medium 6.5 · Open\
TB-003 · Session persists after logout · Medium 4.8 · Open\
TB-005 · Account email in diagnostics · Low 3.3 · Open\
TB-007 · Shared access to archived exports · High 7.5 · Fixed\
TB-004 · Private notes in activity feed · Medium 4.3 · Fixed

## Active findings

### TB-002 · Unauthorized payout changes

High 7.1 · In review · CWE-863 · atlas.example · Finance settings

```text
CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:H/A:N
```

#### Business impact

A viewer could read masked banking details and redirect future payouts. No real funds moved in the staging environment.

#### Evidence

```text
Fixture B02 · Viewer role
Expected   Read only
Observed   Masked account details shown, sandbox payout preference changed
```

#### Remediation

Require the finance administrator role for updates and log every change.

#### Review history

2026-06-03 · In review — Engineering applied a policy change. Independent verification is pending.

### TB-001 · Cross-tenant invoice access

Medium 6.5 · Open · CWE-862 · api.atlas.example · Invoice exports

```text
CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N
```

#### Business impact

A signed-in customer could read another organization’s billing history, including line items and billing addresses. No changes to invoices were observed.

#### Evidence

```text
Fixture A17 · Billing export
Viewer tenant   Northwind
Invoice owner   Lakeside
Expected        Access denied
Observed        Full invoice returned
```

#### Remediation

Enforce tenant membership on every export and add regression tests for both same-tenant and cross-tenant access.

### TB-003 · Session persists after logout

Medium 4.8 · Open · CWE-613 · atlas.example · Sessions

```text
CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N
```

#### Business impact

An already exposed session could continue to disclose profile details and permit limited profile changes after logout.

#### Evidence

```text
Fixture S04 · Session audit
Logout recorded   09:12 UTC
Session active    09:22 UTC
```

#### Remediation

Invalidate the server-side session on logout and verify that subsequent requests require fresh authentication.

### TB-005 · Account email in diagnostics

Low 3.3 · Open · CWE-532 · atlas.example · Support bundle

```text
CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N
```

#### Business impact

A local user with read access to diagnostic files could learn another user’s email address.

#### Evidence

```text
Fixture D15 · Diagnostic archive contained the previous profile’s synthetic email field.
```

#### Remediation

Omit email addresses from diagnostics and rotate existing bundles.

## Verified fixes

### TB-007 · Shared access to archived exports

High 7.5 · Fixed · CWE-552 · api.atlas.example · Archive

```text
CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N
```

#### Business impact

Archived customer reports could be read without an account. The fixture contained only generated records.

#### Evidence

```text
Fixture A21 · An anonymous review returned a complete synthetic archive.
```

#### Remediation

Restrict access to authorized members and revoke public grants.

#### Review history

2026-06-02 · In review — Storage policies updated in staging.

2026-06-05 · Fixed — Anonymous access is denied. Approved members can still read their own archives.

### TB-004 · Private notes in activity feed

Medium 4.3 · Fixed · CWE-200 · atlas.example · Activity feed

```text
CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N
```

#### Business impact

Customers could see internal support annotations relating to their own tickets.

#### Evidence

```text
Fixture N11 · Customer view included a staff-only label and a synthetic routing note.
```

#### Remediation

Use an explicit allowlist of customer-visible fields and test it for each support role.

#### Review history

2026-06-04 · Fixed — Customer view now omits the note. The support view still displays it.
