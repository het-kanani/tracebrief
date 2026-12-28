# Atlas customer portal · A fictional assessment

The portal team needs to decide which fixes to prioritize and what to verify before release. The workspace contains seven synthetic observations. Four still require action, two have evidence of a fix and one was dismissed after review.

## 1. Explain the rating

**TB-002 · Unauthorized payout changes** received a CVSS v3.1 base score of **7.1 High**.

```text
CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:H/A:N
```

| Metric | Rationale in the fixture |
| --- | --- |
| Network, low complexity | The affected function is part of the network-facing portal. No special timing condition is assumed. |
| Low privileges, no user interaction | The observation concerns a signed-in viewer. No second user is required. |
| Unchanged scope | The portal controls the affected settings. External payment processing is outside this scenario. |
| Low confidentiality impact | Only masked account details were visible. |
| High integrity impact | The saved payout preference changed, creating a risk of financial misdirection. |
| No availability impact | The record contains no evidence of interruption. |

The sample shows a changed setting in a sandbox. No money moved. A client can still prioritize the fix because payout changes have significant business consequences.

## 2. Distinguish a deployed fix from a verified one

TB-002 stays **In review** after the engineering team reports a policy change. A useful retest record should include the build, the relevant roles, expected behavior and observed results. An example of a sufficient fictional closure note follows.

> Staging build 42. The viewer could see neither restricted account details nor an update control. The policy test denied the viewer write and the saved destination stayed unchanged. A finance administrator completed the permitted update. The audit log recorded the administrator and the change.

In Tracebrief, recording this outcome as **Fixed** moves the finding to verified fixes. A later regression can be recorded as **Open** without losing either review.

## 3. Avoid overstating the results

- **TB-007** has the highest base score, 7.5. Its latest review verifies the fix, so it does not count toward active severity.
- **TB-001** scores 6.5. Billing data exposure across tenants still warrants prompt attention because the impact could involve multiple customers.
- **TB-006** raised a concern about public service labels. The product owner confirmed the published names were intentional. The workspace preserves the rationale and the client report omits the dismissed item.

## 4. Verify the handoff

Open the [sample report](sample-report.md) and compare the first-page totals with the dashboard. The active list contains TB-002, TB-001, TB-003 and TB-005. The verified list contains TB-007 and TB-004. A reviewer should be able to connect every conclusion to an observation and a proposed action.
