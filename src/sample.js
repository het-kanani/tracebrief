'use strict';
const sample = {
  version: 1,
  name: 'Atlas customer portal',
  scope: 'Web application & API · atlas.example',
  summary: 'This fictional assessment covers the Atlas staging portal and its API. Prioritize tenant isolation in exports and protection of payout settings. The review used synthetic customer records and excluded payment processors, production data and load testing.',
  findings: [
    {
      id: 'TB-001', title: 'Cross-tenant invoice access', asset: 'api.atlas.example · Invoice exports',
      cwe: 'CWE-862', vector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N',
      impact: 'A signed-in customer could read another organization’s billing history, including line items and billing addresses. No changes to invoices were observed.',
      evidence: 'Fixture A17 · Billing export\nViewer tenant   Northwind\nInvoice owner   Lakeside\nExpected        Access denied\nObserved        Full invoice returned',
      fix: 'Enforce tenant membership on every export and add regression tests for both same-tenant and cross-tenant access.', history: []
    },
    {
      id: 'TB-002', title: 'Unauthorized payout changes', asset: 'atlas.example · Finance settings',
      cwe: 'CWE-863', vector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:H/A:N',
      impact: 'A viewer could read masked banking details and redirect future payouts. No real funds moved in the staging environment.',
      evidence: 'Fixture B02 · Viewer role\nExpected   Read only\nObserved   Masked account details shown, sandbox payout preference changed',
      fix: 'Require the finance administrator role for updates and log every change.',
      history: [{date:'2026-06-03',status:'In review',note:'Engineering applied a policy change. Independent verification is pending.'}]
    },
    {
      id:'TB-003', title:'Session persists after logout', asset:'atlas.example · Sessions',
      cwe:'CWE-613',vector:'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N',
      impact:'An already exposed session could continue to disclose profile details and permit limited profile changes after logout.',
      evidence:'Fixture S04 · Session audit\nLogout recorded   09:12 UTC\nSession active    09:22 UTC',
      fix:'Invalidate the server-side session on logout and verify that subsequent requests require fresh authentication.',history:[]
    },
    {
      id:'TB-004',title:'Private notes in activity feed',asset:'atlas.example · Activity feed',
      cwe:'CWE-200',vector:'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N',
      impact:'Customers could see internal support annotations relating to their own tickets.',
      evidence:'Fixture N11 · Customer view included a staff-only label and a synthetic routing note.',
      fix:'Use an explicit allowlist of customer-visible fields and test it for each support role.',
      history:[{date:'2026-06-04',status:'Fixed',note:'Customer view now omits the note. The support view still displays it.'}]
    },
    {
      id:'TB-005',title:'Account email in diagnostics',asset:'atlas.example · Support bundle',
      cwe:'CWE-532',vector:'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N',
      impact:'A local user with read access to diagnostic files could learn another user’s email address.',
      evidence:'Fixture D15 · Diagnostic archive contained the previous profile’s synthetic email field.',
      fix:'Omit email addresses from diagnostics and rotate existing bundles.',history:[]
    },
    {
      id:'TB-006',title:'Public status page metadata',asset:'status.atlas.example',
      cwe:'CWE-200',vector:'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N',
      impact:'Initial concern was disclosure of internal component names.',
      evidence:'Fixture P03 · Public component labels matched the published product catalog.',
      fix:'Maintain the approved list of public component labels.',
      history:[{date:'2026-06-04',status:'False positive',note:'Product owner confirmed all labels are intentionally public. No internal identifiers were present.'}]
    },
    {
      id:'TB-007',title:'Shared access to archived exports',asset:'api.atlas.example · Archive',
      cwe:'CWE-552',vector:'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
      impact:'Archived customer reports could be read without an account. The fixture contained only generated records.',
      evidence:'Fixture A21 · An anonymous review returned a complete synthetic archive.',
      fix:'Restrict access to authorized members and revoke public grants.',
      history:[{date:'2026-06-02',status:'In review',note:'Storage policies updated in staging.'},
        {date:'2026-06-05',status:'Fixed',note:'Anonymous access is denied. Approved members can still read their own archives.'}]
    }
  ]
};
if (typeof module !== 'undefined') module.exports = sample;
