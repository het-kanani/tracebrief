# Tracebrief

An offline workspace for reviewing penetration test findings, scoring technical severity and writing a report that a client can act on.

**[Read the example report](docs/sample-report.md)** · **[View the PDF](docs/sample-report.pdf)** · **[Explore the case study](docs/case-study.md)**

![Tracebrief dashboard with seven fictional findings, a severity chart and evidence for a payout authorization issue](docs/dashboard.png)

## Try it in two minutes

1. Download this repository as a ZIP, extract it and open **index.html** in a modern browser. No server or package installation is required.
2. Select **Unauthorized payout changes**. Compare the business impact with the evidence and expand **Score vector**.
3. Click **Edit** and expand **Choose scoring metrics**. Change integrity from High to Low and watch the score change. Cancel to keep the sample intact.
4. Select **Log review**. Record a fictional retest outcome with a dated note and inspect **Review log**.
5. Open **Report preview**. The report groups active findings and verified fixes separately. The dismissed finding remains in the workspace.
6. Use **Export report** for Markdown or PDF. Use **Save JSON** to preserve your editable workspace before closing the tab.

All examples are fictional. The app works with findings you enter. It makes no requests to assessment targets.

## What the project demonstrates

| Decision | Implementation |
| --- | --- |
| How should a team prioritize review? | Active findings appear first, ordered by CVSS 3.1 base score. Business impact is recorded separately. |
| How can a reviewer challenge a score? | Every finding includes a vector. The scoring engine recalculates the result from eight metrics. |
| What counts as fixed? | Reviewers record a dated observation. The latest review determines the current state and earlier reviews remain visible. |
| What belongs in a client report? | The report includes active findings, verified fixes, evidence, remediation and review history. Current false positives are excluded. |
| Can the same report be reproduced? | Browser and Node.js exports use the same validation and report functions. A test compares the generated Markdown with the checked-in example. |

## Command line

Use Node.js 20 or newer. The app and Node test suite have no external dependencies.

```sh
node cli.js sample > demo.json
node cli.js validate demo.json
node cli.js report demo.json > tracebrief-report.md
npm test
```

The CLI exits with 0 for success, 1 for invalid input or file errors and 2 for incorrect usage. The GitHub Actions workflow runs the suite on Node.js 22 and 24.

For an optional end-to-end check on Linux with Python 3, Selenium 4, Chromium and a matching ChromeDriver on your PATH, run `python3 tests/browser_smoke.py`. It compares exports, records a simulated fix, reloads the saved file and checks for external resource requests.

## Source map

- [src/core.js](src/core.js) implements validation, scoring, ranking, review status and report generation.
- [src/app.js](src/app.js) handles the browser interface, local files and print preview.
- [src/sample.js](src/sample.js) contains the synthetic Atlas engagement.
- [tests/core.test.js](tests/core.test.js) checks reference scores, invariants across all 2,592 base vectors, malformed inputs, report escaping, status changes and CLI behavior.

## Handling assessment data

Workspaces live in tab memory. JSON, Markdown and PDF downloads are **unencrypted**. Remove personal information, credentials, cookies and confidential details before entering evidence. Keep real assessment files outside the repository. Review the executive summary and all exported notes before sharing, including any earlier reviews on reopened findings. Disable browser print headers and footers to avoid printing local paths.

The app accepts version 1 workspaces up to 2 MiB, 500 findings and 200 review entries per finding. It validates the field structure and vector syntax. Reviewers are responsible for the accuracy of evidence, CWE mappings and severity choices. JSON files can be edited outside the app, so review history is not tamper-evident.

## Scoring reference

Tracebrief implements CVSS v3.1 **base** metrics only. The scoring equations and rounding follow the [FIRST CVSS v3.1 specification](https://www.first.org/cvss/v3.1/specification-document). Compare individual vectors with the [FIRST calculator](https://www.first.org/cvss/calculator/3.1) and [worked examples](https://www.first.org/cvss/v3.1/examples). CVSS is owned by FIRST and used with permission.
