"""Optional browser smoke test. Requires Selenium 4, Chromium and chromedriver."""

import json
import shutil
import tempfile
import unittest
from pathlib import Path

from selenium import webdriver
from selenium.webdriver.chrome.service import Service
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import Select, WebDriverWait

ROOT = Path(__file__).resolve().parents[1]


class WorkspaceTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.downloads = Path(folder.name)
        options = webdriver.ChromeOptions()
        options.binary_location = shutil.which("chromium") or shutil.which("google-chrome")
        options.add_argument("--headless=new")
        options.add_argument("--window-size=1380,1000")
        options.set_capability("goog:loggingPrefs", {"browser": "ALL"})
        service = Service(executable_path=shutil.which("chromedriver"))
        self.browser = webdriver.Chrome(options=options, service=service)
        self.addCleanup(self.browser.quit)
        self.browser.execute_cdp_cmd("Browser.setDownloadBehavior", {
            "behavior": "allow", "downloadPath": folder.name
        })
        self.browser.get((ROOT / "index.html").as_uri())
        self.wait = WebDriverWait(self.browser, 5)

    def one(self, selector):
        return self.browser.find_element(By.CSS_SELECTOR, selector)

    def download(self, filename):
        file = self.downloads / filename
        self.wait.until(lambda _: file.exists() and file.stat().st_size)
        return file

    def test_reporting_and_retest(self):
        self.one("#export").click()
        self.one("#submit").click()
        report = self.download("tracebrief-report.md")
        self.assertEqual(report.read_text(), (ROOT / "docs/sample-report.md").read_text())

        self.one("#query").send_keys("TB-001")
        self.assertEqual(self.one("#total").text, "Showing 1 of 7 findings")
        self.one("#detail .review").click()
        Select(self.one("[name=status]")).select_by_visible_text("Fixed")
        self.one("[name=note]").send_keys("Synthetic retest evidence.")
        self.one("#submit").click()
        self.assertEqual(self.one(".stat.check strong").text, "3")
        self.one("#save").click()
        file = self.download("tracebrief-workspace.json")
        record = json.loads(file.read_text())["findings"][0]
        self.assertEqual(record["history"][-1]["status"], "Fixed")

        self.browser.refresh()
        self.one("#file").send_keys(str(file))
        self.wait.until(lambda _: self.one(".stat.check strong").text == "3")
        self.one("button[data-view=history]").click()
        self.assertIn("Synthetic retest evidence.", self.one("#history").text)
        self.one("button[data-view=preview]").click()
        self.assertNotIn("TB-006", self.one("#preview").text)
        self.assertFalse(self.browser.get_log("browser"))
        external = self.browser.execute_script(
            "return performance.getEntriesByType('resource')"
            ".filter(e => !e.name.startsWith('file:')).length"
        )
        self.assertEqual(external, 0)


if __name__ == "__main__":
    unittest.main()
