import lighthouse from "lighthouse";
import { launch } from "chrome-launcher";
import { chromium } from "@playwright/test";

const target = process.env.LIGHTHOUSE_URL || "http://127.0.0.1:3188/";
const chrome = await launch({
  chromePath: process.env.BROWSER_EXECUTABLE || chromium.executablePath(),
  chromeFlags: ["--headless=new", "--no-sandbox", "--disable-background-networking"],
});
try {
  const result = await lighthouse(target, {
    port: chrome.port,
    onlyCategories: ["accessibility"],
    logLevel: "error",
  });
  const category = result?.lhr.categories.accessibility;
  const score = Math.round((category?.score ?? 0) * 100);
  console.log("Lighthouse accessibility: " + score + "/100");
  for (const ref of category?.auditRefs ?? []) {
    const audit = result.lhr.audits[ref.id];
    if (audit?.score != null && audit.score < 1 && ref.weight > 0) console.log(audit.id + ": " + audit.title);
  }
  if (score < 90) process.exitCode = 1;
} finally {
  await chrome.kill();
}
