const fs = require("node:fs");
const { chromium } = require(process.argv[2]);
const origin = process.argv[3];
const inputs = JSON.parse(fs.readFileSync(0, "utf8"));

async function verify() {
  const browser = await chromium.launch({ timeout: 10000 });
  const deadline = setTimeout(() => browser.close(), 15000);
  let evidence;
  try {
    const page = await browser.newPage({ serviceWorkers: "block" });
    page.setDefaultTimeout(3000);
    await page.route("**/*", route =>
      new URL(route.request().url()).origin === origin ? route.continue() : route.abort());
    const response = await page.goto(origin);
    await page.locator("form[data-ready]").waitFor();
    const posts = [];
    for (const items of inputs) {
      await page.getByLabel("Items").fill(JSON.stringify(items));
      const pending = page.waitForResponse(r => r.url() === origin + "/orders" && r.request().method() === "POST");
      await page.getByRole("button", { name: "Pack" }).click();
      const reply = await pending;
      posts.push({ request: reply.request().postDataJSON(), status: reply.status(), body: await reply.json() });
      if (reply.ok()) await page.locator("li").nth(posts.length - 1).waitFor();
    }
    const dom = await page.locator("li").allTextContents();
    await page.reload();
    await page.locator("form[data-ready]").waitFor();
    evidence = { status: response.status(), posts, dom, reloaded: await page.locator("li").allTextContents() };
  } finally {
    clearTimeout(deadline);
    await browser.close();
  }
  return { browser: evidence, chromium: browser.version(), closed: !browser.isConnected() };
}

verify().then(result => console.log(JSON.stringify(result)));
