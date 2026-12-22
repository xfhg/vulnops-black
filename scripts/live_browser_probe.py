"""Read-only search check run by the scoped replay worker, never on the host."""
import hashlib
import json
import os
import secrets
from urllib.parse import urlsplit, urlunsplit


def origin(url):
    p = urlsplit(url)
    if p.scheme not in ("https", "http") or not p.hostname or p.username is not None:
        raise ValueError("not a web origin")
    return p.scheme, p.hostname, p.port or (443 if p.scheme == "https" else 80)


def restrict(request, allowed):
    try:
        if request.method == "GET" and origin(request.url) == allowed:
            return
    except (ValueError, TypeError):
        pass
    request.fail()


# Use the page's search event, including routers which keep state after '#'.
# Do not click a consent action, submit other forms, or use a saved profile.
SEARCH = """
const visible = e => !!e && e.getClientRects().length && e.offsetWidth && e.offsetHeight;
const dismiss = document.querySelector('[role=dialog] button[aria-label="close" i],button[aria-label="close welcome banner" i]');
if (visible(dismiss) && !dismiss.form) dismiss.click();
for (const el of document.querySelectorAll('input[type=search],input[role=searchbox],input[name=q],input[name=query],input[name=search],input[aria-label="search" i],input[placeholder*="search" i],[role=search] input,.search-container input')) {
  if (!visible(el) || el.disabled || el.readOnly || el.tabIndex < 0 ||
      !['text','search'].includes(el.type)) continue;
  const form = el.form;
  if (form && (form.method !== 'get' || new URL(form.action).origin !== location.origin ||
      form.querySelector('input[type=password],input[type=file],[formmethod],[formaction]'))) continue;
  return el;
}
const open = document.querySelector('button[aria-label="open search" i],button[aria-label="search" i],button.search-toggle');
if (visible(open) && !open.form) open.click();
return null;
"""


def evaluate(url, *, firefox="/usr/lib/firefox/firefox", gecko="/usr/bin/geckodriver"):
    from selenium import webdriver
    from selenium.common.exceptions import TimeoutException
    from selenium.webdriver.common.keys import Keys
    from selenium.webdriver.firefox.service import Service
    from selenium.webdriver.support.ui import WebDriverWait

    allowed = origin(url)
    opts = webdriver.FirefoxOptions()
    opts.binary_location = firefox
    opts.add_argument("-headless")
    opts.enable_bidi = True
    for key in ("app.update.auto", "network.prefetch-next", "dom.serviceWorkers.enabled", "network.websocket.enabled"):
        opts.set_preference(key, False)
    opts.set_preference("network.trr.mode", 5)
    opts.set_preference("network.proxy.type", 0)
    marker = secrets.token_hex(16)
    plain = "search" + marker
    payload = f"""<img src="data:image/png;base64,AA==" onerror="document.documentElement.dataset.voProof='{marker[:16]}'+'{marker[16:]}'">"""
    with webdriver.Firefox(options=opts, service=Service(gecko)) as driver:
        driver.network.add_request_handler(lambda request: restrict(request, allowed))
        wait = WebDriverWait(driver, 10)
        def marked(d):
            return d.execute_script("return document.documentElement.dataset.voProof") == marker

        def search(value):
            driver.get("about:blank")
            driver.get(url)
            field = wait.until(lambda d: d.execute_script(SEARCH))
            if origin(driver.current_url) != allowed:
                raise ValueError("redirected outside the endpoint")
            field.clear()
            field.send_keys(value, Keys.ENTER)

        try:
            search(plain)
        except TimeoutException:
            return unresolved("No usable read-only search input appeared on the declared page.")
        try:
            wait.until(lambda d: d.execute_script("return document.body.innerText.includes(arguments[0])", plain))
        except TimeoutException:
            return unresolved("The page did not render the plain search control.")
        if marked(driver) or origin(driver.current_url) != allowed:
            return unresolved("The control did not establish an unmarked page on the declared origin.")
        search(payload)
        try:
            wait.until(marked)
        except TimeoutException:
            return unresolved("The page rendered plain input but no execution marker was observed.")
        page = urlsplit(driver.current_url)
        if origin(driver.current_url) != allowed:
            return unresolved("The result did not stay on the declared origin.")
    evidence = dict(method="browser", fresh_session=True, browser_marker=True,
                    control="Plain text appeared in the rendered search results without setting the marker.",
                    observed="The search input executed an inline event handler in a fresh Firefox profile.")
    return dict(outcome="reproduced", response_urls=[urlunsplit((page.scheme, page.netloc, page.path, "", ""))],
                observation=json.dumps(evidence))


def unresolved(reason):
    return dict(outcome="unresolved", response_urls=[], observation=reason)


def main(index, expected_url_hash):
    try:
        with open(os.environ["VULNOPS_LIVE_INPUT"]) as stream:
            url = json.load(stream)["endpoints"][index]["url"]
        if hashlib.sha256(url.encode()).hexdigest() != expected_url_hash:
            record = unresolved("The browser endpoint changed after scope validation.")
        else:
            record = evaluate(url)
    except ImportError:
        record = unresolved("Selenium is unavailable in the scoped replay worker.")
    except Exception as exc:
        # Never publish WebDriver diagnostics, page contents, cookies or input values.
        record = unresolved("Scoped browser verification failed (" + type(exc).__name__ + ").")
    print(json.dumps(record))
