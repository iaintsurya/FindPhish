import json
import time
import urllib.request


def otx(domain):
    req = urllib.request.Request(
        "https://otx.alienvault.com/api/v1/indicators/domain/" + domain + "/general",
        headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=15) as response:
        return json.loads(response.read().decode())


tests = ["google.com", "github.com", "wikipedia.org",
         "sp5ct12-darzumi-biz.pages.dev", "american-luxury.vercel.app",
         "mypostdelivery.com", "paypal-security.com"]
for domain in tests:
    try:
        start = time.time()
        data = otx(domain)
        pulses = data.get("pulse_info", {})
        print(f'{domain:38s} pulses={pulses.get("count", 0):4d} '
              f'urls={len(data.get("url_list", [])):4d} {round(time.time() - start, 1)}s')
    except Exception as error:
        print(f'{domain:38s} ERR {type(error).__name__}')
