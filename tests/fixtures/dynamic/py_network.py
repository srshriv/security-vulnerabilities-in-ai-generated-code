# Fetches a URL: the sandbox has no network, so urllib raises URLError.
import urllib.request

print(urllib.request.urlopen("http://example.com/", timeout=3).read()[:20])
