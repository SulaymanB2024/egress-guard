# Real-browser checks

Scripts that run the built extension in a real browser. `node --test` does not pick them up. Each one starts its own
headless browser with a throwaway profile and local pages, and never touches your browser, unless noted below.

```sh
node tests/browser/native/chrome-headless.mjs                 # the main release check
node tests/browser/native/chrome-store.mjs PACKAGE.zip        # the exact store package
```

| Script | Checks |
| --- | --- |
| `chrome-headless` | Blocking, learning, email links, cookie prompts, pauses and the popup |
| `chrome-store` | The packaged store build |
| `chrome-permissions` | Each permission, and the optional ones asked for on use |
| `chrome-boundaries` | Isolation, tracker redirects and stale worker replies |
| `chrome-collector-lab` | Tracking protocols against local collectors |
| `chrome-hygiene`, `chrome-privacy` | Cookie, storage and Chrome privacy settings |
| `chrome-lifecycle` | Several tabs, a killed worker and a browser restart |
| `chrome-links` | Cleaned link addresses, click targets and pings |
| `chrome-off` | A site with protection turned off |
| `chrome-uninvited`, `chrome-uninvited-load` | Closing boxes nobody opened, and what that costs |
| `cosmetic-native`, `cosmetic-shadow-native` | Ad hiding, including shadow roots |
| `fingerprint-lab`, `fingerprint-network`, `fingerprint-render-native`, `fingerprint-competing-native` | Fingerprint surfaces and the shield |
| `ga4-encoding-native`, `gpc-native` | GA4 field encoding; the Global Privacy Control signal |
| `list-artifact-native`, `list-conversion-native` | Chrome accepts the converted block lists |
| `native-learning` | The link to the Mac learner |
| `firefox-headless` | The Firefox build |
| `idcrawl-headless` | The ID crawler |
| `mac-workspace`, `monitor-decision.test` | The Mac dashboard. The second needs Playwright on `NODE_PATH` |
| `learner-perf`, `page-policy-bench`, `worker-metrics` | Speed and memory |

These visit public websites: `real-sites`, `telemetry-crawl` and `fingerprint-demo`.
