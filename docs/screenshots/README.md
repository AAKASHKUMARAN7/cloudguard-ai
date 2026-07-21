# Screenshots

Drop two PNGs in this folder and they will render in the main README:

| File | What to capture |
|------|-----------------|
| `dashboard.png` | `http://localhost:8080` — the **Overview** tab, after a scan, so the stat cards, timeline and activity feed are all populated |
| `grafana.png`   | `http://localhost:3000` — the CloudGuard dashboard with the severity donut and control bar chart showing data |

Then add these two lines back under the *HTML Dashboard* section of the
root `README.md`:

```markdown
![CloudGuard AI dashboard](docs/screenshots/dashboard.png)
![Grafana NIST dashboard](docs/screenshots/grafana.png)
```

Crop to the browser viewport only — no taskbar, no other tabs, no
personal information in the window chrome.
