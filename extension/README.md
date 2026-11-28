# Skyfall Browser Extension

A minimal Chrome/Firefox extension (Manifest V3) for the local **Skyfall**
OSINT API.

It can:

- add a context-menu item **“Investigate with Skyfall”** for selected text and
  send it as a `username`;
- open a popup with type selection (username / email / domain), a value field,
  and a **“Запустить”** button;
- show a short `analysis.summary` and the request status after the API responds.

> The extension is a thin client for a **local** Skyfall instance. It does not
> contain an LLM, API keys, or any analytics.

---

## Requirements

1. Skyfall is running locally:

   ```bash
   python app.py
   # API: http://127.0.0.1:8000
   ```

2. Chrome/Edge (recent version) or Firefox 109+.

No build step or npm install is required.

---

## Install in Chrome / Edge

1. Open `chrome://extensions` (or `edge://extensions`).
2. Enable **Developer mode**.
3. Click **Load unpacked**.
4. Select the `extension/` folder.
5. Pin **Skyfall OSINT Helper** to the toolbar.

The extension declares a host permission for
`http://127.0.0.1:8000/*`, so requests to the local API work without CORS
configuration on the Skyfall side.

### Install in Firefox (temporary)

Firefox MV3 does **not** support `background.service_worker` yet; it uses
`background.scripts`. A separate Firefox manifest is included:

```bash
cp -r extension extension-firefox
cp extension-firefox/manifest.firefox.json extension-firefox/manifest.json
```

1. Open `about:debugging#/runtime/this-firefox`.
2. Click **Load Temporary Add-on…**.
3. Select `extension-firefox/manifest.json`.
4. The extension stays loaded until Firefox restarts.

For persistent installation in Firefox, package/sign the extension or use
`about:config` with `xpinstall.signatures.required=false` in a developer build.

---

## Usage

### Context menu

1. Select text on any page (a username).
2. Right-click → **Investigate with Skyfall**.
3. The request is sent to `POST /api/investigate` with:

   ```json
   {
     "input_type": "username",
     "value": "selected text",
     "language": "ru",
     "use_ai": true,
     "use_dorks": false
   }
   ```

4. The toolbar badge shows `…` while working, then `✓` or `!`. Hover the icon
   to see the summary or error. The full JSON report is saved by Skyfall in
   `output/`.

### Popup

1. Click the extension icon.
2. Choose **Ник**, **Email**, or **Домен**.
3. Enter a value and click **Запустить**.
4. The popup shows the API status, `analysis.summary`, mode, and report path.

The popup waits up to 4 minutes; a slow local LLM can take a while.

---

## Files

```text
extension/
├── manifest.json      # Chrome/Edge Manifest V3 (service_worker)
├── manifest.firefox.json  # Firefox MV3 variant (background.scripts)
├── background.js      # context menu + POST to /api/investigate
├── popup.html         # popup form
├── popup.js           # popup request + summary renderer
├── popup.css          # dark Skyfall theme (blue accent)
├── icons/             # 16/32/48/128 px icons
└── README.md
```

## Permissions

| Permission | Purpose |
|---|---|
| `contextMenus` | Add “Investigate with Skyfall” for selected text |
| `activeTab` | Reserved for the current tab context |
| `scripting` | Reserved for future in-page helpers |
| `host_permissions` (`127.0.0.1:8000`) | Allow fetch to the local API |

The extension does not request `<all_urls>`, tabs, cookies, or history access.

---

## Change the API address

The default is `http://127.0.0.1:8000`. If Skyfall uses another port, update:

1. `manifest.json` → `host_permissions`;
2. `background.js` → `API_URL`;
3. `popup.js` → `API_URL`.

Then reload the extension on `chrome://extensions`.

---

## Troubleshooting

### “Не удалось подключиться” / fetch failed

- Make sure `python app.py` is running.
- Open <http://127.0.0.1:8000/api/health> in a browser.
- Check that the port matches `host_permissions` and `API_URL`.

### `HTTP 422` or “Ошибка”

- The API validates `input_type` (`username|email|domain`) and `value`.
- For the context menu, selected text is always sent as `username`.
- For email/domain use the popup type selector.

### The request takes too long

- Local Ollama can take minutes. The popup waits up to 4 minutes.
- Check the Skyfall log at `~/osint_helper/logs/` or the web UI logs.
- Raw Mode (`use_ai=false`) is faster but not exposed in this basic popup.

### The context menu does not appear

- Reload the extension.
- Context menus are created by the background service worker on install/startup.
- Make sure text is selected before right-clicking.

### Firefox: temporary add-on disappears

This is expected for `about:debugging`; Firefox removes temporary add-ons on
restart. Use a signed package for permanent installation.

---

## Security notes

- The extension talks only to `127.0.0.1`.
- Do not expose the Skyfall API on a public interface without authentication.
- Selected text is sent to the local Skyfall API and may be processed by the
  configured LLM (local Ollama or a cloud provider). Use Raw Mode or local Ollama
  for sensitive data.
