# Documentation site

## Local preview

Use Python 3.13 from the repository root. Only dependency installation needs network access.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r site/requirements.txt
.venv/bin/python site/build.py
.venv/bin/python -m http.server 8000 --bind 127.0.0.1 --directory _site
```

Open `http://127.0.0.1:8000/parapet/`. Edit a guide such as [Defender GO 2K installation](../docs/devices/defender-go-2k.md), rerun the build command and refresh. The build replaces `_site/parapet/` and checks links and heading anchors. GitHub links default to `jonson/parapet`. Use `--repository OWNER/parapet` to preview a fork.

## Device guides

Link each camera’s installation guide and illustration from [Supported Devices](../docs/devices/README.md). List its guides and assets in `PAGES` and `ASSETS` in [build.py](build.py). Each device guide starts with the camera name and model, then links to the other guides with the current section in bold.

The homepage uses the part of the project README above the first horizontal rule. Its Live image opens the dashboard gallery. The `DASHBOARD` list in `build.py` sets the screenshot order, labels and filenames. Each view has light and dark versions in desktop (1120 × 568) and mobile (412 × 781) proportions. Use sample data and check all visible fields for private information before adding screenshots.

## Documentation topics

Add each article to `PAGES` and list it in `GUIDES` in [build.py](build.py). Each topic has a URL path, a menu label and extra filter terms such as `CBR`. The order sets the previous and next links. The filter runs in the browser.

## Firmware releases

Keep “First release pending” until the artifacts are available. Use the exact dashboard name, for example `26.12.0`, with the actual release date (YYYY-MM-DD), generation, source revision, compatible base and eligible installed generations. Distinguish snapshots by generation and revision. Only the Git tag carries the leading `v`.

In [GO 2K Downloads](../docs/devices/defender-go-2k-downloads.md), replace “First release pending” with the version and date. Link both filenames and their checksum files to the versioned release assets. For example, use `https://github.com/OWNER/parapet/releases/download/v26.12.0/application.ota` and the same tagged path for `upg.bin.enc`, `upg.bin.enc.md5` and `SHA256SUMS`. Never overwrite an existing asset. Keep binaries outside the Pages artifact.

For subsequent releases, move the outgoing version and its links to the top of **Previous releases**. Keep the **microSD installer** and **OTA update** headings on the latest release so the guides link to the correct files.

## Pages deployment

Deployment is off by default.

The Pages workflow uses the GitHub repository that runs the build. To reproduce it locally, replace `OWNER` with the GitHub owner.

```sh
.venv/bin/python site/build.py --repository OWNER/parapet
```

Review the contents of `_site/parapet/` before publishing. The [builder](build.py) lists the allowed Markdown pages and assets. Keep the list explicit. Never add firmware, device data, keys, backups or private photos.

Follow these steps only after publication is approved for the GitHub repository named `parapet`.

1. Under **Settings → Pages**, choose **GitHub Actions** as the publishing source.
2. Under **Settings → Secrets and variables → Actions → Variables**, set the repository variable `PARAPET_PAGES` to `true`.
3. Run [Documentation site](../.github/workflows/pages.yml) on the default branch or push to that branch. The project URL is `https://OWNER.github.io/parapet/`.

Other branches and pull requests only build and check the site. Remove the variable to stop future deployments. This leaves any existing publication online.
