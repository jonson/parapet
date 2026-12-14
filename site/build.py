"""Render the reviewed Markdown and assets for the /parapet/ project site."""

import argparse
import posixpath
import re
import shutil
from html import escape
from pathlib import Path
from string import Template
from urllib.parse import urlsplit

import markdown
from bs4 import BeautifulSoup

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "_site" / "parapet"
BASE = "/parapet/"

# Only these documents and assets go into the Pages artifact.
PAGES = {
    "README.md": "",
    "docs/devices/README.md": "devices",
    "docs/devices/defender-go-2k.md": "devices/defender-go-2k",
    "docs/devices/defender-go-2k-update.md": "devices/defender-go-2k/update",
    "docs/devices/defender-go-2k-restore.md": "devices/defender-go-2k/restore",
    "docs/devices/defender-go-2k-downloads.md": "devices/defender-go-2k/downloads",
    "docs/devices/defender-go-2k-hardware.md": "devices/defender-go-2k/hardware",
    "docs/configuration.md": "documentation",
    "docs/encoding.md": "documentation/encoding",
    "docs/snapshots.md": "documentation/snapshots",
    "docs/night-vision.md": "documentation/night-vision",
    "docs/timestamps.md": "documentation/timestamps",
    "docs/network.md": "documentation/network",
    "docs/firmware.md": "documentation/firmware",
    "docs/recovery.md": "troubleshooting",
}
# Live reuses the README screenshot. The other tabs use sample camera data.
DASHBOARD = (
    ("Live", "dashboard", ""),
    ("Streams", "dashboard-streams", "Main and substream video and snapshot addresses"),
    ("Settings", "dashboard-settings", "Camera network, access and system settings"),
    ("Status", "dashboard-status", "Encoder, Wi-Fi, storage and memory readings"),
)
ASSETS = (
    "branding/tokens.css", "branding/favicon.svg", "site/style.css", "site/topics.js",
    "docs/assets/defender-go-2k-reset.jpg",
    "docs/assets/camera-setup.png", "docs/assets/defender-go-2k.svg",
    "site/gallery.js",
    *(f"docs/assets/{stem}-{size}-{theme}.webp" for _, stem, _ in DASHBOARD
      for size in ("desktop", "mobile") for theme in ("dark", "light")),
)
TABS = {
    "Devices": "devices",
    "Documentation": "documentation",
    "Troubleshooting": "troubleshooting",
}

# The left menu and reading order use the same topic list.
GUIDES = {
    "Video": (
        ("documentation", "RTSP streams", "H.264 TCP Digest credentials password resolution"),
        ("documentation/encoding", "Video encoding", "AVBR CBR VBR bitrate rate control keyframes fps"),
        ("documentation/snapshots", "Snapshots and metrics", "JPEG API token Prometheus JSON"),
    ),
    "Camera": (
        ("documentation/night-vision", "Night vision", "infrared exposure spotlight picture"),
        ("documentation/timestamps", "Timestamps", "NTP clock time date overlay"),
        ("documentation/network", "Change Wi-Fi", "network SSID IP address setup"),
        ("documentation/firmware", "Firmware", "OTA updates signed unsigned signing keys security rollback restore stock firmware uninstall Defender factory reset"),
    ),
}


def page_url(slug):
    return BASE + (slug + "/" if slug else "")


def resolve_links(source, doc, repository):
    for tag in doc.select("a[href], img[src]"):
        attr = "src" if tag.name == "img" else "href"
        url = urlsplit(tag[attr])
        if url.scheme == "https" and attr == "href":
            continue
        if url.scheme or url.netloc or url.path.startswith("/") or url.query:
            raise ValueError(f"{source}: unexpected URL {tag[attr]}")
        path = posixpath.normpath(posixpath.join(posixpath.dirname(source), url.path)) if url.path else source
        target = ROOT / path
        if not target.exists() or not target.resolve().is_relative_to(ROOT):
            raise ValueError(f"{source}: missing or unsafe link {tag[attr]}")
        if path in ASSETS:
            tag[attr] = BASE + path
        elif attr == "src":
            raise ValueError(f"{source}: unapproved image {path}")
        elif path in PAGES:
            tag[attr] = page_url(PAGES[path])
        else:
            kind = "tree" if target.is_dir() else "blob"
            tag[attr] = f"https://github.com/{repository}/{kind}/HEAD/{path}"
        if url.fragment:
            tag[attr] += "#" + url.fragment


def device_navigation(doc, slug):
    nav = doc.select_one("h1 + p")
    nav.name = "nav"
    nav.attrs = {"class": "device-nav", "aria-label": doc.h1.get_text()}
    for separator in nav.find_all(string=True, recursive=False):
        separator.extract()
    current = nav.strong
    current.name = "a"
    current.attrs = {"href": page_url(slug), "aria-current": "page"}
    return current.get_text()


def defender_go_2k_controls(doc):
    photo = doc.find("a", href=BASE + "docs/assets/defender-go-2k-reset.jpg")
    photo["class"] = "port-photo"
    photo["title"] = "Open full photo"
    photo.img["loading"] = "lazy"
    for label in ("microSD", "Reset"):
        marker = doc.new_tag("span", attrs={"aria-hidden": "true"})
        marker.string = label
        photo.append(marker)

    signals = doc.find(id="power-on-and-release-reset").find_next("ul")
    signals["class"] = "signals"
    for row, pattern in zip(signals.find_all("li"), ("rapid", "steady", "rapid", "pair"), strict=True):
        row["class"] = pattern
    signals.insert_before(BeautifulSoup(
        '<label class="motion"><input type="checkbox"> Show flashing lights</label>', "html.parser"))

    preview = doc.find("a", href=BASE + "docs/assets/camera-setup.png")
    details = doc.new_tag("details")
    summary = doc.new_tag("summary")
    summary.string = preview.get_text()
    details.append(summary)
    details.append(doc.new_tag("img", src=preview["href"], alt="Wi-Fi and camera settings on the setup page"))
    preview.replace_with(details)


def topic_navigation(slug):
    sections = []
    topics = []
    index = None
    for group, items in GUIDES.items():
        links = []
        for path, label, terms in items:
            current = ""
            if path == slug:
                current = ' aria-current="page"'
                category = group
                index = len(topics)
            topics.append((path, label))
            links.append(f'<a href="{page_url(path)}"{current} data-terms="{escape(terms)}">{escape(label)}</a>')
        sections.append(f'<section><h2>{escape(group)}</h2>{"".join(links)}</section>')

    if index is None:
        raise ValueError(f"{slug}: missing from topic navigation")

    menu = f"""
    <nav class="topics" aria-label="Topics">
      <button hidden aria-expanded="false" aria-controls="topic-list">Topics</button>
      <div id="topic-list">
        <input hidden type="search" autocomplete="off" aria-label="Filter topics" placeholder="Filter topics">
        {"".join(sections)}
        <p role="status" hidden>No matching topics</p>
      </div>
    </nav>"""
    adjacent = []
    for step, rel, direction in ((-1, "prev", "Previous"), (1, "next", "Next")):
        if 0 <= index + step < len(topics):
            path, label = topics[index + step]
            adjacent.append(f'<a rel="{rel}" href="{page_url(path)}">'
                            f'<span>{direction}</span>{escape(label)}</a>')
    pager = f'<nav class="pager" aria-label="Related topics">{"".join(adjacent)}</nav>'
    return menu, category, pager


def dashboard_gallery(live):
    buttons, pictures = [], []
    for label, stem, alt in DASHBOARD:
        src = BASE + "docs/assets/" + stem
        buttons.append(f'<button type="button">{label}</button>')
        pictures.append(f"""
          <picture>
            <source data-light="(max-width: 640px)" media="(max-width: 640px) and (prefers-color-scheme: light)" srcset="{src}-mobile-light.webp">
            <source media="(max-width: 640px)" srcset="{src}-mobile-dark.webp">
            <source data-light="all" media="(prefers-color-scheme: light)" srcset="{src}-desktop-light.webp">
            <img src="{src}-desktop-dark.webp" alt="{escape(alt or live["alt"])}">
          </picture>""")
    return f"""
        <figure class="preview" aria-label="Dashboard screenshots">
          <div class="gallery-controls" role="group" aria-label="Choose a screenshot" hidden>
            <button type="button" aria-label="Previous screenshot"><svg aria-hidden="true" viewBox="0 0 24 24"><path d="m15 5-7 7 7 7"/></svg></button>
            <div class="gallery-tabs">{"".join(buttons)}</div>
            <button type="button" aria-label="Next screenshot"><svg aria-hidden="true" viewBox="0 0 24 24"><path d="m9 5 7 7-7 7"/></svg></button>
          </div>
          <div class="gallery-track" tabindex="0" role="group" aria-label="Dashboard preview">
            {"".join(pictures)}
          </div>
          <figcaption>
            <span>Defender GO 2K · Dashboard preview</span>
            <span class="gallery-status" aria-live="polite"></span>
            <a hidden href="{live["src"]}">Full size <svg aria-hidden="true" viewBox="0 0 24 24"><path d="M6 18 18 6M7 6h11v11"/></svg></a>
          </figcaption>
        </figure>
        <script defer src="{BASE}site/gallery.js"></script>"""


def render(source, slug, layout, repository):
    content = (ROOT / source).read_text()
    if not slug:
        content = content.partition("\n---\n")[0]
    html = markdown.markdown(content, extensions=["tables", "fenced_code", "toc", "md_in_html"])
    doc = BeautifulSoup(html, "html.parser")
    resolve_links(source, doc, repository)
    title = doc.h1.get_text() + " · Parapet"
    description = None
    aside = ""
    sidebar = ""
    pager = ""
    section = slug.partition("/")[0]
    if not slug:
        title = "Parapet · Local IP camera firmware for Defender GO 2K (IP3MCB1A)"
        doc.h1.string = "Local IP camera firmware"
        screenshot = doc.img
        screenshot.parent.extract()
        aside = dashboard_gallery(screenshot)
        doc.find("a", href=page_url("devices")).parent["class"] = "actions"
    else:
        if slug.startswith("devices/"):
            section_name = device_navigation(doc, slug)
            title = f"{doc.h1.get_text()} {section_name} · Parapet"
        if slug == "devices/defender-go-2k":
            defender_go_2k_controls(doc)
            title = "Defender GO 2K (IP3MCB1A) installation · Parapet"
            description = "Set up your Defender GO 2K without a cloud account. Install Parapet from a microSD card, connect to Wi-Fi and save the original firmware backup."
        elif slug == "devices/defender-go-2k/update":
            description = "Update Parapet on the Defender GO 2K (IP3MCB1A) from the camera’s local dashboard."
        elif slug == "devices/defender-go-2k/restore":
            description = "What you need to restore stock Defender GO 2K firmware, how to prepare the microSD card and how to check the result."
        elif slug == "devices/defender-go-2k/downloads":
            description = "Parapet firmware for the Defender GO 2K (IP3MCB1A). Find the microSD installer, OTA updates and previous releases."
        elif section == "documentation":
            sidebar, category, pager = topic_navigation(slug)
            doc.h1.insert_before(BeautifulSoup(
                f'<div class="trail">Documentation <span aria-hidden="true">/</span> {category}</div>',
                "html.parser"))

    if not description:
        description = doc.p.get_text().strip()
        if len(description) > 180:
            description = description.split(". ", 1)[0] + "."

    tabs = []
    for label, path in TABS.items():
        current = ""
        if section == path:
            current = ' aria-current="page"' if slug == path else ' aria-current="true"'
        if label == "Documentation":
            label = '<span class="long-label">Documentation</span><span class="short-label">Docs</span>'
        tabs.append(f'<a href="{page_url(path)}"{current}>{label}</a>')
    return layout.substitute(
        base=BASE, title=escape(title), description=escape(description),
        logo=(ROOT / "branding/logo.svg").read_text(), tabs="".join(tabs),
        repository=repository,
        slug=slug.rsplit("/", 1)[-1] or "home", article=str(doc), aside=aside,
        sidebar=sidebar, pager=pager,
    )


def check_links():
    assets = {BASE + asset for asset in ASSETS}
    pages = {}
    for slug in PAGES.values():
        pages[page_url(slug)] = BeautifulSoup((OUTPUT / slug / "index.html").read_text(), "html.parser")
    for page, doc in pages.items():
        for tag in doc.select("[href], [src], [srcset]"):
            href = tag.get("href") or tag.get("src") or tag["srcset"]
            url = urlsplit(href)
            if url.scheme == "https":
                continue
            path = url.path or page
            if path not in pages and path not in assets:
                raise ValueError(f"{page}: missing target {href}")
            if url.fragment and not pages[path].find(id=url.fragment):
                raise ValueError(f"{page}: missing heading {href}")


def build(repository):
    for path in (*PAGES, *ASSETS, "site/layout.html", "branding/logo.svg"):
        if (ROOT / path).resolve(strict=True) != ROOT / path:
            raise ValueError(f"Refusing symlink in site inputs: {path}")
    layout = Template((ROOT / "site/layout.html").read_text())
    if OUTPUT.exists():
        shutil.rmtree(OUTPUT)
    for asset in ASSETS:
        (OUTPUT / asset).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / asset, OUTPUT / asset)
    for source, slug in PAGES.items():
        page = OUTPUT / slug / "index.html"
        page.parent.mkdir(parents=True, exist_ok=True)
        page.write_text(render(source, slug, layout, repository))
    check_links()
    print(f"Built and checked {len(PAGES)} pages in {OUTPUT.relative_to(ROOT)}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", default="jonson/parapet", help="Link source files on GitHub (owner/parapet)")
    args = parser.parse_args()
    if not re.fullmatch(r"[\w.-]+/[\w.-]+", args.repository):
        parser.error("expected owner/repository")
    build(args.repository)
