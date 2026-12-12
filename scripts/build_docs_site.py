#!/usr/bin/env python3
"""Build the static English documentation site.

Source:  docs/*.md          (edit the markdown, not the generated HTML)
Output:  docs-site/*.html, docs-site/search-index.json

Usage:   python3 scripts/build_docs_site.py
Needs:   pip install markdown
"""
import html
import json
import pathlib
import re

import markdown

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "docs"
OUT = ROOT / "docs-site"

# (markdown source, output html, nav label, nav group)
GROUPS = [
    ("", [("README.md", "index.html", "Home")]),
    ("Getting started", [
        ("01-overview.md", "01-overview.html", "Overview & features"),
        ("02-installation.md", "02-installation.html", "Installation"),
        ("03-adding-servers.md", "03-adding-servers.html", "Adding servers"),
        ("04-building-tunnels.md", "04-building-tunnels.html", "Building tunnels"),
    ]),
    ("Operations", [
        ("05-monitoring.md", "05-monitoring.html", "Monitoring"),
        ("06-domains-and-dns.md", "06-domains-and-dns.html", "Domains & DNS"),
        ("07-ssl-certificates.md", "07-ssl-certificates.html", "SSL certificates"),
    ]),
    ("Reference", [
        ("08-troubleshooting.md", "08-troubleshooting.html", "Troubleshooting"),
    ]),
]

PAGES = [p for _, items in GROUPS for p in items]
LINK_MAP = {src: dst for src, dst, _ in PAGES}
ORDER = [(dst, label) for _, dst, label in PAGES]


def render_md(text):
    md = markdown.Markdown(
        extensions=["tables", "fenced_code", "toc", "sane_lists"],
        extension_configs={"toc": {"toc_depth": "2-3"}},
    )
    body = md.convert(text)
    body = re.sub(
        r'href="([^"#]+?\.md)(#[^"]*)?"',
        lambda m: 'href="%s%s"' % (LINK_MAP.get(m.group(1), m.group(1)), m.group(2) or ""),
        body,
    )
    return body, md.toc


def first_heading(text):
    m = re.search(r"^#\s+(.+)$", text, re.M)
    return m.group(1).strip() if m else "MControl Docs"


def first_paragraph(text):
    for block in text.split("\n\n"):
        b = block.strip()
        if b and not b.startswith(("#", "|", "```", "-", "*", ">", "1.")):
            return re.sub(r"[*_`\[\]()]", "", b).replace("\n", " ")[:160]
    return "MControl documentation."


def plain_text(body_html):
    t = re.sub(r"<[^>]+>", " ", body_html)
    t = html.unescape(t)
    return re.sub(r"\s+", " ", t).strip()


def nav_html(current):
    parts = []
    for group, items in GROUPS:
        if group:
            parts.append(f'<div class="nav-group">{html.escape(group)}</div>')
        for _, dst, label in items:
            cls = ' class="active"' if dst == current else ""
            parts.append(f'<a href="{dst}"{cls}>{html.escape(label)}</a>')
    return "\n".join(parts)


def page_html(current, title, description, body, toc, prev_, next_):
    toc_block = ""
    if toc and "<li>" in toc:
        toc_block = f'<aside class="toc"><div class="label">On this page</div>{toc}</aside>'
    else:
        toc_block = '<aside class="toc"></aside>'

    def pager_link(target, cls, label):
        if not target:
            return f'<a class="{cls} empty" href="#"></a>'
        href, name = target
        align = "next" if cls == "next" else ""
        return (f'<a class="{cls} {align}" href="{href}"><span class="label">{label}</span>'
                f'<span class="title">{html.escape(name)}</span></a>')

    pager = (f'<nav class="pager">{pager_link(prev_, "prev", "Previous")}'
             f'{pager_link(next_, "next", "Next")}</nav>')

    return f"""<!DOCTYPE html>
<html lang="en" dir="ltr" data-root="./">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)} · MControl Docs</title>
<meta name="description" content="{html.escape(description)}">
<link rel="icon" type="image/svg+xml" href="favicon.svg">
<link rel="stylesheet" href="assets/docs.css">
</head>
<body>
<header class="topbar">
  <button class="menu-btn" id="menu-btn" type="button" aria-label="Open navigation">☰</button>
  <a class="brand" href="index.html">MControl <span>Docs</span></a>
  <div class="spacer"></div>
  <span class="ext">Self-hosted server, tunnel &amp; DNS control panel</span>
</header>
<div class="layout">
  <nav class="sidebar" id="sidebar">
    <div class="search">
      <input id="search-input" type="search" placeholder="Search the docs" autocomplete="off" aria-label="Search the docs">
      <span class="hint">/</span>
    </div>
    <div class="nav" id="nav">
{nav_html(current)}
    </div>
    <div class="results" id="search-results"></div>
  </nav>
  <div class="backdrop" id="backdrop" hidden></div>
  <main>
{body}
{pager}
  </main>
  {toc_block}
</div>
<script src="assets/docs.js"></script>
</body>
</html>
"""


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    index = []
    rendered = []
    for src, dst, label in PAGES:
        text = (SRC / src).read_text(encoding="utf-8")
        body, toc = render_md(text)
        title = first_heading(text)
        rendered.append((src, dst, label, text, body, toc, title))

    for i, (src, dst, label, text, body, toc, title) in enumerate(rendered):
        prev_ = (ORDER[i - 1][0], ORDER[i - 1][1]) if i > 0 else None
        next_ = (ORDER[i + 1][0], ORDER[i + 1][1]) if i + 1 < len(ORDER) else None
        page_title = title if dst != "index.html" else "MControl Documentation"
        out = page_html(dst, page_title, first_paragraph(text), body, toc,
                        (prev_[0], prev_[1]) if prev_ else None,
                        (next_[0], next_[1]) if next_ else None)
        (OUT / dst).write_text(out, encoding="utf-8")
        index.append({"title": title, "url": dst, "text": plain_text(body)[:6000]})

    (OUT / "search-index.json").write_text(
        json.dumps(index, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    print(f"built {len(rendered)} pages into {OUT}")


if __name__ == "__main__":
    main()
