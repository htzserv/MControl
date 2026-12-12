#!/usr/bin/env python3
"""Build the static documentation site (English and Persian).

Sources:  docs/*.md        English pages
          docs/fa/*.md     Persian pages (same file names)
Output:   docs-site/*.html, docs-site/search-index.json
          docs-site/fa/*.html, docs-site/fa/search-index.json

Usage:   python3 scripts/build_docs_site.py
Needs:   pip install markdown
"""
import html
import json
import pathlib
import re
import sys

import markdown

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "docs-site"

FILES = [
    "README.md",
    "01-overview.md",
    "02-installation.md",
    "03-adding-servers.md",
    "04-building-tunnels.md",
    "05-monitoring.md",
    "06-domains-and-dns.md",
    "07-ssl-certificates.md",
    "08-troubleshooting.md",
]

OUT_NAME = {f: ("index.html" if f == "README.md" else f[:-3] + ".html") for f in FILES}

LANGS = {
    "en": {
        "src": ROOT / "docs",
        "out": OUT,
        "html_lang": "en",
        "dir": "ltr",
        "root": "./",
        "fonts": "",
        "title_home": "MControl Documentation",
        "suffix": "MControl Docs",
        "switch": ("فارسی", ""),
        "ui": {
            "brand": "Docs", "menu": "Open navigation", "tagline": "Self-hosted server, tunnel &amp; DNS control panel",
            "search": "Search the docs", "toc": "On this page", "prev": "Previous", "next": "Next",
            "copy": "Copy", "copied": "Copied", "no_results": "No matches for",
        },
        "groups": [
            ("", [("README.md", "Home")]),
            ("Getting started", [
                ("01-overview.md", "Overview & features"),
                ("02-installation.md", "Installation"),
                ("03-adding-servers.md", "Adding servers"),
                ("04-building-tunnels.md", "Building tunnels"),
            ]),
            ("Operations", [
                ("05-monitoring.md", "Monitoring"),
                ("06-domains-and-dns.md", "Domains & DNS"),
                ("07-ssl-certificates.md", "SSL certificates"),
            ]),
            ("Reference", [("08-troubleshooting.md", "Troubleshooting")]),
        ],
    },
    "fa": {
        "src": ROOT / "docs" / "fa",
        "out": OUT / "fa",
        "html_lang": "fa",
        "dir": "rtl",
        "root": "./",
        "fonts": '<link rel="preconnect" href="https://fonts.googleapis.com">\n'
                 '<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>\n'
                 '<link href="https://fonts.googleapis.com/css2?family=Vazirmatn:wght@400;600;700&display=swap" rel="stylesheet">',
        "title_home": "مستندات MControl",
        "suffix": "مستندات MControl",
        "switch": ("English", ""),
        "ui": {
            "brand": "مستندات", "menu": "باز کردن منو", "tagline": "پنل مدیریت خودمیزبان سرور، تانل و DNS",
            "search": "جستجو در مستندات", "toc": "در این صفحه", "prev": "قبلی", "next": "بعدی",
            "copy": "کپی", "copied": "کپی شد", "no_results": "نتیجه‌ای برای",
        },
        "groups": [
            ("", [("README.md", "خانه")]),
            ("شروع کار", [
                ("01-overview.md", "نمای کلی و قابلیت‌ها"),
                ("02-installation.md", "نصب و ورود"),
                ("03-adding-servers.md", "افزودن سرور"),
                ("04-building-tunnels.md", "ساخت تانل"),
            ]),
            ("کار روزمره", [
                ("05-monitoring.md", "پایش"),
                ("06-domains-and-dns.md", "دامنه‌ها و DNS"),
                ("07-ssl-certificates.md", "گواهی SSL"),
            ]),
            ("مرجع", [("08-troubleshooting.md", "عیب‌یابی")]),
        ],
    },
}

CSS_PATH = "assets/docs.css"


def unicode_slugify(value, separator):
    """Anchor ids that keep Persian letters (the default slugger drops them)."""
    value = re.sub(r"[^\w\s-]", "", value.strip().lower())
    return re.sub(r"[\s_-]+", separator, value).strip(separator)


def render_md(text, lang):
    md = markdown.Markdown(
        extensions=["tables", "fenced_code", "toc", "sane_lists"],
        extension_configs={"toc": {"toc_depth": "2-3", "slugify": unicode_slugify}},
    )
    body = md.convert(text)
    body = re.sub(
        r'href="([^"#]+?\.md)(#[^"]*)?"',
        lambda m: 'href="%s%s"' % (OUT_NAME.get(m.group(1), m.group(1)), m.group(2) or ""),
        body,
    )
    return body, md.toc


def first_heading(text):
    m = re.search(r"^#\s+(.+)$", text, re.M)
    return m.group(1).strip() if m else "MControl"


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


def nav_html(cfg, current):
    parts = []
    for group, items in cfg["groups"]:
        if group:
            parts.append(f'<div class="nav-group">{html.escape(group)}</div>')
        for f, label in items:
            dst = OUT_NAME[f]
            cls = ' class="active"' if dst == current else ""
            parts.append(f'<a href="{dst}"{cls}>{html.escape(label)}</a>')
    return "\n".join(parts)


def page_html(cfg, current, title, description, body, toc, prev_, next_):
    ui = cfg["ui"]
    toc_block = ('<aside class="toc"><div class="label">%s</div>%s</aside>' % (ui["toc"], toc)
                 if toc and "<li>" in toc else '<aside class="toc"></aside>')

    def pager_link(target, cls, label):
        if not target:
            return f'<a class="{cls} empty" href="#"></a>'
        href, name = target
        return (f'<a class="{cls}" href="{href}"><span class="label">{label}</span>'
                f'<span class="title">{html.escape(name)}</span></a>')

    pager = (f'<nav class="pager">{pager_link(prev_, "prev", ui["prev"])}'
             f'{pager_link(next_, "next", ui["next"])}</nav>')

    sw_label, _ = cfg["switch"]
    sw_href = ("fa/" if cfg["html_lang"] == "en" else "../") + current
    return f"""<!DOCTYPE html>
<html lang="{cfg['html_lang']}" dir="{cfg['dir']}" data-root="{cfg['root']}">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)} · {cfg['suffix']}</title>
<meta name="description" content="{html.escape(description)}">
<link rel="icon" type="image/svg+xml" href="{'../' if cfg['html_lang'] == 'fa' else ''}favicon.svg">
{cfg['fonts']}
<link rel="stylesheet" href="{'../' if cfg['html_lang'] == 'fa' else ''}{CSS_PATH}">
</head>
<body>
<header class="topbar">
  <button class="menu-btn" id="menu-btn" type="button" aria-label="{ui['menu']}">☰</button>
  <a class="brand" href="index.html">MControl <span>{ui['brand']}</span></a>
  <div class="spacer"></div>
  <a class="lang" href="{sw_href}" hreflang="{'fa' if cfg['html_lang'] == 'en' else 'en'}">{sw_label}</a>
  <span class="ext">{ui['tagline']}</span>
</header>
<div class="layout">
  <nav class="sidebar" id="sidebar">
    <div class="search">
      <input id="search-input" type="search" placeholder="{ui['search']}" autocomplete="off" aria-label="{ui['search']}">
      <span class="hint">/</span>
    </div>
    <div class="nav" id="nav">
{nav_html(cfg, current)}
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
<script>window.DOCS_UI={{copy:{json.dumps(ui['copy'], ensure_ascii=False)},copied:{json.dumps(ui['copied'], ensure_ascii=False)},noResults:{json.dumps(ui['no_results'], ensure_ascii=False)}}};</script>
<script src="{'../' if cfg['html_lang'] == 'fa' else ''}assets/docs.js"></script>
</body>
</html>
"""


def build(lang):
    cfg = LANGS[lang]
    cfg["out"].mkdir(parents=True, exist_ok=True)
    flat = [(f, label) for _, items in cfg["groups"] for f, label in items]
    rendered = []
    for f, _label in flat:
        text = (cfg["src"] / f).read_text(encoding="utf-8")
        body, toc = render_md(text, lang)
        rendered.append((f, text, body, toc))

    index = []
    for i, (f, text, body, toc) in enumerate(rendered):
        dst = OUT_NAME[f]
        title = first_heading(text)
        prev_ = (OUT_NAME[flat[i - 1][0]], flat[i - 1][1]) if i > 0 else None
        next_ = (OUT_NAME[flat[i + 1][0]], flat[i + 1][1]) if i + 1 < len(flat) else None
        page_title = cfg["title_home"] if dst == "index.html" else title
        out = page_html(cfg, dst, page_title, first_paragraph(text), body, toc, prev_, next_)
        (cfg["out"] / dst).write_text(out, encoding="utf-8")
        index.append({"title": title, "url": dst, "text": plain_text(body)[:6000]})

    (cfg["out"] / "search-index.json").write_text(
        json.dumps(index, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    return len(rendered)


def main():
    total = 0
    for lang in LANGS:
        total += build(lang)
    print(f"built {total} pages (en + fa) into {OUT}")


if __name__ == "__main__":
    sys.exit(main())
