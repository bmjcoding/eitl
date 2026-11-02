"""HTML built by functions that escape everything they're given.

Text and attribute values are always escaped; only `Markup` (what these
functions return) passes through as it is. Pages carry no script and no inline
style, so the content security policy can stay `default-src 'self'`.
"""

import html
import json
from urllib.parse import quote

_VOID = {"input", "meta", "link", "br"}


class Markup(str):
    __slots__ = ()


def esc(value) -> Markup:
    return value if isinstance(value, Markup) else Markup(html.escape(str(value), quote=True))


def _flat(children):
    for c in children:
        if c is None or c is False:
            continue
        if isinstance(c, list | tuple):
            yield from _flat(c)
        else:
            yield esc(c)


def h(tag: str, *children, **attrs) -> Markup:
    rendered = "".join(f" {k.rstrip('_').replace('_', '-')}" + ("" if v is True else f'="{esc(v)}"')
                       for k, v in attrs.items() if v is not None and v is not False)
    if tag in _VOID:
        return Markup(f"<{tag}{rendered}>")
    return Markup(f"<{tag}{rendered}>{''.join(_flat(children))}</{tag}>")


def path(*segments) -> str:
    """A same-origin path from ids, each segment quoted."""
    return "/" + "/".join(quote(str(s), safe="") for s in segments)


def pretty(value) -> Markup:
    return h("pre", json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False))


def link(href: str, text) -> Markup:
    return h("a", text, href=href)


def form(action: str, csrf: str, button: str, *controls, hidden: dict | None = None) -> Markup:
    fields = [h("input", type="hidden", name=k, value=v) for k, v in (hidden or {}).items()]
    return h("form", h("input", type="hidden", name="csrf", value=csrf), fields, controls,
             h("button", button, type="submit"), method="post", action=action)


def text_input(name: str, label: str, *, value: str = "", required: bool = False) -> Markup:
    return h("label", label, " ", h("input", type="text", name=name, value=value, required=required))


def select(name: str, label: str, options) -> Markup:
    return h("label", label, " ", h("select", [h("option", o, value=o) for o in options], name=name))


def table(headings, rows) -> Markup:
    return h("table", h("tr", [h("th", x) for x in headings]), [h("tr", [h("td", c) for c in r]) for r in rows])


def page(title: str, *body, who: str | None = None, csrf: str | None = None, refresh: str | None = None) -> bytes:
    header = [link("/", "EITL")]
    if who is not None:
        header += [" · ", who, " ", form("/logout", csrf, "Sign out")]
    head = [h("meta", charset="utf-8"), h("title", f"{title} · EITL"),
            h("link", rel="stylesheet", href="/static/eitl.css")]
    if refresh is not None:  # a same-site navigation, so the strict session cookie is sent
        head.append(h("meta", http_equiv="refresh", content=f"0; url={refresh}"))
    doc = h("html", h("head", head), h("body", h("header", header), h("main", h("h1", title), body)), lang="en")
    return ("<!doctype html>\n" + doc).encode()
