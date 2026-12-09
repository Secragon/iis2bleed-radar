"""Bounded passive clues for deciding whether URL variants serve one website."""

from hashlib import blake2b, sha256
from html.parser import HTMLParser
import re
from urllib.parse import urljoin, urlsplit, urlunsplit


class SitePage(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.hidden = None
        self.in_title = False
        self.title = []
        self.visible = []
        self.canonical = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag in ("script", "style", "template", "svg", "noscript"):
            self.hidden = tag
        if tag == "title":
            self.in_title = True
        if tag == "link" and "canonical" in (attrs.get("rel") or "").lower():
            self.canonical = attrs.get("href")

    def handle_endtag(self, tag):
        if tag == self.hidden:
            self.hidden = None
        if tag == "title":
            self.in_title = False

    def handle_data(self, data):
        if self.hidden:
            return
        if self.in_title:
            self.title.append(data)
        self.visible.append(data)


def describe_site(response):
    """Store only a small sketch of public text, never the page body."""
    if response.status <= 0:
        return None
    content_type = response.headers.get("content-type", "").lower()
    if content_type and "html" not in content_type:
        return None
    parser = SitePage()
    try:
        parser.feed(response.text)
    except (ValueError, AssertionError):
        return None
    title = re.sub(r"\s+", " ", " ".join(parser.title)).strip().casefold()
    tokens = re.findall(r"[^\W_]+", " ".join(parser.visible).casefold())
    shingles = {" ".join(tokens[index:index + 4]) for index in range(max(0, len(tokens) - 3))}
    sketch = sorted(blake2b(shingle.encode("utf-8"), digest_size=8).hexdigest()
                    for shingle in shingles)[:256]
    canonical = ""
    if parser.canonical:
        try:
            parsed = urlsplit(urljoin(response.url, parser.canonical))
            if parsed.hostname:
                canonical = urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/",
                                        parsed.query, ""))
        except ValueError:
            pass
    return {"title": title[:160], "canonical": canonical,
            "sketch": sketch, "shingles": len(shingles),
            "prefix_sha256": sha256(response.text.encode("utf-8")).hexdigest(),
            "captured_chars": len(response.text), "truncated": response.truncated}


def equivalent_pages(left, right):
    """Require direct positive evidence before folding apex/www host variants."""
    if left.get("http_status") != 200 or right.get("http_status") != 200:
        return False
    first, second = left.get("site_identity") or {}, right.get("site_identity") or {}
    digest_a, digest_b = left.get("content_sha256"), right.get("content_sha256")
    if digest_a and digest_a == digest_b and min(first.get("captured_chars", 512),
                                                 second.get("captured_chars", 512)) >= 512:
        return True
    if (first.get("prefix_sha256") and first["prefix_sha256"] == second.get("prefix_sha256") and
            min(first.get("captured_chars", 0), second.get("captured_chars", 0)) >= 4096):
        return True
    a, b = set(first.get("sketch") or ()), set(second.get("sketch") or ())
    same_title = len(first.get("title", "")) >= 8 and first.get("title") == second.get("title")
    short_same_title = len(first.get("title", "")) >= 6 and first.get("title") == second.get("title")
    if (min(len(a), len(b)) >= 8 and short_same_title and
            min(first.get("captured_chars", 0), second.get("captured_chars", 0)) >= 2048 and
            len(a & b) / len(a | b) >= 0.9):
        return True
    if min(len(a), len(b)) < 20:
        return False
    similarity = len(a & b) / len(a | b)
    same_canonical = bool(first.get("canonical") and first.get("canonical") == second.get("canonical"))
    return (same_title and similarity >= 0.72) or (same_canonical and similarity >= 0.45)


def same_site_views(first, second):
    """Use PHP2Shell's content evidence before folding web address variants."""
    a = urlsplit(first.get("url") or "")
    b = urlsplit(second.get("url") or "")
    sa, sb = first.get("http_status"), second.get("http_status")
    if (sa not in (200, 401, 403) or sb not in (200, 401, 403) or
            first.get("connect_ip") != second.get("connect_ip") or
            not a.hostname or not b.hostname or
            a.hostname.removeprefix("www.") != b.hostname.removeprefix("www.") or
            a.port not in (None, 80 if a.scheme == "http" else 443) or
            b.port not in (None, 80 if b.scheme == "http" else 443)):
        return False
    digest = first.get("content_sha256")
    if sa != 200 or sb != 200:
        return bool(sa == sb and digest and digest == second.get("content_sha256"))
    if (digest and digest == second.get("content_sha256") and
            min((first.get("site_identity") or {}).get("captured_chars", 0),
                (second.get("site_identity") or {}).get("captured_chars", 0)) >= 4):
        return True
    return equivalent_pages(first, second)


def group_site_results(results):
    """Keep raw observations but present equivalent URL variants as one site."""
    buckets = {}
    for result in results:
        parsed = urlsplit(result.get("url") or "")
        host = parsed.hostname or ""
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        bucket_port = None if port in (80, 443) else port
        buckets.setdefault((host.removeprefix("www."), bucket_port,
                            result.get("connect_ip")), []).append(result)
    groups = []
    for items in buckets.values():
        clusters = []
        for item in items:
            matches = [cluster for cluster in clusters if any(
                same_site_views(item, member) or item.get("url") == member.get("url")
                for member in cluster)]
            if matches:
                merged = [item]
                for cluster in matches:
                    merged.extend(cluster)
                    clusters.remove(cluster)
                clusters.append(merged)
            else:
                clusters.append([item])
        for cluster in clusters:
            representative = max(cluster, key=lambda result: (
                result.get("tier", 0),
                result.get("http_status") == 200,
                urlsplit(result.get("url") or "").scheme == "https",
            ))
            display = representative.copy()
            nemesiis_source = max(cluster, key=lambda result: (
                result.get("nemesiis_tier", 0),
                bool(result.get("aspnet_version")),
                bool(result.get("aspnet_mvc_version")),
            ))
            display["nemesiis_tier"] = nemesiis_source.get("nemesiis_tier", 0)
            display["nemesiis_label"] = nemesiis_source.get("nemesiis_label", "Unconfirmed")
            display["nemesiis_evidence_url"] = nemesiis_source.get("url", "")
            display["nemesiis_evidence"] = [item for item in nemesiis_source.get("evidence", ())
                                            if item.get("signal") in ("aspnet_framework", "aspnet_generic",
                                                                      "web_forms", "aspnet_resources")]
            for field in ("aspnet_framework", "aspnet_version", "aspnet_mvc_version", "web_forms"):
                if field in nemesiis_source:
                    display[field] = nemesiis_source[field]
            display["variants"] = sorted({member.get("url", "") for member in cluster})
            groups.append(display)
    return groups
