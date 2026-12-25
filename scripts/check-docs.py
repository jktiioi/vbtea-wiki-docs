#!/usr/bin/env python3
"""Validate Markdown documentation and media files in the public docs repository."""
import re
import struct
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
MEDIA = ROOT / "media"

MEDIA_MAX_BYTES = 1 * 1024 * 1024  # 1 MB hard cap
MEDIA_MAX_EDGE_PX = 8192
MEDIA_MAX_PIXELS = 25_000_000
SAFE_MEDIA_FILENAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,120}\.(?:webp|png|jpg|jpeg|gif|avif)$", re.I)

DOWNLOAD_GROUP_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{1,47}$")
DOWNLOAD_LEAF_RE = re.compile(r"^::downloads(?:\[([^\]]*)\])?[ \t]*$")
DOWNLOAD_CONTAINER_RE = re.compile(r"^(:{3,})downloads(?:\[([^\]]*)\])?[ \t]*$")
SAFE_INLINE_HTML_RE = re.compile(r"^</?(?:br|sub|sup)\s*/?>$", re.I)
AUTOLINK_RE = re.compile(r"^<(?:https?://[^\s<>]+|mailto:[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+)>$", re.I)
SHORTENER_DOMAINS = {
    "bit.ly", "bitly.com", "tinyurl.com", "t.co", "t.cn", "goo.gl", "ow.ly", "is.gd", "v.gd",
    "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "suo.im", "dwz.cn", "url.cn",
    "s.id", "tiny.cc", "clck.ru", "adf.ly", "short.io", "bl.ink", "lnkd.in", "t.ly",
}
EXECUTABLE_EXT_RE = re.compile(
    r"\.(exe|msi|msp|bat|cmd|scr|ps1|psm1|vbs|vbe|hta|pif|cpl|reg|apk|dmg|pkg|appimage|iso)$",
    re.I,
)


def is_raw_ip_host(host: str) -> bool:
    h = (host or "").strip().lower()
    if not h:
        return False
    if h == "localhost" or h.endswith(".local") or h.endswith(".internal"):
        return True
    if h.startswith("[") and h.endswith("]"):
        return True
    if ":" in h:
        return True
    if re.match(r"^(?:\d{1,3}\.){3}\d{1,3}$", h):
        return True
    if re.match(r"^(?:\d+|0x[0-9a-f]+)$", h, re.I):
        return True
    return False


def host_in_set(host: str, domains: set[str]) -> bool:
    h = (host or "").strip().lower()
    return any(h == d or h.endswith(f".{d}") for d in domains)


def check_community_link(raw_url: str) -> str | None:
    u = (raw_url or "").strip()
    if not u or u.startswith("#"):
        return None
    if u.startswith("/"):
        if u.startswith("//") or "\\" in u:
            return f"unsafe relative URL '{u}'"
        return None
    if re.match(r"^mailto:[^\s@]+@[^\s@]+\.[^\s@]+$", u, re.I):
        return None
    if re.match(r"^(?:javascript|data|vbscript|file|blob):", u, re.I):
        return f"disallowed URL scheme '{u}'"
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", u):
        return None
    parsed = urlsplit(u)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        return f"disallowed URL scheme '{u}'"
    host = (parsed.hostname or "").lower()
    if not host:
        return f"missing hostname in URL '{u}'"
    if is_raw_ip_host(host):
        return f"raw IP or local host link is disallowed: '{u}'"
    if host_in_set(host, SHORTENER_DOMAINS):
        return f"shortened URL ({host}) is disallowed; please use the full destination URL: '{u}'"
    path_decoded = unquote(parsed.path or "")
    if EXECUTABLE_EXT_RE.search(path_decoded):
        return f"direct executable/installer link is disallowed in public docs: '{u}'"
    return None


def inspect_media_file(path: Path) -> list[str]:
    """Validate media filename, size, real magic bytes, dimensions, and absence of privacy metadata."""
    rel = path.relative_to(ROOT).as_posix()
    issues: list[str] = []
    if not SAFE_MEDIA_FILENAME_RE.match(path.name):
        return [f"{rel}: unsafe or unsupported media filename (allowed: png/jpg/jpeg/webp/gif/avif)."]
    data = path.read_bytes()
    if len(data) < 12:
        return [f"{rel}: image file is empty or truncated."]
    if len(data) > MEDIA_MAX_BYTES:
        return [f"{rel}: image exceeds 1 MB limit ({len(data)} bytes)."]

    head_txt = data[:256].decode("latin-1", errors="ignore").lstrip().lower()
    if head_txt.startswith(("<svg", "<?xml", "<!doctype", "<html", "<script")) or "<svg" in head_txt:
        return [f"{rel}: disallowed SVG/XML/HTML content detected inside media file."]

    dims: tuple[int, int] | None = None
    ext = path.suffix.lower().lstrip(".")

    # PNG
    if data[:8] == b"\x89PNG\r\n\x1a\n" and data[12:16] == b"IHDR":
        if ext != "png":
            issues.append(f"{rel}: file content is PNG but extension is .{ext}.")
        w, h = struct.unpack(">II", data[16:24])
        dims = (w, h)
        off = 8
        while off + 12 <= len(data):
            clen = struct.unpack(">I", data[off : off + 4])[0]
            ctype = data[off + 4 : off + 8]
            if off + 12 + clen > len(data):
                issues.append(f"{rel}: truncated PNG chunk.")
                break
            if ctype in (b"eXIf", b"tEXt", b"zTXt", b"iTXt", b"tIME"):
                issues.append(f"{rel}: PNG contains privacy/text metadata chunk ({ctype.decode('ascii', 'ignore')}); please strip metadata.")
                break
            off += 12 + clen
            if ctype == b"IEND":
                if off < len(data):
                    issues.append(f"{rel}: PNG contains trailing bytes after IEND.")
                break
    # JPEG
    elif data[:3] == b"\xff\xd8\xff":
        if ext not in ("jpg", "jpeg"):
            issues.append(f"{rel}: file content is JPEG but extension is .{ext}.")
        off = 2
        while off + 1 < len(data):
            while off < len(data) and data[off] == 0xFF:
                off += 1
            if off >= len(data):
                break
            marker = data[off]
            off += 1
            if marker in (0xD9, 0xDA):
                break
            if 0xD0 <= marker <= 0xD8 or marker == 0x01:
                continue
            if off + 2 > len(data):
                break
            seg_len = struct.unpack(">H", data[off : off + 2])[0]
            if seg_len < 2 or off + seg_len > len(data):
                break
            if marker in (0xE1, 0xEC, 0xED, 0xFE):
                issues.append(f"{rel}: JPEG contains EXIF/XMP/IPTC/comment metadata segment (0xFF{marker:02X}); please strip metadata.")
            if (0xC0 <= marker <= 0xC3 or 0xC5 <= marker <= 0xC7 or 0xC9 <= marker <= 0xCB or 0xCD <= marker <= 0xCF) and seg_len >= 7:
                h, w = struct.unpack(">HH", data[off + 3 : off + 7])
                dims = (w, h)
            off += seg_len
    # WebP
    elif data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        if ext != "webp":
            issues.append(f"{rel}: file content is WebP but extension is .{ext}.")
        chunk = data[12:16]
        if chunk == b"VP8 " and len(data) >= 30 and data[23:26] == b"\x9d\x01\x2a":
            w = struct.unpack("<H", data[26:28])[0] & 0x3FFF
            h = struct.unpack("<H", data[28:30])[0] & 0x3FFF
            dims = (w, h)
        elif chunk == b"VP8L" and len(data) >= 25 and data[20] == 0x2F:
            bits = struct.unpack("<I", data[21:25])[0]
            dims = ((bits & 0x3FFF) + 1, ((bits >> 14) & 0x3FFF) + 1)
        elif chunk == b"VP8X" and len(data) >= 30:
            w = (data[24] | (data[25] << 8) | (data[26] << 16)) + 1
            h = (data[27] | (data[28] << 8) | (data[29] << 16)) + 1
            dims = (w, h)
        # Scan WebP chunks for EXIF/XMP
        riff_end = min(len(data), 8 + struct.unpack("<I", data[4:8])[0])
        off = 12
        while off + 8 <= riff_end:
            fourcc = data[off : off + 4]
            csize = struct.unpack("<I", data[off + 4 : off + 8])[0]
            if fourcc in (b"EXIF", b"XMP "):
                issues.append(f"{rel}: WebP contains {fourcc.decode('ascii', 'ignore').strip()} metadata; please strip metadata.")
                break
            off += 8 + csize + (csize % 2)
    # GIF
    elif data[:6] in (b"GIF87a", b"GIF89a"):
        if ext != "gif":
            issues.append(f"{rel}: file content is GIF but extension is .{ext}.")
        w, h = struct.unpack("<HH", data[6:10])
        dims = (w, h)
    # AVIF
    elif len(data) >= 16 and data[4:8] == b"ftyp":
        ftyp_size = struct.unpack(">I", data[:4])[0]
        if 12 <= ftyp_size <= min(len(data), 256):
            brands = data[8:ftyp_size]
            if b"avif" in brands or b"avis" in brands:
                if ext != "avif":
                    issues.append(f"{rel}: file content is AVIF but extension is .{ext}.")
                scan = data[ftyp_size:]
                pos = 0
                while True:
                    idx = scan.find(b"ispe", pos)
                    if idx == -1:
                        break
                    if idx + 16 <= len(scan):
                        w, h = struct.unpack(">II", scan[idx + 8 : idx + 16])
                        if w > 0 and h > 0:
                            if not dims or w * h > dims[0] * dims[1]:
                                dims = (w, h)
                    pos = idx + 4
                if b"Exif" in scan or b"rdf+xml" in scan:
                    issues.append(f"{rel}: AVIF contains EXIF/XMP metadata; please strip metadata or convert to WebP/PNG.")

    if not dims or dims[0] <= 0 or dims[1] <= 0:
        issues.append(f"{rel}: unsupported, corrupted, or unreadable image dimensions.")
    elif dims[0] > MEDIA_MAX_EDGE_PX or dims[1] > MEDIA_MAX_EDGE_PX or dims[0] * dims[1] > MEDIA_MAX_PIXELS:
        issues.append(f"{rel}: image dimensions ({dims[0]}x{dims[1]}) exceed safety limits.")

    return issues


errors: list[str] = []

if not DOCS.is_dir() or not (DOCS / "zh").is_dir() or not (DOCS / "en").is_dir():
    raise SystemExit("Missing docs/zh/ or docs/en/ directory.")

md_files = sorted(DOCS.rglob("*.md"))
referenced_media: set[str] = set()

for path in md_files:
    rel = path.relative_to(ROOT).as_posix()
    text = path.read_text(encoding="utf-8")

    # 1. Must start with YAML frontmatter containing non-empty title
    m = re.match(r"^---\r?\n(.*?)\r?\n---\r?\n?(.*)$", text, re.S)
    if not m:
        errors.append(f"{rel}: missing YAML frontmatter block (--- ... ---).")
        continue
    fm, body = m.group(1), m.group(2)
    title_match = re.search(r"^title:\s*(.+?)\s*$", fm, re.M)
    if not title_match or not title_match.group(1).strip("\"' "):
        errors.append(f"{rel}: missing non-empty `title` in frontmatter.")

    # 2. Must have non-empty body
    if not body.strip():
        errors.append(f"{rel}: document body is empty.")

    # 3. Verify local /wiki/media/ image references exist in media/ (frontmatter image + body)
    for ref in re.findall(r"/wiki/media/([^)\"'\s>]+)", text):
        referenced_media.add(ref)
        media_file = MEDIA / ref
        if not media_file.is_file():
            errors.append(f"{rel}: referenced media file not found: media/{ref}")

    # 4. Disallow broken generated-file headers inside public docs
    if "<!-- Generated" in text:
        errors.append(f"{rel}: generated file marker should not be committed in public docs.")

    # 5. Validate ::downloads[id] anchors, raw HTML, external images, external links, and ::::references
    lines = body.splitlines()
    in_fence = ""
    in_fence_len = 0
    ref_blocks = 0
    ref_ids: set[str] = set()
    body_non_ref_lines: list[str] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        if in_fence:
            body_non_ref_lines.append(line)
            if re.match(rf"^ {{0,3}}{re.escape(in_fence)}{{{in_fence_len},}}[ \t]*$", line):
                in_fence = ""
                in_fence_len = 0
            i += 1
            continue
        fm_line = re.match(r"^ {0,3}(`{3,}|~{3,})", line)
        if fm_line:
            in_fence = fm_line.group(1)[0]
            in_fence_len = len(fm_line.group(1))
            body_non_ref_lines.append(line)
            i += 1
            continue
        dl_leaf = DOWNLOAD_LEAF_RE.match(line)
        if dl_leaf:
            gid = (dl_leaf.group(1) or "").strip()
            if not gid or not DOWNLOAD_GROUP_ID_RE.match(gid):
                errors.append(f"{rel}: invalid ::downloads[...] group ID on line {i + 1}.")
            body_non_ref_lines.append(line)
            i += 1
            continue
        dl_cont = DOWNLOAD_CONTAINER_RE.match(line)
        if dl_cont:
            c_len = len(dl_cont.group(1))
            gid = (dl_cont.group(2) or "").strip()
            if not gid or not DOWNLOAD_GROUP_ID_RE.match(gid):
                errors.append(f"{rel}: invalid :::downloads[...] group ID on line {i + 1}.")
            close_idx = i + 1
            while close_idx < len(lines) and not re.match(rf"^:{{{c_len},}}[ \t]*$", lines[close_idx]):
                close_idx += 1
            if close_idx >= len(lines):
                errors.append(f"{rel}: unclosed :::downloads block starting on line {i + 1}.")
            elif "\n".join(lines[i + 1 : close_idx]).strip():
                errors.append(f"{rel}: :::downloads block on line {i + 1} must not contain inline body content.")
            i = min(close_idx + 1, len(lines))
            continue
        om = re.match(r"^(:{3,})references[ \t]*$", line)
        if om:
            colons = len(om.group(1))
            depth = 1
            j = i + 1
            while j < len(lines):
                if re.match(rf"^:{{{colons},}}[a-zA-Z][a-zA-Z0-9_-]*(?:\[[^\]]*\])?[ \t]*$", lines[j]):
                    depth += 1
                elif re.match(rf"^:{{{colons},}}[ \t]*$", lines[j]):
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            if j < len(lines):
                ref_blocks += 1
                inner = lines[i + 1 : j]
                k = 0
                while k < len(inner):
                    cm = re.match(r"^(:{3,})ref\[([^\]]+)\][ \t]*$", inner[k])
                    if cm:
                        c_col = len(cm.group(1))
                        rid = cm.group(2).strip()
                        c_end = k + 1
                        while c_end < len(inner) and not re.match(rf"^:{{{c_col},}}[ \t]*$", inner[c_end]):
                            c_end += 1
                        if c_end < len(inner):
                            if not re.match(r"^[a-zA-Z0-9_-]{1,40}$", rid):
                                errors.append(f"{rel}: invalid reference ID '{rid}'.")
                            elif rid in ref_ids:
                                errors.append(f"{rel}: duplicate reference ID '{rid}'.")
                            else:
                                ref_ids.add(rid)
                            entry_text = "\n".join(inner[k + 1 : c_end]).strip()
                            if not entry_text:
                                errors.append(f"{rel}: reference '{rid}' has empty title.")
                            else:
                                lm = re.match(r"^\[(?:\\.|[^\]\\])*\]\((.+)\)$", entry_text)
                                if lm:
                                    rurl = lm.group(1).strip()
                                    if rurl.startswith("<") and rurl.endswith(">"):
                                        rurl = rurl[1:-1].strip()
                                    err_msg = check_community_link(rurl)
                                    if err_msg:
                                        errors.append(f"{rel}: reference '{rid}' {err_msg}")
                            k = c_end + 1
                            continue
                    k += 1
                i = j + 1
                continue
        body_non_ref_lines.append(line)
        i += 1

    if ref_blocks > 1:
        errors.append(f"{rel}: found {ref_blocks} ::::references blocks; at most one is allowed.")

    in_fence = ""
    in_fence_len = 0
    seen_orphans: set[str] = set()
    for line_idx, line in enumerate(body_non_ref_lines, start=1):
        if in_fence:
            if re.match(rf"^ {{0,3}}{re.escape(in_fence)}{{{in_fence_len},}}[ \t]*$", line):
                in_fence = ""
                in_fence_len = 0
            continue
        fm_line = re.match(r"^ {0,3}(`{3,}|~{3,})", line)
        if fm_line:
            in_fence = fm_line.group(1)[0]
            in_fence_len = len(fm_line.group(1))
            continue
        stripped_code = re.sub(r"(`+)(?:(?!\1).)*?\1", "", line)
        no_comments = re.sub(r"<!--(?:(?!-->).)*-->", "", stripped_code)

        # 6a. Disallow non-whitelisted raw HTML tags (only attribute-free <br>/<sub>/<sup> & autolinks allowed)
        for hm_tag in re.finditer(r"</?[a-zA-Z][^>\r\n]*>", no_comments):
            tok = hm_tag.group(0)
            if AUTOLINK_RE.match(tok) or SAFE_INLINE_HTML_RE.match(tok):
                continue
            errors.append(f"{rel}: disallowed raw HTML tag '{tok[:60]}' (only plain Markdown and attribute-free <br>/<sub>/<sup> are permitted).")

        # 6b. Disallow external third-party image URLs in public docs
        for im in re.finditer(
            r"!\[(?:\\.|[^\]\\])*\]\(\s*(?:<([^>\r\n]+)>|([^()\s]+(?:\([^()]*\)[^()\s]*)*))(?:\s+(?:\"[^\"]*\"|'[^']*'))?\s*\)",
            stripped_code,
        ):
            img_url = (im.group(1) or im.group(2) or "").strip()
            if re.match(r"^(?:https?:)?//", img_url, re.I):
                errors.append(f"{rel}: external image URL is disallowed ('{img_url[:100]}'); please upload images to /wiki/media/.")

        for m_ref in re.finditer(r"(?<!:):ref\[([a-zA-Z0-9_-]{1,40})\]", stripped_code):
            rid = m_ref.group(1)
            if rid not in ref_ids and rid not in seen_orphans:
                seen_orphans.add(rid)
                errors.append(f"{rel}: orphan citation :ref[{rid}] has no matching entry in ::::references.")

        # 7. Validate external hyperlinks in non-code lines (blocks dangerous schemes, shorteners, raw IPs, executables)
        masked = re.sub(
            r"!\[(?:\\.|[^\]\\])*\]\((?:<[^>]*>|[^()\s]+(?:\([^()]*\)[^()\s]*)*)(?:\s+(?:\"[^\"]*\"|'[^']*'))?\)",
            " ",
            stripped_code,
        )
        found_urls: list[str] = []
        ref_def = re.match(r"^\s{0,3}\[([^\]]+)\]:\s*(?:<([^>\r\n]+)>|([^\s\r\n]+))", masked)
        if ref_def:
            found_urls.append((ref_def.group(2) or ref_def.group(3) or "").strip())
        else:
            def _cap_md(match: re.Match[str]) -> str:
                found_urls.append((match.group(1) or match.group(2) or "").strip())
                return " "

            masked = re.sub(
                r"\[(?:\\.|[^\]\\])*\]\(\s*(?:<([^>\r\n]+)>|([^()\s]+(?:\([^()]*\)[^()\s]*)*))(?:\s+(?:\"[^\"]*\"|'[^']*'))?\s*\)",
                _cap_md,
                masked,
            )
            for am in re.finditer(r"<([a-zA-Z][a-zA-Z0-9+.-]*:[^\s<>]+)>", masked):
                found_urls.append(am.group(1).strip())
            for bm in re.finditer(r"\bhttps?://[^\s<>\"'`]+", masked, re.I):
                bu = bm.group(0).strip().rstrip(".,;:!?'\"，。；：！？】）>")
                if bu:
                    found_urls.append(bu)
        for u in found_urls:
            err_msg = check_community_link(u)
            if err_msg:
                errors.append(f"{rel}: {err_msg}")

# 8. Validate all media files under media/ (blocks direct GitHub Fork PR bypasses)
media_count = 0
if MEDIA.is_dir():
    for item in sorted(MEDIA.rglob("*")):
        if not item.is_file() or item.name == ".gitkeep":
            continue
        media_count += 1
        rel_media = item.relative_to(MEDIA).as_posix()
        if "/" in rel_media:
            errors.append(f"media/{rel_media}: subdirectories under media/ are not permitted.")
            continue
        errors.extend(inspect_media_file(item))
        if rel_media not in referenced_media:
            errors.append(f"media/{rel_media}: unreferenced media file (not linked by any document in docs/).")

if errors:
    print(f"FAILED: {len(errors)} issue(s)")
    for err in errors:
        print("-", err)
    sys.exit(1)

print(f"Passed: validated {len(md_files)} public Markdown doc(s) and {media_count} media file(s).")
