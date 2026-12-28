# Contributing to VB TEA Wiki

Thank you for helping improve **VB TEA Wiki** (`https://vbtea.com/wiki/`)!

## How to contribute

1. **Edit an existing page**: Click **Edit page** on any published page at `https://vbtea.com/wiki/`, sign in with GitHub, and submit your proposed changes for review.
2. **Propose a new page**: Click **New page** on the Wiki homepage or sidebar to draft a new tea guide.
3. **Report an issue**: Click **Report issue** on any page (no GitHub login required) or open an issue directly in this repository.

## Contributions & Licensing

Submissions and pull requests to this repository are governed by the VB TEA Wiki [Contributions & Licensing](https://vbtea.com/wiki/contribution/) notice ([中文说明](https://vbtea.com/wiki/zh/contribution/)):

- The knowledge base preserves each contributor's attribution and contribution history.
- You retain the copyright to your original contributions, and you remain free to use and share your own original work elsewhere.
- By submitting content, you grant **VB TEA**—to the extent you hold the rights to do so—a royalty-free, non-exclusive, perpetual license to publish, store, edit, translate, and distribute your contribution, and to allow other contributors to expand and improve it within the knowledge base.
- When sharing or citing articles, studies, images, or other materials created by others, please make sure you have the right to use them, credit the source, and respect their copyright and licensing terms.

For site-wide reading, citation, and automated access rules, see the [Content Use Policy](https://vbtea.com/content-usage/) ([中文版](https://vbtea.com/zh/content-usage/)).

## Guidelines

- Keep YAML frontmatter (`title`, `description`, and auto-managed `source` / `publisher` / `usage_policy`) intact at the top of every `.md` file.
- Place images in `media/` and reference them as `/wiki/media/<filename>`.
- Avoid raw HTML (except `<br>`, `<sub>`, `<sup>`), external image hotlinks, shortened URLs, raw IP links, or executable download links.
- All pull requests are validated automatically by `scripts/check-docs.py` and reviewed by VB TEA maintainers (`@jktiioi`, `@vbtea`).
