# Contributing to VB TEA Wiki

Thank you for helping improve **VB TEA Wiki** (`https://vbtea.com/wiki/`)!

## How to contribute

1. **Edit an existing page**: Click **Edit page** on any published page at `https://vbtea.com/wiki/`, sign in with GitHub, and submit your proposed changes for review.
2. **Propose a new page**: Click **New page** on the Wiki homepage or sidebar to draft a new tea guide.
3. **Report an issue**: Click **Report issue** on any page (no GitHub login required) or open an issue directly in this repository.

## Contribution & Licensing

By submitting a contribution or pull request to this repository, you agree to the [VB TEA Contribution & Licensing Notice](https://vbtea.com/content-usage#contribution) ([中文说明](https://vbtea.com/zh/content-usage#contribution)):

- You retain copyright over your original contributions and remain free to use and share your own work elsewhere.
- You grant **VB TEA**, within the scope of rights you are authorized to license, a royalty-free, non-exclusive, perpetual license to publish, store, edit, translate, and distribute your contribution within the knowledge base.
- When referencing third-party articles, studies, images, or other materials, please ensure you have the right to use them and credit the original source.

For visitor, citation, and automated access rules, see the [Content Usage & Access Rules](https://vbtea.com/content-usage#usage).

## Guidelines

- Keep YAML frontmatter (`title`, `description`, and auto-managed `source` / `publisher` / `usage_policy`) intact at the top of every `.md` file.
- Place images in `media/` and reference them as `/wiki/media/<filename>`.
- Avoid raw HTML (except `<br>`, `<sub>`, `<sup>`), external image hotlinks, shortened URLs, raw IP links, or executable download links.
- All pull requests are validated automatically by `scripts/check-docs.py` and reviewed by VB TEA maintainers (`@jktiioi`, `@vbtea`).
