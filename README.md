# Bharat Seva Link

A Flask + MongoDB public information portal for useful Indian service links, Bihar portals, jobs, education, public updates and everyday digital resources. This update keeps the original project files and five-folder layout while adding public pages, post publishing, SEO foundations, contact/report forms and future AdSense slots.

## Project layout (five main folders)

```text
bharatsevalink-main/
├── app.py                         # Main Flask app and original portal routes
├── config.py                      # Environment configuration, no production secrets
├── requirements.txt
├── Procfile
├── runtime.txt
├── vercel.json
├── README.md
├── .env.example                   # Safe configuration template
├── .gitignore
├── static/                        # CSS, JS, PWA, images
├── templates/                      # Homepage, admin, login and public pages
├── admin/                          # Admin API helpers and inbox management
├── content/                        # Public pages, posts, categories, services and SEO helpers
└── utils/                           # Database indexes, security, validation and logging helpers
```

## Features retained from the original project

- Existing category/service data, category and service management, search, favourite/recent links and trending click counts.
- Existing admin login, password change, audit log, CSRF-protected category/service APIs and security checks.
- Responsive homepage, light/dark preference, PWA shell and offline homepage/static fallback.

## Public website additions

- Three-line menu on homepage and public pages.
- About, Contact, Privacy Policy, Disclaimer, Terms & Conditions and Editorial Policy.
- Public post index and individual post URLs (`/posts/<slug>`).
- Latest published updates shown on the homepage.
- Admin post manager: create, edit, draft/publish, delete, source link and SEO fields.
- Contact form and incorrect-link reporting with CSRF, honeypot and basic per-IP form rate limit.
- Admin inbox for contact messages and link reports, with status tracking.
- `robots.txt`, dynamic `sitemap.xml`, `ads.txt`, canonical links, Article/WebSite JSON-LD and 404/500 pages.
- Optional future AdSense slots. Ads remain off unless the client ID and slot IDs are configured.

## Environment variables

Copy `.env.example` for setup or set these values in your hosting dashboard. For local work, change both `FLASK_ENV` and `ENVIRONMENT` to `development`. Never upload real `.env` files or credentials to public Git repositories.

| Variable | Required for production | Description |
|---|---|---|
| `ENVIRONMENT` or `FLASK_ENV` | Yes: `production` | Enables production validation |
| `MONGO_URI` | Yes | MongoDB Atlas URI; use a dedicated least-privilege database user |
| `SECRET_KEY` | Yes | Random secret, minimum 32 characters |
| `ADMIN_PASSWORD` | Yes | Unique admin password, minimum 12 characters |
| `COOKIE_SECURE` | Yes | Set `true` when HTTPS is enabled |
| `SESSION_HOURS` | Optional | Admin session duration (1–24 hours) |
| `SITE_NAME` | Optional | Public site name |
| `SITE_URL` | Recommended | Canonical public HTTPS domain, e.g. `https://example.com` |
| `CONTACT_EMAIL` | Optional | Public support address (configure a real monitored mailbox) |
| `ADSENSE_CLIENT_ID` | Optional, only after approval | Publisher client ID such as `ca-pub-...` |
| `ADSENSE_HOME_SLOT` | Optional | Ad slot ID for homepage |
| `ADSENSE_POST_SLOT` | Optional | Ad slot ID for post detail pages |

Generate a random secret (run locally):

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

**Security note:** the original `config.py` contained database credentials and weak default keys/passwords. This update removes those defaults. Rotate any database password or secret that was ever shared in the earlier source ZIP or committed to a repository. Production startup fails if required secrets are missing or too short.

## Deploy on Heroku or another Flask host

1. Create a MongoDB Atlas database and dedicated database user with only the needed database permissions.
2. Add all required environment variables in the hosting dashboard. Set `ENVIRONMENT=production`, a strong `SECRET_KEY`, a strong `ADMIN_PASSWORD`, `MONGO_URI`, `SITE_URL` and `COOKIE_SECURE=true` for HTTPS.
3. Deploy the repository/ZIP using the Python buildpack or supported Python runtime.
4. `Procfile` uses Gunicorn: `gunicorn app:app --bind 0.0.0.0:$PORT --workers 2 --threads 4 --timeout 120`.
5. Check `/healthz`, `/robots.txt`, `/sitemap.xml`, `/about`, `/editorial-policy`, `/contact`, `/posts` and the homepage.
6. Sign in at `/admin`, create a test post as Draft, preview/publish, and verify its public post page and sitemap entry.
7. Configure a custom domain and HTTPS. Add the sitemap to Google Search Console after launch.

The included `vercel.json` uses the root Flask entrypoint. Deployment behavior depends on the current Vercel Python runtime; verify the deployment log and routes in Vercel before relying on it. Heroku/Gunicorn is the primary deployment configuration retained from the project.

## Local development

```bash
python -m venv .venv
# Windows: .venv\\Scripts\\activate
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
# Edit .env with local MongoDB URI, secret and admin password; set ENVIRONMENT=development
flask --app app run --debug
```

## Content publishing guidance

- Publish original, helpful posts rather than copied notices or automatically scraped text.
- Add an official source URL for deadlines, eligibility, fees, exam dates or recruitment notices.
- Use a concise title, URL slug, summary, category, author/editor, SEO title/description, and published/updated date.
- Keep drafts unpublished until facts and source links are checked.
- Avoid implying the portal is an official government website.
- Confirm the site is publicly reachable over HTTPS, the AdSense crawler can access it, and the verification code is present on a public page. The shared public template and homepage now load the AdSense account script when a valid publisher ID is configured; ad units remain inactive until valid slot IDs are set.
- For visitors in regions where Google requires a certified consent-management platform, configure an eligible CMP before serving ads to those visitors.

## Google AdSense readiness (not an approval guarantee)

Ad slots are disabled by default. After AdSense approval and setup, configure `ADSENSE_CLIENT_ID`, `ADSENSE_HOME_SLOT` and `ADSENSE_POST_SLOT`. The `/ads.txt` endpoint generates a publisher record when a `ca-pub-` ID is configured. Confirm the publisher ID and account-specific ads.txt details in AdSense before using it.

Before requesting review:
- The homepage is primarily a link directory. A directory of outbound links and utility widgets alone may be considered low-value or insufficient content. Build a substantial library of genuinely useful, original explanations and guides that answer real visitor questions; do not publish filler, spun, copied or AI-generated bulk pages just to increase page count.
- Publish a useful set of original, reviewed content and avoid thin/copied pages.
- Keep About, Contact, Privacy, Editorial Policy, Disclaimer and Terms pages accurate. Replace generic contact details with a real monitored contact method and keep the privacy notice aligned with the services actually enabled.
- Confirm all public links and sources are working.
- Avoid misleading ad placement or asking users to click ads.
- If advertising or analytics is enabled, update the privacy disclosures and configure any consent-management requirements applicable to visitors' regions and ad personalization.
- Do not activate ads until account, publisher ID and slot IDs are verified.

## Data collections

MongoDB collections include the original portal collections plus `posts`, `contact_messages`, `link_reports`, and `form_limits`. Post slugs and public post status are indexed. Contact/report forms store submitted data for admin review; form-rate limit keys are hashed rather than storing raw IPs in the limiter collection. Existing admin security/audit collections remain.

## Privacy notes

Favourites, recent links, theme preference, personal notes and to-do list are stored in the visitor's browser. Aggregate portal usage and link popularity are counted; they are not intended to create a named visitor profile. Admin security/audit records may include IP-related details. Update the Privacy Policy if analytics, advertising, third-party services or other data collection is changed.

## Maintenance checklist

- Back up MongoDB regularly and test restore procedures.
- Rotate database and admin credentials if exposed.
- Review admin audit logs, contact inbox and link reports.
- Check external link validity and official source pages.
- Keep dependencies patched and review hosting logs after updates.
- Test admin login, category/service edits, post publishing, forms, sitemap and mobile layout before each public release.

AdSense eligibility also has an age requirement: the account holder must be at least 18. A person under 18 must not bypass this requirement or create an account using false details; an eligible parent or legal guardian would need to handle the account and its responsibilities.

No software structure can guarantee that future hosting, policy, traffic or security problems never occur. Keep backups, monitor the service and update dependencies/policies over time.
