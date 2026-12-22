# Cloudflare WAF Rules Wizard - Standalone Version

A localhost tool for managing many Cloudflare domains across multiple accounts: WAF custom rules, bot security settings, DNS proxy status, parked domains, and fail2ban IP blocking. It also generates matching nginx bot-blocking rules.

Thanks to:

* The amazing work by Troy Glancy and his superb [Cloudflare WAF Rules](https://webagencyhero.com/cloudflare-waf-rules-v3/?utm=github-presswizards-cloudflare-waf-rules-wizard). Read through the WAF rules logic and details on his site.
* Rob Marlbrough - PressWizards.com - for the original WordPress plugin this standalone version is based on.

## Security Notes

* Only ever run this tool in a protected localhost environment, for security
* Never check in Cloudflare security credentials

## Initial Localhost Setup (Developers)

Mac only. This assumes the Square Candy `webstack` tool is already working on your machine. If it isn't, set it up first from [squarecandy/server-scripts](https://github.com/squarecandy/server-scripts).

### 1. Create the local site

```bash
webstack setuplocal cloudflare
```

When asked `Is this a WordPress site?`, answer `n`. This creates an empty `~/Sites/cloudflare.localhost` folder (or the equivalent in your `sitesDir`), the SSL certificate, and the vhost for <https://cloudflare.localhost>.

### 2. Install from GitHub

```bash
cd ~/Sites/cloudflare.localhost
git clone git@github.com:squarecandy/cloudflare-waf-rules-wizard.git .
cp config-example.php config.php
```

The trailing `.` clones into the existing folder, which must be empty.

To lint PHP while developing, also run `composer install`. The tool itself does not need it to run.

### 3. Configure `config.php`

**Time saver:** ask P.W. for a copy of his `config.php`, sent via a secure channel (such as a password manager). Save it in the project root in place of the copy made above, then change `FAIL2BAN_TOKEN_PATH` to use your own local path and tweak any other settings as needed.

Otherwise, you can proceed and set this up manually.

Find your Global API Key:

1. Log in to Cloudflare and go to [My Profile > API Tokens](https://dash.cloudflare.com/profile/api-tokens).
2. In the **API Keys** section, click **View** next to **Global API Key** and verify your identity.
3. Copy the key into `config.php`:

```php
define( 'CLOUDFLARE_API_KEY', 'paste_your_global_api_key_here' );
define( 'CLOUDFLARE_EMAIL', 'your_cloudflare_login_email' );
```

Then fill in the remaining values, including an [account ID](https://developers.cloudflare.com/fundamentals/setup/find-account-and-zone-ids/) for each entry in `CLOUDFLARE_ACCOUNTS`.

`config.php` is ignored by git and must be kept that way for security.

### 4. Open the tool

Visit <https://cloudflare.localhost>.

## Operation

Domain lists and status data are cached in `cache/`, and each tab shows the cached copy until you refresh it. After adding or removing a domain in Cloudflare, click **Refresh Zones** on the WAF Rules Manager tab. The other tabs reuse that domain list.

### View Rulesets

The landing page. It lists every ruleset defined in [rules.php](rules.php), with each rule's action, notes, and full expression. It is read-only and makes no API calls.

| Ruleset key | Intended for |
|---|---|
| `squarecandy_rules` | WordPress on the free plan (the default) |
| `squarecandy_rules_ecommerce` | Free plan, also allowing Zenventory and Salesforce API calls |
| `squarecandy_rules_pro` | Pro plan, split into more granular rules |
| `squarecandy_rules_drupal` | Drupal sites |
| `squarecandy_rules_drupal_tod` | Drupal variant that allows `/.well-known` and does not challenge `/user` |
| `squarecandy_rules_drupal_tod_pro` | Pro plan version of the TOD variant |

### WAF Rules Manager

Applies rulesets to domains in bulk.

* Domains are grouped by the ruleset assigned to them in `ZONE_RULESET_MAP`. Unlisted domains use `squarecandy_rules`.
* Each group has its own apply button. **Manual Override** applies any ruleset to any domains.
* Before anything changes, you see a diff of the current and new rules for each domain. Nothing is written until you click **Apply Rules**.
* Domains that are already up to date are skipped. Press `Esc` to cancel a run in progress (changes already made stay in place).

Applying a ruleset **replaces the domain's WAF custom rules**. To keep a rule that was added in the Cloudflare dashboard, end its name with one of these tags:

* `[CUSTOM_FIRST]` or `[CUSTOM]`: kept, and placed before the managed rules
* `[CUSTOM_LAST]`: kept, and placed after the managed rules

### Security Features Status

Shows these settings for every domain: Bot Fight Mode, Block AI Bots, AI Labyrinth, JavaScript Detection, and Cloudflare-managed `robots.txt`. Click **Refresh Data** to load them.

**Clicking a setting toggles it immediately**, with no confirmation step.

### DNS Proxy Status

Shows the A, AAAA, and CNAME records for every domain, and whether each is proxied through Cloudflare.

* Toggle the proxy for a single record.
* **Create Backup** saves the current state of all domains to `backups/`.
* **Disable All Proxy** (every domain) and **Disable All** (one domain) require a backup made within the last hour.
* **Restore Backup** restores every domain, and **Restore** restores one domain.

Disabling the proxy exposes the origin server IP. Toggling and restoring also write the record's cached or backed-up content, so refresh before toggling, and don't restore a backup that predates other DNS changes.

### Nginx Rules

Path and user agent blocking for nginx, generated from the lists in `rules.php`. Click **Regenerate** after editing the rules, then copy the file contents or use the `scp` command shown for each server.

* `bot-blocking.conf`: safe for any site
* `bot-blocking-wp-login.conf`: also blocks `/wp-login.php`, so only use it where the login URL has been moved (for example with WPS Hide Login)

### Fail2ban Setup

Sends IP addresses banned by fail2ban on your servers to a Cloudflare IP list, so they are blocked before reaching the server. See [fail2ban-scripts/README.md](fail2ban-scripts/README.md) for how the sync works.

1. For each account, create the IP list and a limited-scope API token. The token is saved to `FAIL2BAN_TOKEN_PATH` and never displayed.
2. Apply rulesets from the WAF Rules Manager. Every ruleset already blocks the IP list, so create the list before applying rules to a new account.
3. For each server, follow the on-screen deployment and verification commands.
4. Deploy later changes with `./fail2ban-scripts/update-fail2ban.sh <server-slug>`. Add `--dry-run` to preview.

### Parked Domains

Points secondary domains at a primary domain in the same account.

1. Choose the account, the primary domain, and the domains to park.
2. Run the DNS check. Delete any unexpected records in the Cloudflare dashboard before continuing.
3. Apply. This creates proxied CNAMEs (root and `www`), plus SPF, DMARC, and null MX records that disable email for the domain.
4. **Add the 301 redirect rule by hand** using the dashboard link in the results.

### Command-line tools

Run these from the project root.

| Command | Purpose |
|---|---|
| `php generate-nginx-rules.php` | Rebuild the nginx config files |
| `php generate-fail2ban-filters.php` | Rebuild the fail2ban filters from `rules.php` |
| `./fail2ban-scripts/update-fail2ban.sh --help` | Deploy fail2ban files to a server |
| `./cf-park-domain.sh` | Parked domain DNS setup from the terminal, using an API token file and zone IDs |

## Some Important Notes
⚠️ **Applying a ruleset overwrites the WAF custom rules on the selected domains.** Existing rules are erased unless tagged `[CUSTOM]`, `[CUSTOM_FIRST]`, or `[CUSTOM_LAST]`.

⚠️ **Use with caution.** These rules may block certain services such as monitoring, uptime, or CDN services, so you may need to add exclusions if those services suddenly can't connect to your domain(s), using the Events log in Cloudflare showing the user agent or other data to add to the first rule that allows requests to bypass the remaining rules.

## Configure Settings

All configurations are set in config.php and should never be checked in to git. Protecting the security of your Cloudflare API keys is **extremely important**. See [config-example.php](config-example.php) for the format.

* `CLOUDFLARE_EMAIL` is the email you log in with.
* `CLOUDFLARE_API_KEY` you can retrieve/generate your [API key here](https://dash.cloudflare.com/profile/api-tokens). The **Global API Key** will give you access to manage all domains and accounts with this tool. With great power comes great responsibility!!!
* `CLOUDFLARE_ACCOUNTS` is a list of accounts, even if you just need 1 for now. Each has an `id`, a `name`, and optionally the `servers` whose fail2ban setup uses it (omit for all servers). [Here are instructions](https://developers.cloudflare.com/fundamentals/setup/find-account-and-zone-ids/) for where you can find each Account ID. `CLOUDFLARE_ACCOUNT_IDS` and `CLOUDFLARE_ACCOUNT_NAMES` are derived from this list, so don't edit them.
* `ZONE_RULESET_MAP` assigns a ruleset key to each domain that shouldn't use the default.
* `FAIL2BAN_LIST_ID` is the name of the Cloudflare IP list.
* `FAIL2BAN_TOKEN_PATH` is the local folder where limited-scope token files are saved.
* `FAIL2BAN_SERVERS` lists your servers (`name`, `hostname`, `ssh_user`), keyed by a short slug.

## Roadmap

* Backup and restore for WAF rules.
* Group/Label domain checkboxes with Account name above them.
* Event logging - keep a record of what domain was updated with what ruleset when. Needs to log to a common shared location like an S3 bucket if multiple devs are using this tool locally.

## Cloudflare Free Tier Rule Expression Limits

### The 4096-character limit

Cloudflare's free tier enforces a **4096-character maximum** on each custom rule expression. The `$aggressive_crawlers` rule in `rules.php` is the one most likely to approach this limit as new bots are added. It is built from `$aggressive_crawlers_free`. Lower-priority bots go in `$aggressive_crawlers_pro_extra`, which the Pro rulesets apply as a second rule.

### What is and isn't available on the free tier

| Feature | Free | Pro | Business/WAF Advanced |
|---|---|---|---|
| `contains` operator | ✅ | ✅ | ✅ |
| `lower()` function | ✅ | ✅ | ✅ |
| `matches` operator (regex) | ❌ | ❌ | ✅ |

**Do not use `matches` / regex** — it requires Business or WAF Advanced and will error with: `not entitled: the use of operator Matches is not allowed`.

### How the crawler list is kept under the limit

- Each entry uses `lower(http.user_agent) contains "string"` — `lower()` makes matching case-insensitive without needing `matches`.
- Entries are joined with `or` without per-entry parentheses to save characters.
- Entries in the array are **all lowercase** — `lower()` handles the case conversion at match time.
- Strings are shortened where it's safe to do so (e.g. `tweetmemebot` → `tweetmeme`, `dataforseobot` → `dataforseo`, `snap.com` + `snapbot` → `snap`). Only shorten when the shorter string is still unique and won't cause false positives.
- **Never shorten to a generic word** that could match real browsers or services (e.g. do NOT shorten `google-extended` to `google` — that would block Googlebot).
- The `admin@google` entry matches `searchbot admin@google.com` spam — the shorter form is safe and unique.
- Entries with URLs in their user agent string (e.g. `gptbot` contains `openai.com/gptbot`) are safe to use the short form because `lower()` will catch both the name and the url.

### Checking the current expression length

```bash
cd /path/to/cloudflare.localhost
php -r 'include "rules.php"; echo "Length: " . strlen($aggressive_crawlers) . "\n";'
```

The target is to stay under **4096 characters**. As of December 2026 the expression is 3838 chars, leaving 258 chars of headroom.

### Adding new crawlers

Add entries to `$aggressive_crawlers_free`, then run the length check above. If over 4096, shorten an existing entry or move a low-value one to `$aggressive_crawlers_pro_extra`. Then regenerate the nginx rules and fail2ban filters (see [Command-line tools](#command-line-tools)), which use both lists.
