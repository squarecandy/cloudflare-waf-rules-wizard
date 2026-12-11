<?php
///// Rules snippets with explainations /////

// Staging subdomain prefixes — used by $staging_challenge and to exclude staging from search engine allow rules.
$staging_prefixes = array( 'staging.', 'stg.', 'dev.' );
$not_staging      = 'not (' . implode(
	' or ',
	array_map(
		function ( $p ) {
			return 'starts_with(http.host, "' . $p . '")';
		},
		$staging_prefixes
	)
) . ')';

// Allow Rules //

// Google
$googlebot = '(cf.verified_bot_category in {"Search Engine Crawler" "Advertising & Marketing" "Page Preview" "Academic Research" "Security" "Accessibility" "Webhooks" "Feed Fetcher" "Aggregator" "Monitoring & Analytics"} and http.user_agent contains "Google" and ' . $not_staging . ')';
//Bing
$bingbot = '(cf.verified_bot_category in {"Search Engine Crawler" "Monitoring & Analytics" "Advertising & Marketing" "Page Preview" "Academic Research" "Security" "Accessibility" "Webhooks" "Feed Fetcher" "Aggregator"} and http.user_agent contains "Bing" and ' . $not_staging . ')';
// Allow DuckDuck
$duckduckgo = '(cf.verified_bot_category eq "Search Engine Crawler" and http.user_agent contains "DuckDuckBot" and ' . $not_staging . ')';
// Allow verified page preview bots (Slack, Twitter/X, LinkedIn, Discord, Telegram, WhatsApp, Pinterest, etc.)
// Exclude all Meta bots — Meta registers aggressive crawlers (meta-externalagent, meta-webindexer, etc.)
// under this category. facebookexternalhit (legitimate FB link preview) is collateral, but Meta's
// pattern of abusing this category makes a blanket exclusion the safer default.
$page_preview = '(cf.verified_bot_category eq "Page Preview" and not http.user_agent contains "meta-")';
// Allow Wayback Machine
$wayback = '(http.user_agent contains "archive.org" and cf.client.bot)';
// Allow Accessibility Bots
$accessibility = '(cf.verified_bot_category eq "Accessibility")';
// Allow Uptime Robot
$uptimerobot = '(cf.verified_bot_category eq "Monitoring & Analytics" and http.user_agent contains "UptimeRobot")';
// Allow Ping localhost uptime monitoring
$ping = '(http.user_agent contains "neat.software.Ping")';
// Allow Let's Encrypt
$letsencrypt = '(http.user_agent contains "letsencrypt" and http.request.uri.path contains "acme-challenge")';
// Allow Stripe
$stripe = '(cf.verified_bot_category eq "Webhooks" and http.user_agent contains "stripe")';
// Allow EWWW / ExactDN / EasyIO
$ewww = '(http.user_agent contains "ExactDN") or (http.user_agent contains "ewww.io")';
// Allow Cloudflare Observatory
$observatory = '(http.user_agent contains "CloudflareObservatory")';
// Allow Square Candy Visual Regression Tools
$visual_regression = '(http.user_agent eq "squarecandy-visual-regression-testing")';
// Allow Realfavicon
$realfavicon = '(http.user_agent contains "RealFaviconGenerator")';
// Allow Patchstack
$patchstack = '(http.cookie contains "skip_splash" and http.request.uri contains "_wcb")';
// Allow Github Actions/Hooks
$github = '(http.user_agent contains "GitHub-Hookshot")';
// Allow Asana Screenshots
$asana = '(http.user_agent contains "Asana/1.4.0 WebsiteMetadataRetriever")';
// Allow Better Uptime (GridPane Uptime Monitoring)
$betteruptime = '(http.user_agent contains "Better Uptime Bot")';
// Allow Termageddon site scanner
$termageddon = '(http.user_agent eq "UC-Crawl")';
// Allow Zenventory WC API access
$zenventory = '(starts_with(http.request.uri.path, "/wp-json/wc") and http.user_agent contains "Zenventory")';
// Allow Salesforce WooCommerce Calls
$salesforce_wc = '(starts_with(http.request.uri.path, "/wp-json/wc") and http.user_agent contains "SFDC-Callout")';
// Allow Salesforce GiveWP API Calls
$salesforce_give = '(starts_with(http.request.uri.path, "/give-api/donations") and http.user_agent contains "SFDC-Callout")';

// Allow server self-access
$squarecandy_server_ips = array(
	'2600:3c03::f03c:94ff:fe10:7c23', // Plesk server IPv6
	'172.104.215.130', // Plesk server IPv4
	'144.202.5.168', // Bang on a Can Server (Vultr)
	'207.148.30.37', // MDHistory GridPane Server
	'104.238.135.185', // Sqcdy Shared
	'149.28.55.229', // SquareCandy Site
	'45.77.107.160', // Square Candy Site Stage
	'45.76.9.149', // Orion Magazine Server
	'67.246.27.0', // Pete Home 2026
	'2600:4040:a700::/40', // Eileen Home 2026 (subnet)
	'71.184.0.0/13', // Eileen Home 2026 1
	'173.64.0.0/12', // Eileen Home 2026 2
	'15.207.251.177', // Host Curator Nagios IP (monitoring server)
);

$self_access = '(ip.src in {' . implode( ' ', $squarecandy_server_ips ) . '})';

// Allow Apple Pay / Adyen domain verification — exact path, GET only.
// File is public by design; no ASN restriction needed.
// Also allows Adyen (AS200596) broadly for payment webhook delivery.
$applepay = '(http.request.uri.path eq "/.well-known/apple-developer-merchantid-domain-association" and http.request.method eq "GET")';
$adyen    = '(ip.src.asnum eq 200596)'; // Adyen N.V. (AS200596) — payment processor; no static IP list available

// Allow Google Calendar to access ical feeds
$gcal = '(http.user_agent eq "Google-Calendar-Importer" and http.request.uri.query contains "ical=1")';

// Allow Rules Free
$allow_free            = array(
	$googlebot,
	$bingbot,
	$duckduckgo,
	$page_preview,
	$wayback,
	$accessibility,
	$uptimerobot,
	$ping,
	$letsencrypt,
	$stripe,
	$ewww,
	$observatory,
	$visual_regression,
	$realfavicon,
	$patchstack,
	$github,
	$asana,
	$betteruptime,
	$termageddon,
	$self_access,
	$gcal,
	$applepay,
	$adyen,
);
$allow_expression_free = implode( ' or ', $allow_free );

// Allow Rules Ecommerce
$allow_ecommerce = array(
	$zenventory,
	$salesforce_wc,
	$salesforce_give,
);
$allow_ecommerce = array_merge( $allow_free, $allow_ecommerce );

$allow_expression_ecommerce = implode( ' or ', $allow_ecommerce );

// Block or Challenge Rules //

// Challenge/Block Large Cloud Providers (Google Cloud, Amazon EC2, Azure, Etc.)
$cloud_asns = array(
	'7224', // Amazon
	'16509', // Amazon
	'14618', // Amazon
	'15169', // Google
	'8075', // Microsoft
	'396982', // Google Cloud
	'53755', // IOFLOOD
	'268480', // ALTA VELOCIDADE TELECOMUNICACOES (Brazil)
	'262365', // IBI TELECOM (Brazil)
	'206092', // Internet Utilities Europe and Asia Limited (UK)
	// '135061', // UNICOM-ShenZhen-IDC
	// '23724', // China Telecom
	'4134', // CHINANET-BACKBONE (probably AI/TikTok) - abuse on mdhistory.org 2025/01
	'4837', // CHINANET-BACKBONE (probably AI/TikTok) - abuse on mdhistory.org 2025/01
	// '4808', // China Telecom
);
$cloud_asns = implode( ' ', $cloud_asns );

// Challenge/Block Web Hosting ASNs
$web_hosts = array(
	'26496', // GoDaddy
	'398101', // GoDaddy
	'18450', // WebNX
	'50673', // Serverius Holding B.V. (Netherlands)
	'7393', // Cybercon
	'14061', // DigitalOcean
	'31815', // GoDaddy (additional ASN)
	'205544', // Leaseweb UK Limited
	'199610', // marbis GmbH (German hosting)
	'21501', // Host Europe GmbH
	'16125', // UAB Cherry Servers (Lithuania)
	'51540', // DAL Bilgi Teknolojileri (Turkish hosting)
	'264649', // NUT HOST SRL (Argentina)
	'39020', // Comvive (Spain)
	'30083', // velia.net
	'35540', // OVH SAS
	'55293', // A2 Hosting
	'36943', // Web Africa
	'32244', // Liquid Web Inc.
	'6724', // STRATO AG (Germany)
	'63949', // Akamai Connected Cloud / Linode
	'7203', // Leaseweb USA
	'201924', // ENAHOST s.r.o. (Czech Republic)
	'30633', // Leaseweb USA
	'208046', // KOGLER Gabin (France)
	'36352', // Colocrossing
	'25264', // Afagh Andish Dadeh Pardis Co. (Iran)
	'32475', // HorizonIQ / Internap
	'23033', // Wowrack
	'212047', // Civo LTD (UK cloud)
	'31898', // Oracle Cloud
	'210920', // Civo LTD (UK cloud)
	'211252', // Akari Networks K.K. (Japan)
	'16276', // OVH SAS
	'23470', // ReliableSite.Net LLC
	'136907', // Huawei Cloud
	'12876', // Scaleway S.A.S. (France)
	'210558', // 1337 Services GmbH
	'132203', // Tencent Cloud
	'61317', // Hivelocity Inc.
	'212238', // Datacamp Limited
	'37963', // Alibaba Cloud
	'13238', // Yandex LLC
	'2639', // Zoho Corp
	'20473', // The Constant Company / Vultr
	'63018', // Dedicated.com
	'395954', // LeaseWeb USA (Los Angeles)
	'19437', // Secured Servers LLC
	'207990', // HostRoyale Technologies Pvt Ltd (India)
	'27411', // LeaseWeb USA (Chicago)
	'53667', // Frantech Solutions / BuyVM
	'27176', // DataWagon
	'396507', // Emerald Onion (Tor privacy network)
	'206575', // DATABOX d.o.o. (Bosnia)
	'20454', // Secured Servers LLC
	'51167', // Contabo GmbH
	'60781', // LeaseWeb Netherlands B.V.
	'62240', // Clouvider
	'398493', // System In Place
	'213230', // Hetzner Online GmbH
	'26347', // New Dream Network / DreamHost
	'20738', // Heart Internet (UK)
	'45102', // Alibaba (China) Technology Co., Ltd.
	'24940', // Hetzner Online GmbH
	'57523', // Chang Way Technologies Co. (Hong Kong)
	'8100', // QuadraNet Inc.
	'8560', // IONOS / 1&1
	'6939', // Hurricane Electric
	'14178', // Megacable Comunicaciones (Mexico)
	'46606', // Endurance International Group / Bluehost / HostGator
	'197540', // netcup GmbH
	'397630', // Blazing SEO LLC (proxy/scraping)
	'9009', // M247 Europe SRL
	'11878', // tzulo, inc.
	'49505', // JSC Selectel (Russia)
	'401116', // Nybula LLC https://threatfox.abuse.ch/browse/tag/Nybula%20LLC/
	'11590', // Bucklog SARL (France) - abuse on mdhistory.org 2025/04
	'210006', // tutamail.com Kazakhstan origin webhost. Maybe TOR traffic source. - abuse on orionmagazine.org 2026/03
	'211590', // tutamail.com France origin webhost. Maybe TOR traffic source. - abuse on orionmagazine.org 2026/03
	'47890', // UNMANAGED LTD (UK hosting/colo) - merged from Orion rules
	'153656', // OWGELS INTERNATIONAL CO., LIMITED (Hong Kong hosting reseller) - merged from Orion rules
	'45753', // Netsec Limited / SimCentric (Hong Kong colo/hosting) - merged from Orion rules
	'18403', // Vietnam, FPT Telecom Company - seen abusing Orion 2026/04
	'7552', // Vietnam, Viettel Group - seen abusing Orion 2026/04
	'45899', // Vietname, VNPT Corp - seen abusing Orion 2026/04
	'55967', // Beijing Baidu Netcom Science and Technology Co., Ltd. - seen abusing MDHistory 2026/05
	'63023', // GTHost (gthost.com) — US hosting/cloud provider, seen in legacy presswizards rules
	'8551', // Bezeq International Ltd. - Israeli hosting  https://ipinfo.io/AS8551 - seen abusing wellesleyvillagechurch.org 2026/10
	'60764', // TK Telecom (Russia) https://ipinfo.io/AS60764
);
$web_hosts = implode( ' ', $web_hosts );

$challenge_asns = '(ip.src.asnum in {' . $cloud_asns . ' ' . $web_hosts . '} and not cf.client.bot and not cf.verified_bot_category in {"Search Engine Crawler" "Search Engine Optimization" "Monitoring & Analytics" "Advertising & Marketing" "Page Preview" "Academic Research" "Security" "Accessibility" "Webhooks" "Feed Fetcher" "Aggregator"})';


// block agressive crawlers

// Free tier: entries are shortened where safe to stay under Cloudflare's 4000-char rule limit.
// Move lower-priority entries to $aggressive_crawlers_pro_extra as new high-priority bots are added.
// Pro tier has the same limit, so extras go in a second rule.
// `matches` (regex) requires Business/WAF Advanced — so we use `contains` (free-tier compatible).
// NOTE: Do NOT block AI *retrieval* bots — these allow AI assistants to cite your pages as sources:
// * chatgpt-user (ChatGPT live browsing)
// * oai-searchbot (ChatGPT Search indexing — retrieval only, not training)
// * claude-web (Claude live search)
// * perplexity-user (Perplexity retrieval)
// These are distinct from training crawlers and drive authoritative referral traffic.
$aggressive_crawlers_free = array(
	'admin@google',      // "searchbot admin@google.com" spam bot
	'ahrefs',
	'aiohttp',
	'amazonbot',
	'anthropic-ai',      // Anthropic AI crawler
	'applebot-extended', // Apple AI training crawler (distinct from regular Applebot; ignores crawl-delay)
	'awariobot',
	'baidu',             // Baidu is a major Chinese search engine with aggressive crawling behavior
	'barkrowl',          // barkrowler
	'br-crawl',          // br-crawler
	'bridgentbot',       // seen on Colbert 2026/10
	'brightdata',        // Bright Data scraping infrastructure; rates set by paying clients, often extremely aggressive
	'bytedance',         // TikTok crawler
	'bytespider',        // ByteDance/TikTok crawler
	'ccbot',             // Common Crawl (primary LLM training data source)
	'claudebot',         // Anthropic Claude crawler
	'cohere-ai',         // Cohere LLM crawler
	'contactbot',
	'curl/',             // raw curl; almost never a real user on a WP site
	'datacha0s',
	'dataforseo',        // dataforseobot
	'diffbot',           // Commercial data extraction service; ignores crawl-delay, frequently hits multiple pages/sec
	'dotbot',            // Moz SEO crawler
	'elevenlabs',        // Eleven Labs AI crawler; Seen on Colbert 2026/10
	'email extractor',
	'email_hunter',
	'extractorp',        // extractorpro
	'facebookbot',       // Speech recognition and language model training, Minimal user-facing impact
	'friendlycrawl',     // friendlycrawler
	'go-http-',          // Go-http-client; Generic Go crawler, used by many scrapers and bots
	'google-extended',   // Google Gemini/Vertex AI training crawler (distinct from Googlebot search crawler)
	'gptbot',            // OpenAI training crawler (block training; note: chatgpt-user = live retrieval = do NOT block)
	'iaskspider',        // iaskspider; iAsk.ai training crawler
	'ibou',              // ibou crawler; seen on Colbert 2026/10
	'img2dataset',       // image dataset harvesting tool
	'letscrawl',         // letscrawl.com
	'libredtail',        // libredtail-http; active attack scanner
	'libwww-perl',       // old Perl HTTP client, rarely legitimate
	'linkupbot',         // seen on Colbert 2026/10
	'lmqueue',           // lmqueuebot
	'mail.ru',           // Mail.RU_Bot
	'marginalia',        // search.marginalia.nu
	'meta-extern',       // meta-externalagent; Meta/Facebook AI model training. Stops AI training; no effect on link previews
	'mj12bot',
	'monacosearchbot',   // seen on Colbert 2026/10
	'napbot',            // web scraper. seen in the wild on red poppy in 2026
	'netsystems',        // netsystemsresearch; aggressive "research" crawler
	'nikto',             // web vulnerability scanner
	'nsauditor',
	'panscient',         // agressive bot trying to index "people" data (business contacts)
	'perplexitybot',
	'petalbot',
	'python',            // Generic Python UA — catches Python/3.x, python-httpx, python-requests, and other raw Python HTTP clients
	'qlyzebot',          // Seen on Colbert 2026/10
	'scan4mail',
	'scrapy',            // Python scraping framework
	'screaming frog',
	'semanticscholar',   // SemanticScholarBot
	'semrush',           // SEO crawler and scraper. Changed from SEMRushBot to SiteAuditBot in 2025. semrush.com/bot.html is still in the user agent.
	'seokicks',          // German SEO crawler
	'seranking',         // SERanking; SEO crawler
	'serpstat',          // SerpstatBot; SerpStat SEO crawler
	'seznam',            // SeznamBot
	'shablast',          // ShablastBot
	'shapbot',           // seen on Colbert 2026/10
	'siteaudit',         // SiteAuditBot; SEMRush SEO crawler (new name)
	'sleepbot',          // web scraper. seen in the wild on red poppy in 2026
	'snap',              // snap.com + snapbot (merged)
	'sofyabot',          // seen on Colbert 2026/10
	'sogou',
	'sohu',              // sohu agent
	'sqlmap',            // SQL injection attack tool
	'tiktokspider',      // TikTokSpider, new TikTok crawler (new 2026)
	'timpi',             // timpibot
	'tlm-audit',         // TLM Audit Scanner, abusive on Plesk server (June 2026)
	'trendiction',       // trendictionbot
	'turnitin',
	'vadix',             // vadixbot
	'webemailextrac',
	'webvulncrawl',
	'yandex',
	'zgrab',             // Go-based attack scanner
);

// Pro-only extras: lower-priority or less common bots, sent as a second rule on pro tier.
// Also used by the nginx generator and fail2ban filter generator via $aggressive_crawlers_all.
// NOTE: chatgpt-user and claude-web are intentionally NOT here — see note above.
$aggressive_crawlers_pro_extra = array(
	'blexbot',        // BLEXBot web intelligence crawler (WeSEE)
	'cliqzbot',       // defunct Cliqz browser bot — still appears in logs
	'cms spider',
	'contentsmartz',
	'dbrowse ',
	'domaincrawler',  // domain enumeration crawler
	'ebrowse',
	'emailsiphon',    // email harvester
	'freshbot',       // content scraper
	'goodzer',        // web scraper
	'guestbook',
	'httrack',        // HTTrack website copier — used by scrapers/rippers
	'imagesiftbot',   // image scraper
	'iplexx',
	'jorgee',         // vulnerability scanner
	'liebaof',        // LieBaoFast Chinese browser with aggressive crawling
	'majestic12',     // Majestic SEO backlink crawler
	'megaindex',      // MegaIndex.ru Russian SEO analytics crawler
	'mozlila',        // fake Mozilla UA used by scrapers
	'mvaclient',
	'nasa search',
	'newspaper',      // content scraper, seen on Orion 2026-03
	'omgili',         // web intelligence crawler
	'orbbot',         // aggressive proxy bot
	'production bot',
	'program shareware',
	'seocompany',     // SEO spam bot
	'sistrix',        // SISTRIX German SEO crawler
	'trackback',
	'tweetmeme',
	'velenp',         // VelenPublicWebCrawler
	'wp-cli',         // should never come from outside the server
);

// Combined list: used for nginx rules and fail2ban filters
$aggressive_crawlers_all = array_merge( $aggressive_crawlers_free, $aggressive_crawlers_pro_extra );

// CF expression for free tier (must stay under 4000 chars — run length check after adding entries)
// Entries are joined with `or` without per-entry parentheses to save characters.
$aggressive_crawlers = implode(
	' or ',
	array_map(
		function ( $crawler ) {
			return 'lower(http.user_agent) contains "' . $crawler . '"';
		},
		$aggressive_crawlers_free
	)
);

// CF expression for the pro tier second rule (pro tier uses $aggressive_crawlers for the first; same char limit applies)
$aggressive_crawlers_pro_extra_expr = implode(
	' or ',
	array_map(
		function ( $crawler ) {
			return 'lower(http.user_agent) contains "' . $crawler . '"';
		},
		$aggressive_crawlers_pro_extra
	)
);

// TOR
$tor = '(ip.src.country eq "T1")';
// Block Drupal patterns + misc CMS probe paths on non-Drupal sites.
$drupal = '(starts_with(http.request.uri.path, "/sites/default/files/")) or (starts_with(http.request.uri.path, "/sites/all/")) or (starts_with(http.request.uri.path, "/node")) or (http.request.full_uri contains "civicrm") or (ends_with(http.request.uri.path, "/javascript"))';

// Sensitive Drupal paths to challenge on real Drupal sites.
// .php files and directories are lowercase; .txt fingerprinting files use Drupal's actual uppercase
// naming so lower() is not needed — keeping expressions compatible with the CF expression builder.
$drupal_protected_path_strings = array(
	'update.php',        // DB update script — no anonymous external access
	'install.php',       // Installation script
	'authorize.php',     // File transfer auth
	'/includes/',        // Drupal 7 core includes directory
	'/scripts/',         // Drupal 7 core scripts directory
	'settings.php',      // sites/*/settings.php — DB credentials
	'rebuild.php',       // Drupal 8+ cache rebuild script
	'CHANGELOG.txt',     // Version fingerprinting
	'MAINTAINERS.txt',   // Version fingerprinting / info disclosure
	'UPGRADE.txt',       // Version fingerprinting
	'INSTALL.txt',       // Version fingerprinting
	'INSTALL.mysql.txt', // Version fingerprinting
	'INSTALL.pgsql.txt', // Version fingerprinting
);
$drupal_protected_paths        = implode(
	' or ',
	array_map(
		function ( $path ) {
			return '(http.request.uri.path contains "' . $path . '")';
		},
		$drupal_protected_path_strings
	)
);
// Block Sensitive WP Paths
$wp_path_strings = array(
	'xmlrpc',           // WordPress XML-RPC endpoint — brute force and DDoS amplification target
	'xmrlpc',           // common misspelling by bots
	'wlwmanifest',      // Windows Live Writer manifest — unused legacy endpoint
	'wp-config',        // WordPress config file containing DB credentials
	'passwd',           // /etc/passwd probe
	'/.env',            // environment file with credentials
	'network.php',      // WordPress Multisite network admin probe / dropped malware filename
	'wp-ajf.php',       // malicious file probe
	'eval-stdin.php',   // dropped malware filename
	'webuploader',      // Chinese webuploader component exploit probe
	'/tel:',            // href injection probes
	'/tel%3a',          // href injection probes (URL-encoded)
	'/mailto',          // href injection probes (/mailto: and /mailto%3a)
	'/.git',            // git repo/object exposure
	'phpinfo',          // PHP info disclosure (matched anywhere in the path)
	'/phpmyadmin',      // DB admin panel probe
	'readme.html',      // WordPress version fingerprinting
	'license.txt',      // WordPress version fingerprinting
	'wp-trackback.php', // dead feature, spam/attack vector
	'debug.log',        // exposed WordPress debug log
	'/.htaccess',       // Apache config probe
	'.bak',             // backup file probes
	'.sql',             // database dump exposure
);

$wp_paths = array_map(
	function ( $path ) {
		return '(http.request.uri.path contains "' . $path . '")';
	},
	$wp_path_strings
);

$wp_paths = implode( ' or ', $wp_paths );

// Add blocking of WP user enumeration probes
// 'wp/v2/users' = WordPress REST API user enumeration probe
// '?=author' = WordPress user enumeration probe via query string
// check for absence of "wordpress_logged_in_" cookie to avoid blocking legitimate access (logged in site admins)
$wp_paths .= ' or (http.request.uri.path contains "wp/v2/users" and not http.cookie contains "wordpress_logged_in_") or (http.request.full_uri contains "?=author" and not http.cookie contains "wordpress_logged_in_")';

// Exact match only — avoid blocking /wp-admin/plugin-install.php and similar legitimate paths.
$wp_paths .= ' or (http.request.uri.path eq "/wp-admin/install.php")';

// Block Meta WebIndexer scraping paginated event archives and The Events Calendar date queries.
$meta_event_crawl = '((starts_with(http.request.uri.path, "/events/list/page/") or http.request.uri.query contains "tribe-bar-date=") and http.user_agent contains "meta-webindexer")';
$wp_paths        .= ' or ' . $meta_event_crawl;

// Managed-challenge sensitive file probes — paths that should never be publicly accessible:
// credentials, config files, backup files, admin tools, and server tool fingerprinting.
// Intentionally excluded: config. (too broad — many WP plugin paths match), /search (WP search
// results pages), cmd= in query (WooCommerce uses it), and Python UA (moved to crawlers blocklist).
$sensitive_probe_strings = array(
	'.yml',          // YAML config files (docker-compose.yml, .travis.yml, etc.)
	'.yaml',         // YAML config files
	'.ini',          // PHP/server ini config files
	'.sh',           // Shell scripts (should not be web-accessible)
	'.old',          // Old/replaced file copies
	'.save',         // Saved backup copies
	'.backup',       // Backup files (.bak is already blocked in $wp_paths)
	'credentials',   // AWS credentials and credential store files
	'adminer',       // Adminer DB admin tool
	'composer.lock', // Dependency lock file — version fingerprinting
	'keys.json',     // API key files
	'/secrets.',     // Secret config files (e.g. /secrets.env)
	'/secrets/',     // Secrets directory
	'aws.json',      // AWS config/credentials file
	'readme.txt',    // Version fingerprinting (readme.html is already blocked)
);
$sensitive_probes        = implode(
	' or ',
	array_map(
		function ( $path ) {
			return '(http.request.uri.path contains "' . $path . '")';
		},
		$sensitive_probe_strings
	)
);
// .log files outside /wp-content/ — debug logs and server logs should not be public;
// /wp-content/ is excluded because WP plugins legitimately create log files there.
$sensitive_probes .= ' or (http.request.uri.path contains ".log" and not http.request.uri.path contains "/wp-content/")';
// phpinfo probe in query string (path-based /phpinfo is already blocked in $wp_paths)
$sensitive_probes .= ' or (http.request.uri.query contains "phpinfo")';

// Block AI training crawlers by Cloudflare bot category.
// "AI Assistant" is intentionally excluded — it covers chatgpt-user and claude-web (live retrieval bots
// that drive authoritative referral traffic). Training crawlers (gptbot, claudebot, etc.) are covered
// by $aggressive_crawlers above.
$ai_crawlers = '(cf.verified_bot_category in {"AI Crawler" "Other"} and not http.user_agent contains "archive.org")';

// Fake Google Chrome (spoofed UA: claims to be Chrome but missing sec-ch-ua client hint header)
// Add new versions here as they appear in the wild
$fake_chrome_versions = array(
	'Chrome/120.0.0.0',
	'Chrome/129.0.0.0',
	'Chrome/130.0.0.0',
	'Chrome/131.0.0.0',
	'Chrome/132.0.0.0',
	'Chrome/133.0.0.0',
);
$fake_chrome_ua_check = implode(
	' or ',
	array_map(
		function ( $v ) {
			return '(http.user_agent contains "' . $v . '")';
		},
		$fake_chrome_versions
	)
);

$fake_chrome = '((' . $fake_chrome_ua_check . ') and not any(http.request.headers.names[*] eq "sec-ch-ua") and not any(http.request.headers.names[*] eq "sec-fetch-site"))';

$fu_waf = '(http.request.full_uri contains "FUCKYOUWAF")';

// Fail2ban blocked IPs — bans enforced by the server-side fail2ban integration.
// List name comes from FAIL2BAN_LIST_ID in config.php (default: cf_fail2ban_blocked).
$fail2ban_list_id = defined( 'FAIL2BAN_LIST_ID' ) ? FAIL2BAN_LIST_ID : 'cf_fail2ban_blocked';
$fail2ban_block   = '(ip.src in $' . $fail2ban_list_id . ')';

$login_paths = array(
	'/login/',
);

$login_action_exclusions = array(
	'action=logout',
	'action=postpass',
);

$login_exclusion_expr = implode(
	' or ',
	array_map(
		function ( $exclusion ) {
			return 'http.request.uri.query contains "' . $exclusion . '"';
		},
		$login_action_exclusions
	)
);

// wp-login.php at any depth (/wp-login.php, /wp/wp-login.php, /site/wp-login.php). Crawlers probe
// subdirectory installs, and the resulting 404s still cost server resources. Challenged, not blocked,
// so legitimate subdirectory multisite logins still work.
$wp_login_any_path = '(http.request.uri.path contains "wp-login.php" and not (' . $login_exclusion_expr . '))';

$login_protection = '(' . $wp_login_any_path . ' or ' . implode(
	' or ',
	array_map(
		function ( $path ) use ( $login_exclusion_expr ) {
			return '(http.request.uri.path eq "' . $path . '" and not (' . $login_exclusion_expr . '))';
		},
		$login_paths
	)
) . ')';

$drupal_login_paths = array(
	'/login/',
	'/user',
);

$drupal_login_protection = '(' . $wp_login_any_path . ' or ' . implode(
	' or ',
	array_map(
		function ( $path ) use ( $login_exclusion_expr ) {
			return '(http.request.uri.path eq "' . $path . '" and not (' . $login_exclusion_expr . '))';
		},
		$drupal_login_paths
	)
) . ')';

// Managed challenge for staging/stg subdomains.
// - Non-GET/HEAD requests (POST, PUT, DELETE, etc.) are always challenged.
// - GET/HEAD requests are challenged unless they are fetching a static asset.
// - Search engine crawlers (Google, Bing, DuckDuckGo) are NOT exempt — staging should not be indexed.
$staging_host_checks      = implode(
	' or ',
	array_map(
		function ( $prefix ) {
			return 'starts_with(http.host, "' . $prefix . '")';
		},
		$staging_prefixes
	)
);
$staging_is_host          = '(' . $staging_host_checks . ')';
$staging_asset_extensions = array( 'css', 'js', 'jpeg', 'jpg', 'png', 'webp', 'svg', 'gif', 'ico', 'map', 'mp3', 'mp4', 'pdf', 'ttf', 'woff', 'woff2' );
$staging_asset_exclusions = implode(
	' or ',
	array_map(
		function ( $ext ) {
			return 'ends_with(lower(http.request.uri.path), ".' . $ext . '")';
		},
		$staging_asset_extensions
	)
);
$staging_is_asset         = '(' . $staging_asset_exclusions . ')';
$staging_challenge        = $staging_is_host . ' and (not http.request.method in {"GET" "HEAD"} or not ' . $staging_is_asset . ')';

///// End Rules snippets /////

$squarecandy_rules_free = array(
	'good_actors_allow'       => array(
		'description'       => 'Good Actors Allow',
		'notes'             => 'Skips all WAF checks for trusted bots and known services: Google, Bing, DuckDuckGo, page preview crawlers, Wayback Machine, accessibility bots, UptimeRobot, Ping, Let\'s Encrypt, Stripe, EWWW/ExactDN, Cloudflare Observatory, GitHub Actions, Asana, Better Uptime, Termageddon (UC-Crawl), and Square Candy server IPs.',
		'expression'        => $allow_expression_free,
		'action'            => 'skip',
		'action_parameters' => array(
			'ruleset'  => 'current',
			'phases'   => array( 'http_ratelimit', 'http_request_sbfm', 'http_request_firewall_managed' ),
			'products' => array( 'uaBlock', 'zoneLockdown', 'waf', 'rateLimit', 'bic', 'hot', 'securityLevel' ),
		),
	),
	'block_paths'             => array(
		'description' => 'Block WP Paths, Drupal, AI Crawlers, Fail2ban',
		'notes'       => 'Blocks requests to sensitive WordPress paths (xmlrpc, wp-config, .env, .git, etc.), Drupal-specific paths, AI training crawlers (by Cloudflare bot category), the FUCKYOUWAF probe string, and IPs banned by fail2ban.',
		'expression'  => $wp_paths . ' or ' . $drupal . ' or ' . $ai_crawlers . ' or ' . $fu_waf . ' or ' . $fail2ban_block,
		'action'      => 'block',
	),
	'block_crawlers'          => array(
		'description' => 'Block Aggressive Crawlers',
		'notes'       => 'Blocks SEO scrapers, AI training bots (CCBot, GPTBot, ClaudeBot, ByteDance, etc.), and other aggressive user agents by user agent string match. Does not block AI retrieval bots (chatgpt-user, claude-web, perplexity-user) which drive authoritative referral traffic.',
		'expression'  => $aggressive_crawlers,
		'action'      => 'block',
	),
	'managed_challenge_hosts' => array(
		'description' => 'Managed Challenge Web Hosts, Cloud Providers, TOR',
		'notes'       => 'Issues a managed challenge to traffic from cloud/hosting ASNs (AWS, GCP, Azure, DigitalOcean, OVH, Hetzner, etc.), TOR exit nodes, requests with a spoofed Chrome UA (missing sec-ch-ua header), login page requests, and requests probing sensitive file paths (credentials, config files, backup files, admin tools, etc.).',
		'expression'  => $challenge_asns . ' or ' . $tor . ' or ' . $fake_chrome . ' or ' . $login_protection . ' or ' . $staging_challenge . ' or ' . $sensitive_probes,
		'action'      => 'managed_challenge',
	),
);

$squarecandy_rules_free_ecommmerce                                    = $squarecandy_rules_free;
$squarecandy_rules_free_ecommmerce['good_actors_allow']['expression'] = $allow_expression_ecommerce;

$squarecandy_rules_pro = array(
	array(
		'description'       => 'Good Actors Allow',
		'notes'             => 'Skips all WAF checks for trusted bots and known services, including ecommerce integrations: Zenventory, Salesforce WooCommerce, and Salesforce GiveWP API calls in addition to the standard free-tier allowlist.',
		'expression'        => $allow_expression_ecommerce,
		'action'            => 'skip',
		'action_parameters' => array(
			'ruleset'  => 'current',
			'phases'   => array( 'http_ratelimit', 'http_request_sbfm', 'http_request_firewall_managed' ),
			'products' => array( 'uaBlock', 'zoneLockdown', 'waf', 'rateLimit', 'bic', 'hot', 'securityLevel' ),
		),
	),
	'block_wp_paths'          => array(
		'description' => 'Block WP Paths, Fail2ban',
		'notes'       => 'Blocks sensitive WordPress paths (xmlrpc, wp-config, .env, .git, readme.html, etc.), the FUCKYOUWAF probe string, and IPs banned by fail2ban.',
		'expression'  => $wp_paths . ' or ' . $fu_waf . ' or ' . $fail2ban_block,
		'action'      => 'block',
	),
	'block_drupal_paths'      => array(
		'description' => 'Block Old Drupal Paths',
		'notes'       => 'Blocks Drupal-specific paths (/sites/default/files/, /sites/all/, /node, /civicrm, /javascript) that are common probe targets on non-Drupal sites.',
		'expression'  => $drupal,
		'action'      => 'block',
	),
	'block_ai'                => array(
		'description' => 'Block AI Crawlers',
		'notes'       => 'Blocks AI training crawlers by Cloudflare bot category ("AI Crawler" and "Other"), excluding archive.org.',
		'expression'  => $ai_crawlers,
		'action'      => 'block',
	),
	'block_crawlers'          => array(
		'description' => 'Block Aggressive Crawlers',
		'notes'       => 'Same aggressive crawler blocklist as the free WordPress ruleset.',
		'expression'  => $aggressive_crawlers,
		'action'      => 'block',
	),
	'block_crawlers_extra'    => array(
		'description' => 'Block Aggressive Crawlers 2',
		'notes'       => 'Pro tier only: additional low-priority scrapers and bots, split into a second rule to stay under the expression character limit.',
		'expression'  => $aggressive_crawlers_pro_extra_expr,
		'action'      => 'block',
	),
	'managed_challenge_hosts' => array(
		'description' => 'Managed Challenge Web Hosts',
		'notes'       => 'Issues a managed challenge to traffic originating from web hosting provider ASNs (GoDaddy, DigitalOcean, OVH, Hetzner, Linode, Vultr, Contabo, etc.).',
		'expression'  => '(ip.src.asnum in {' . $web_hosts . '})',
		'action'      => 'managed_challenge',
	),
	'managed_challenge_cloud' => array(
		'description' => 'Managed Challenge Cloud Providers',
		'notes'       => 'Issues a managed challenge to traffic from major cloud ASNs (AWS, Google Cloud, Azure, etc.) that is not a verified bot.',
		'expression'  => '(ip.src.asnum in {' . $cloud_asns . '} and not cf.client.bot and not cf.verified_bot_category in {"Search Engine Crawler" "Search Engine Optimization" "Monitoring & Analytics" "Advertising & Marketing" "Page Preview" "Academic Research" "Security" "Accessibility" "Webhooks" "Feed Fetcher" "Aggregator"})',
		'action'      => 'managed_challenge',
	),
	'managed_challenge_tor'   => array(
		'description' => 'Managed Challenge TOR',
		'notes'       => 'Issues a managed challenge to all TOR exit node traffic (country code T1).',
		'expression'  => $tor,
		'action'      => 'managed_challenge',
	),
	'login_protection'        => array(
		'description' => 'Login Protection',
		'notes'       => 'Issues a managed challenge on wp-login.php (at any path depth), /user, and /login/ — excluding logout and postpass actions.',
		'expression'  => $login_protection,
		'action'      => 'managed_challenge',
	),
	'fake_chrome'             => array(
		'description' => 'Managed Challenge Fake Chrome UA',
		'notes'       => 'Detects requests claiming to be recent Chrome versions but missing the sec-ch-ua client hint header — a strong signal of bot/scraper traffic spoofing a browser UA.',
		'expression'  => $fake_chrome,
		'action'      => 'managed_challenge',
	),
);

$squarecandy_rules_drupal = array(
	'good_actors_allow'       => array(
		'description'       => 'Good Actors Allow',
		'notes'             => 'Same allowlist as the free WordPress ruleset — trusted bots and known services bypass all WAF checks.',
		'expression'        => $allow_expression_free,
		'action'            => 'skip',
		'action_parameters' => array(
			'ruleset'  => 'current',
			'phases'   => array( 'http_ratelimit', 'http_request_sbfm', 'http_request_firewall_managed' ),
			'products' => array( 'uaBlock', 'zoneLockdown', 'waf', 'rateLimit', 'bic', 'hot', 'securityLevel' ),
		),
	),
	'block_paths'             => array(
		'description' => 'Block Paths, AI Crawlers, IP Lists',
		'notes'       => 'Blocks sensitive paths, AI training crawlers by Cloudflare bot category, the FYOUWAF probe string, and banned IPs list. Drupal paths are intentionally NOT blocked here since this is a Drupal site.',
		'expression'  => $wp_paths . ' or ' . $ai_crawlers . ' or ' . $fu_waf . ' or ' . $fail2ban_block,
		'action'      => 'block',
	),
	'block_crawlers'          => array(
		'description' => 'Block Aggressive Crawlers',
		'notes'       => 'Same aggressive crawler blocklist as the free WordPress ruleset.',
		'expression'  => $aggressive_crawlers,
		'action'      => 'block',
	),
	'managed_challenge_hosts' => array(
		'description' => 'Managed Challenge Web Hosts, Cloud Providers, TOR, Drupal Paths',
		'notes'       => 'Same challenge rules as the free WordPress ruleset: hosting ASNs, cloud providers, TOR exit nodes, fake Chrome UAs, and login page protection. Also challenges sensitive Drupal paths (update.php, install.php, core directories, version-fingerprinting text files) — bypassed for logged-in Drupal users (SESS cookie present).',
		'expression'  => $challenge_asns . ' or ' . $tor . ' or ' . $fake_chrome . ' or ' . $drupal_login_protection . ' or ((' . $drupal_protected_paths . ') and not http.cookie contains "SESS")',
		'action'      => 'managed_challenge',
	),
);

$squarecandy_rules_drupal_tod = array(
	'good_actors_allow'       => array(
		'description'       => 'Good Actors Allow',
		'notes'             => 'Same allowlist as the free WordPress ruleset — trusted bots and known services bypass all WAF checks. Also allows all /.well-known/* paths (Let\'s Encrypt ACME and other well-known URI uses).',
		'expression'        => $allow_expression_free . ' or (starts_with(http.request.uri.path, "/.well-known"))',
		'action'            => 'skip',
		'action_parameters' => array(
			'ruleset'  => 'current',
			'phases'   => array( 'http_ratelimit', 'http_request_sbfm', 'http_request_firewall_managed' ),
			'products' => array( 'uaBlock', 'zoneLockdown', 'waf', 'rateLimit', 'bic', 'hot', 'securityLevel' ),
		),
	),
	'block_paths'             => array(
		'description' => 'Block Paths, AI Crawlers, IP Lists',
		'notes'       => 'Blocks sensitive paths, AI training crawlers by Cloudflare bot category, the FYOUWAF probe string, and banned IPs list. Drupal paths are intentionally NOT blocked here since this is a Drupal site.',
		'expression'  => $wp_paths . ' or ' . $ai_crawlers . ' or ' . $fu_waf . ' or ' . $fail2ban_block,
		'action'      => 'block',
	),
	'block_crawlers'          => array(
		'description' => 'Block Aggressive Crawlers',
		'notes'       => 'Same aggressive crawler blocklist as the free WordPress ruleset.',
		'expression'  => $aggressive_crawlers,
		'action'      => 'block',
	),
	'managed_challenge_hosts' => array(
		'description' => 'Managed Challenge Web Hosts, Cloud Providers, TOR, Drupal Paths',
		'notes'       => 'Same challenge rules as the free WordPress ruleset: hosting ASNs, cloud providers, TOR exit nodes, fake Chrome UAs, and login page protection. Also challenges sensitive Drupal paths (update.php, install.php, core directories, version-fingerprinting text files) — bypassed for logged-in Drupal users (SESS cookie present).',
		// note: using regular $login_protection here because TOD doesn't want /user to be challenged
		'expression'  => $challenge_asns . ' or ' . $tor . ' or ' . $fake_chrome . ' or ' . $login_protection . ' or ((' . $drupal_protected_paths . ') and not http.cookie contains "SESS")',
		'action'      => 'managed_challenge',
	),
);

$squarecandy_rules_drupal_tod_pro = $squarecandy_rules_drupal_tod;

$squarecandy_rules_drupal_tod_pro['managed_challenge_login_drupal'] = array(
	'description' => 'Managed Challenge WP Logins, Sensitive Drupal Paths',
	'notes'       => 'Pro tier: login page protection. Also challenges sensitive Drupal paths (update.php, install.php, core directories, version-fingerprinting text files) — bypassed for logged-in Drupal users (SESS cookie present).',
	// note: using regular $login_protection here because TOD doesn't want /user to be challenged
	'expression'  => $login_protection . ' or ((' . $drupal_protected_paths . ') and not http.cookie contains "SESS")',
	'action'      => 'managed_challenge',
);

$squarecandy_rules_drupal_tod_pro['managed_challenge_hosts'] = $squarecandy_rules_pro['managed_challenge_hosts'];

unset( $squarecandy_rules_drupal_tod_pro['block_crawlers'] );
$squarecandy_rules_drupal_tod_pro['block_crawlers']          = $squarecandy_rules_pro['block_crawlers'];
$squarecandy_rules_drupal_tod_pro['block_crawlers_extra']    = $squarecandy_rules_pro['block_crawlers_extra'];
$squarecandy_rules_drupal_tod_pro['managed_challenge_cloud'] = $squarecandy_rules_pro['managed_challenge_cloud'];
$squarecandy_rules_drupal_tod_pro['managed_challenge_tor']   = $squarecandy_rules_pro['managed_challenge_tor'];
$squarecandy_rules_drupal_tod_pro['fake_chrome']             = $squarecandy_rules_pro['fake_chrome'];



// depreciated... keeping for reference.
$presswizards_rules = array(
	array(
		'description'       => 'Good Bots Allow',
		'expression'        => '(cf.client.bot) or (cf.verified_bot_category in {"Search Engine Crawler" "Search Engine Optimization" "Monitoring & Analytics" "Advertising & Marketing" "Page Preview" "Academic Research" "Security" "Accessibility" "Webhooks" "Feed Fetcher"}) or (http.user_agent contains "letsencrypt" and http.request.uri.path contains "acme-challenge") or (http.user_agent contains "ExactDN")',
		'action'            => 'skip',
		'action_parameters' => array(
			'ruleset'  => 'current',
			'phases'   => array( 'http_ratelimit', 'http_request_sbfm', 'http_request_firewall_managed' ),
			'products' => array( 'uaBlock', 'zoneLockdown', 'waf', 'rateLimit', 'bic', 'hot', 'securityLevel' ),
		),
	),
	array(
		'description' => 'MC Providers and Countries',
		'expression'  => '(ip.src.asnum in {7224 16509 14618 15169 8075 396982} and not cf.client.bot and not cf.verified_bot_category in {"Search Engine Crawler" "Search Engine Optimization" "Monitoring & Analytics" "Advertising & Marketing" "Page Preview" "Academic Research" "Security" "Accessibility" "Webhooks" "Feed Fetcher" "Aggregator"}) or (not ip.src.country in {"US"} and not cf.client.bot and not cf.verified_bot_category in {"Search Engine Crawler" "Search Engine Optimization" "Monitoring & Analytics" "Advertising & Marketing" "Page Preview" "Academic Research" "Security" "Accessibility" "Webhooks" "Feed Fetcher" "Aggregator"} and not http.request.uri.path contains "acme-challenge")',
		'action'      => 'managed_challenge',
	),
	array(
		'description' => 'MC Aggressive Crawlers',
		'expression'  => '(http.user_agent contains "yandex") or (http.user_agent contains "sogou") or (http.user_agent contains "semrush") or (http.user_agent contains "ahrefs") or (http.user_agent contains "baidu") or (http.user_agent contains "python-requests") or (http.user_agent contains "neevabot") or (http.user_agent contains "CF-UC") or (http.user_agent contains "sitelock") or (http.user_agent contains "crawl" and not cf.client.bot) or (http.user_agent contains "bot" and not cf.client.bot) or (http.user_agent contains "Bot" and not cf.client.bot) or (http.user_agent contains "Crawl" and not cf.client.bot) or (http.user_agent contains "spider" and not cf.client.bot) or (http.user_agent contains "mj12bot") or (http.user_agent contains "ZoominfoBot") or (http.user_agent contains "mojeek") or (ip.src.asnum in {135061 23724 4808} and http.user_agent contains "siteaudit")',
		'action'      => 'managed_challenge',
	),
	array(
		'description' => 'MC VPNs and WP Login',
		'expression'  => '(ip.src.asnum in {60068 9009 16247 51332 212238 131199 22298 29761 62639 206150 210277 46562 8100 3214 206092 206074 206164 213074}) or (http.request.uri.path contains "wp-login")',
		'action'      => 'managed_challenge',
	),
	array(
		'description' => 'Block Web Hosts / WP Paths / TOR',
		'expression'  => '(ip.src.asnum in {26496 31815 18450 398101 50673 7393 14061 205544 199610 21501 16125 51540 264649 39020 30083 35540 55293 36943 32244 6724 63949 7203 201924 30633 208046 36352 25264 32475 23033 32475 212047 32475 31898 210920 211252 16276 23470 136907 12876 210558 132203 61317 212238 37963 13238 2639 20473 63018 395954 19437 207990 27411 53667 27176 396507 206575 20454 51167 60781 62240 398493 206092 63023 213230 26347 20738 45102 24940 57523 8100 8560 6939 14178 46606 197540 397630 9009 11878}) or (http.request.uri.path contains "xmlrpc") or (http.request.uri.path contains "wp-config") or (http.request.uri.path contains "wlwmanifest") or (cf.verified_bot_category in {"AI Crawler" "Other"}) or (ip.src.country in {"T1"})',
		'action'      => 'block',
	),
);

$rulesets = array(
	'squarecandy_rules'                => array(
		'description' => 'Square Candy FREE Rules 2026-03',
		'rules'       => $squarecandy_rules_free,
	),
	'squarecandy_rules_ecommerce'      => array(
		'description' => 'Square Candy FREE Ecommerce Rules 2026-03',
		'rules'       => $squarecandy_rules_free_ecommmerce,
	),
	'squarecandy_rules_pro'            => array(
		'description' => 'Square Candy PRO Rules 2026-03',
		'rules'       => $squarecandy_rules_pro,
	),
	'squarecandy_rules_drupal'         => array(
		'description' => 'Square Candy Drupal Rules 2026-03',
		'rules'       => $squarecandy_rules_drupal,
	),
	'squarecandy_rules_drupal_tod'     => array(
		'description' => 'Square Candy Drupal Rules TOD 2026-07-09',
		'rules'       => $squarecandy_rules_drupal_tod,
	),
	'squarecandy_rules_drupal_tod_pro' => array(
		'description' => 'Square Candy Drupal Rules TOD PRO 2026-12-11',
		'rules'       => $squarecandy_rules_drupal_tod_pro,
	),
);
