import type express from 'express';

const AI_SCRAPER_AND_BOT_UA_REGEX =
  /(gptbot|chatgpt-user|oai-searchbot|claudebot|claude-web|anthropic-ai|google-extended|perplexitybot|bytespider|ccbot|meta-externalagent|applebot-extended|cohere-ai|diffbot|amazonbot|youbot|omgili|timpibot|webzio|ai2bot|dataforseobot|ahrefsbot|semrushbot|mj12bot|barkrowler|headlesschrome|puppeteer|playwright|phantomjs|selenium|webdriver|scrapy)/i;

const CLI_HTTP_CLIENT_UA_REGEX =
  /^(curl|wget|python-requests|python-urllib|httpx|aiohttp|axios|node-fetch|undici|got|go-http-client|ruby|php|perl|java|okhttp|libwww-perl|postmanruntime|insomnia)(?:\/|\s|$)/i;

function normalizeHost(raw: unknown): string {
  if (typeof raw !== 'string') return '';
  return raw.split(',')[0].trim().toLowerCase();
}

function getServerAllowedHosts(req: express.Request): Set<string> {
  const hosts = new Set<string>();
  const rawHost = normalizeHost(req.headers.host);
  const rawFwdHost = normalizeHost(req.headers['x-forwarded-host']);
  if (rawHost) hosts.add(rawHost);
  if (rawFwdHost) hosts.add(rawFwdHost);
  const envOrigin = process.env.APP_URL || process.env.PUBLIC_APP_URL || '';
  if (envOrigin) {
    try {
      hosts.add(new URL(envOrigin).host.toLowerCase());
    } catch {
      // ignore invalid URL env
    }
  }
  return hosts;
}

export function installAntiAiProxyShield(app: express.Express): void {
  // 1. Disallow all AI training crawlers, LLM search bots, and scrapers via robots.txt
  app.get('/robots.txt', (_req, res) => {
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.setHeader('Cache-Control', 'public, max-age=3600');
    res.send(
      [
        'User-agent: GPTBot',
        'Disallow: /',
        '',
        'User-agent: ChatGPT-User',
        'Disallow: /',
        '',
        'User-agent: OAI-SearchBot',
        'Disallow: /',
        '',
        'User-agent: ClaudeBot',
        'Disallow: /',
        '',
        'User-agent: Claude-Web',
        'Disallow: /',
        '',
        'User-agent: anthropic-ai',
        'Disallow: /',
        '',
        'User-agent: Google-Extended',
        'Disallow: /',
        '',
        'User-agent: PerplexityBot',
        'Disallow: /',
        '',
        'User-agent: Bytespider',
        'Disallow: /',
        '',
        'User-agent: CCBot',
        'Disallow: /',
        '',
        'User-agent: Meta-ExternalAgent',
        'Disallow: /',
        '',
        'User-agent: Applebot-Extended',
        'Disallow: /',
        '',
        'User-agent: cohere-ai',
        'Disallow: /',
        '',
        'User-agent: Diffbot',
        'Disallow: /',
        '',
        'User-agent: Amazonbot',
        'Disallow: /',
        '',
        'User-agent: *',
        'Disallow: /api/',
        'Disallow: /'
      ].join('\n')
    );
  });

  // 2. Apply anti-crawl & anti-sniffer headers globally without breaking same-origin / iframe hosting
  app.use((req, res, next) => {
    res.setHeader('X-Robots-Tag', 'noindex, nofollow, noarchive, nosnippet, noimageindex');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-AI-Crawl', 'disallow');
    res.setHeader('Permissions-Policy', 'interest-cohort=()');

    const ua = String(req.headers['user-agent'] || '').trim();
    const isHtmlOrRoot =
      !req.path.startsWith('/api/') &&
      (req.path === '/' || req.path.endsWith('.html') || req.headers.accept?.includes('text/html'));

    if (isHtmlOrRoot && ua && AI_SCRAPER_AND_BOT_UA_REGEX.test(ua)) {
      return res.status(403).type('text/plain').send('Automated AI crawling is disabled.');
    }
    return next();
  });

  // 3. Enforce strict anti-AI, anti-scraper, and anti-reverse-proxy protection on all /api routes
  app.use('/api', (req, res, next) => {
    res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
    res.setHeader('Cache-Control', 'private, no-store, no-cache');

    const ua = String(req.headers['user-agent'] || '').trim();
    if (!ua || AI_SCRAPER_AND_BOT_UA_REGEX.test(ua) || CLI_HTTP_CLIENT_UA_REGEX.test(ua)) {
      return res.status(403).json({
        success: false,
        error: 'Automated AI crawlers, headless browsers, and CLI scrapers are blocked.'
      });
    }

    // Block reverse-proxy / worker / edge-relay headers
    if (
      req.headers['cf-worker'] ||
      req.headers['x-proxy-url'] ||
      req.headers['x-proxy-by'] ||
      req.headers['x-rewrite-url'] ||
      req.headers['x-vercel-proxy'] ||
      req.headers['x-netlify-proxy'] ||
      req.headers['x-deno-proxy'] ||
      req.headers['x-render-proxy']
    ) {
      return res.status(403).json({
        success: false,
        error: 'Proxy relay requests are blocked.'
      });
    }

    const allowedHosts = getServerAllowedHosts(req);
    const originalHost = normalizeHost(req.headers['x-original-host']);
    if (originalHost && allowedHosts.size > 0 && !allowedHosts.has(originalHost)) {
      return res.status(403).json({
        success: false,
        error: 'Forwarded proxy host mismatch blocked.'
      });
    }

    const secFetchSite = String(req.headers['sec-fetch-site'] || '').trim().toLowerCase();
    const secFetchMode = String(req.headers['sec-fetch-mode'] || '').trim().toLowerCase();

    if (secFetchSite === 'cross-site') {
      return res.status(403).json({
        success: false,
        error: 'Cross-site API proxying is blocked.'
      });
    }

    if (secFetchMode === 'navigate') {
      return res.status(403).json({
        success: false,
        error: 'Direct browser navigation to API endpoints is disabled.'
      });
    }

    const clientHost = normalizeHost(req.headers['x-client-host']);
    if (clientHost && allowedHosts.size > 0 && !allowedHosts.has(clientHost)) {
      return res.status(403).json({
        success: false,
        error: 'Reverse proxy host verification failed.'
      });
    }

    const originHeader = String(req.headers.origin || '').trim();
    let originHostMatches = false;
    if (originHeader) {
      if (originHeader === 'null') {
        return res.status(403).json({ success: false, error: 'Sandboxed origin is blocked.' });
      }
      try {
        const originHost = normalizeHost(new URL(originHeader).host);
        if (allowedHosts.size > 0 && !allowedHosts.has(originHost)) {
          return res.status(403).json({ success: false, error: 'External origin access is blocked.' });
        }
        originHostMatches = allowedHosts.has(originHost);
      } catch {
        return res.status(403).json({ success: false, error: 'Invalid origin header.' });
      }
    }

    const refererHeader = String(req.headers.referer || '').trim();
    let refererHostMatches = false;
    if (refererHeader) {
      try {
        const refHost = normalizeHost(new URL(refererHeader).host);
        if (allowedHosts.size > 0 && !allowedHosts.has(refHost) && secFetchSite !== 'same-origin') {
          return res.status(403).json({ success: false, error: 'External referer hotlinking is blocked.' });
        }
        refererHostMatches = allowedHosts.has(refHost);
      } catch {
        return res.status(403).json({ success: false, error: 'Invalid referer header.' });
      }
    }

    const hasSameOriginBrowserContext =
      secFetchSite === 'same-origin' ||
      secFetchSite === 'same-site' ||
      originHostMatches ||
      refererHostMatches ||
      Boolean(clientHost && allowedHosts.has(clientHost));

    if (!hasSameOriginBrowserContext) {
      return res.status(403).json({
        success: false,
        error: 'Only direct same-origin app requests are permitted.'
      });
    }

    return next();
  });
}
