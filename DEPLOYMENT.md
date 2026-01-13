# Deployment Guide

Step-by-step guide to deploy the Edge Abuse Detector to Cloudflare Workers.

## Prerequisites

- **Node.js 18+** installed ([download](https://nodejs.org/))
- **Cloudflare account** (free tier works) - [Sign up](https://dash.cloudflare.com/sign-up)
- **Git** (optional, for version control)

## Quick Start (5 minutes)

### 1. Install Dependencies

```bash
cd edge-abuse-detector/worker
npm install
```

Expected output:
```
added 150 packages in 15s
```

### 2. Authenticate with Cloudflare

```bash
npx wrangler login
```

This will:
- Open your browser
- Ask you to authorize Wrangler
- Save credentials locally

### 3. Deploy to Cloudflare

```bash
npm run deploy
```

Expected output:
```
⛅️ wrangler 3.93.0
-------------------
Total Upload: XX.XX KiB / gzip: XX.XX KiB
Uploaded edge-abuse-detector (X.XX sec)
Published edge-abuse-detector (X.XX sec)
  https://edge-abuse-detector.<your-subdomain>.workers.dev
```

**Copy your Worker URL** - you'll need it for testing!

### 4. Test Your Deployment

```bash
curl https://edge-abuse-detector.<your-subdomain>.workers.dev/health
```

Expected response:
```json
{
  "status": "healthy",
  "service": "edge-abuse-detector",
  "timestamp": 1234567890
}
```

### 5. Try the Demo

Visit in your browser:
```
https://edge-abuse-detector.<your-subdomain>.workers.dev/demo
```

You should see an interactive UI with buttons to test different attack patterns.

## Testing Scenarios

### Test 1: Normal Traffic (Low Risk)

```bash
curl https://edge-abuse-detector.<your-subdomain>.workers.dev/analyze
```

Expected:
```json
{
  "risk_level": "low",
  "reason": "Normal traffic pattern...",
  "recommended_action": "monitor"
}
```

### Test 2: Burst Attack (High Risk)

Run this script:

```bash
# Send 20 rapid requests
for i in {1..20}; do
  curl -s https://edge-abuse-detector.<your-subdomain>.workers.dev/analyze > /dev/null
  sleep 0.05
done

# Check classification
curl https://edge-abuse-detector.<your-subdomain>.workers.dev/analyze
```

Expected:
```json
{
  "risk_level": "high",
  "reason": "Detected rapid fire attack pattern with 20+ requests...",
  "recommended_action": "rate_limit"
}
```

### Test 3: Path Scanning (Medium/High Risk)

```bash
# Scan multiple paths
for path in admin api users config backup; do
  curl -s "https://edge-abuse-detector.<your-subdomain>.workers.dev/analyze?path=$path" > /dev/null
done

# Check classification
curl https://edge-abuse-detector.<your-subdomain>.workers.dev/analyze
```

## Local Development

### Start Dev Server

```bash
cd worker
npm run dev
```

Access at: `http://localhost:8787/analyze`

The dev server:
- Watches for file changes
- Hot reloads automatically
- Uses local Durable Objects (persisted across restarts)
- Connects to Workers AI (requires internet)

### View Logs

In a separate terminal:

```bash
npm run tail
```

Shows real-time logs from your deployed Worker.

## Troubleshooting

### Error: "No account found"

**Solution:** Run `npx wrangler login` and authorize your account.

### Error: "Workers AI not enabled"

**Solution:** Workers AI is enabled by default on all accounts. Try:
1. Visit Cloudflare Dashboard
2. Go to Workers & Pages
3. Check if AI binding is visible in settings

If still not working, contact Cloudflare support (usually instant on free tier).

### Error: "Durable Objects not available"

**Solution:** 
1. Check `wrangler.toml` has the correct bindings
2. Ensure you ran `npm run deploy` (not `wrangler publish`)
3. Durable Objects may need a few minutes to provision on first deploy

### Error: "Module not found"

**Solution:**
```bash
rm -rf node_modules
npm install
npm run deploy
```

### Logs show "AI request failed"

**Causes:**
- Workers AI may have rate limits on free tier
- Model name might have changed

**Solution:**
```bash
# List available models
npx wrangler ai models list | grep llama

# Update model name in src/index.ts if needed
```

## Configuration

### Custom Domain

1. Add domain in Cloudflare Dashboard
2. Go to Workers & Pages → edge-abuse-detector → Settings → Domains
3. Add route: `abuse-detector.yourdomain.com`

### Environment Variables

Edit `wrangler.toml`:

```toml
[vars]
MAX_REQUESTS_PER_MINUTE = "100"
HIGH_RISK_THRESHOLD = "50"
```

Access in code:
```typescript
const maxRequests = env.MAX_REQUESTS_PER_MINUTE;
```

### Multiple Environments

Create `wrangler.toml` sections:

```toml
[env.staging]
name = "edge-abuse-detector-staging"
vars = { ENVIRONMENT = "staging" }

[env.production]
name = "edge-abuse-detector-prod"
vars = { ENVIRONMENT = "production" }
```

Deploy to staging:
```bash
npx wrangler deploy --env staging
```

## Monitoring

### Cloudflare Dashboard

1. Visit [dash.cloudflare.com](https://dash.cloudflare.com)
2. Workers & Pages → edge-abuse-detector
3. View metrics:
   - Requests per minute
   - Error rate
   - CPU time
   - Durable Object usage

### Alerts

Set up alerts in Cloudflare Dashboard:
- Error rate > 5%
- Request rate spike
- CPU time > threshold

### Logs

Real-time logs:
```bash
npm run tail
```

Filter by status:
```bash
npx wrangler tail --status error
```

## Cost Estimates

### Free Tier Limits

- **Workers**: 100,000 requests/day
- **Durable Objects**: 1 GB storage, 1M requests/day
- **Workers AI**: 10,000 neurons/day (varies by model)

### Paid Tier ($5/month base)

- **Workers**: $0.50 per million requests
- **Durable Objects**: $0.15 per million requests
- **Workers AI**: $0.011 per 1000 neurons

**Example cost for 1M requests/day:**
- Workers: $15/month
- Durable Objects: $4.50/month
- Workers AI: ~$30/month (varies by usage)
- **Total: ~$50/month**

Much cheaper than:
- Running your own servers: $100-500/month
- Third-party AI APIs: $200-1000/month

## Production Checklist

Before going to production:

- [ ] Test all attack scenarios
- [ ] Set up monitoring and alerts
- [ ] Add custom domain
- [ ] Implement actual rate limiting (not just detection)
- [ ] Store high-risk IPs in KV/D1 for blocking
- [ ] Add proper CORS restrictions
- [ ] Set up CI/CD pipeline (GitHub Actions)
- [ ] Document API for your team
- [ ] Load test with realistic traffic
- [ ] Set budget alerts in Cloudflare Dashboard

## CI/CD with GitHub Actions

Create `.github/workflows/deploy.yml`:

```yaml
name: Deploy to Cloudflare Workers

on:
  push:
    branches: [main]

jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
      - uses: actions/setup-node@v3
        with:
          node-version: '18'
      - run: npm install
        working-directory: ./worker
      - run: npm run deploy
        working-directory: ./worker
        env:
          CLOUDFLARE_API_TOKEN: ${{ secrets.CLOUDFLARE_API_TOKEN }}
```

Get API token:
1. Cloudflare Dashboard → My Profile → API Tokens
2. Create Token → Edit Cloudflare Workers
3. Add to GitHub Secrets

## Next Steps

1. **Enhance Detection**: Add more sophisticated patterns
2. **Persistent Storage**: Store repeat offenders in D1/KV
3. **Action Enforcement**: Actually block/rate-limit based on AI decision
4. **Analytics Dashboard**: Build visualization of threats
5. **Alert Integration**: Send notifications to Slack/Discord
6. **Fine-tune AI**: Collect training data for better accuracy

## Support

- **Cloudflare Docs**: [developers.cloudflare.com](https://developers.cloudflare.com)
- **Community Discord**: [discord.gg/cloudflaredev](https://discord.gg/cloudflaredev)
- **Workers AI**: [developers.cloudflare.com/workers-ai](https://developers.cloudflare.com/workers-ai)

---

**You're now running AI-powered security at the edge! 🎉**
