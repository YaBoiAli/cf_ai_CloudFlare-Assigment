# 🚀 Quick Start Guide

Get the Edge Abuse Detector running in **5 minutes**.

## Prerequisites

- **Node.js 18+** → [Download](https://nodejs.org/)
- **Cloudflare Account (Free)** → [Sign Up](https://dash.cloudflare.com/sign-up)

## Step 1: Install Dependencies (1 min)

Open your terminal and navigate to the worker directory:

```bash
cd edge-abuse-detector/worker
npm install
```

Wait for installation to complete (~30 seconds).

## Step 2: Login to Cloudflare (1 min)

Authenticate Wrangler with your Cloudflare account:

```bash
npx wrangler login
```

This will:
1. Open your browser
2. Ask you to authorize Wrangler
3. Save credentials locally

Click "Allow" in the browser.

## Step 3: Deploy (30 seconds)

Deploy your Worker to Cloudflare's edge network:

```bash
npm run deploy
```

**Output:**
```
✨ Success! Deployed to https://edge-abuse-detector.YOUR-SUBDOMAIN.workers.dev
```

**Copy your Worker URL!** You'll need it for testing.

## Step 4: Test (2 minutes)

### Quick Health Check

```bash
curl https://edge-abuse-detector.YOUR-SUBDOMAIN.workers.dev/health
```

**Expected:**
```json
{
  "status": "healthy",
  "service": "edge-abuse-detector",
  "timestamp": 1705123456789
}
```

✅ If you see this, your Worker is live!

### Test Normal Traffic

```bash
curl https://edge-abuse-detector.YOUR-SUBDOMAIN.workers.dev/analyze
```

**Expected:**
```json
{
  "risk_level": "low",
  "reason": "Normal traffic pattern with reasonable request rate",
  "recommended_action": "monitor",
  "confidence": 0.92,
  "session_stats": {
    "totalRequests": 1,
    "requestRate": 0.02,
    "uniquePaths": 1
  }
}
```

### Test Burst Attack

**Windows PowerShell:**
```powershell
1..20 | ForEach-Object { Invoke-RestMethod "https://edge-abuse-detector.YOUR-SUBDOMAIN.workers.dev/analyze" | Out-Null; Start-Sleep -Milliseconds 50 }
Invoke-RestMethod "https://edge-abuse-detector.YOUR-SUBDOMAIN.workers.dev/analyze"
```

**Mac/Linux:**
```bash
for i in {1..20}; do curl -s https://edge-abuse-detector.YOUR-SUBDOMAIN.workers.dev/analyze > /dev/null; sleep 0.05; done
curl https://edge-abuse-detector.YOUR-SUBDOMAIN.workers.dev/analyze
```

**Expected:**
```json
{
  "risk_level": "high",
  "reason": "Detected rapid fire attack pattern with high request rate exceeding normal thresholds",
  "recommended_action": "rate_limit",
  "confidence": 0.89,
  "session_stats": {
    "totalRequests": 21,
    "requestRate": 8.4,
    "uniquePaths": 1,
    "suspiciousIndicators": {
      "rapidFire": true,
      "scanning": false
    }
  }
}
```

✅ If `risk_level` is "high" or "medium", the AI detected the attack!

## Step 5: Try the Demo (30 seconds)

Open your Worker URL in a browser with `/demo`:

```
https://edge-abuse-detector.YOUR-SUBDOMAIN.workers.dev/demo
```

You should see an interactive UI with buttons to:
- Send normal requests
- Simulate burst attacks
- Simulate path scanning
- Test different patterns

**Try clicking "Burst Attack (10x)"** and watch the AI classify it in real-time!

---

## 🎉 Success!

You now have a production-quality edge security system running on Cloudflare's global network!

## What's Next?

### Learn More
- Read [README.md](README.md) for full documentation
- Check [ARCHITECTURE.md](ARCHITECTURE.md) for technical deep-dive
- See [DEPLOYMENT.md](DEPLOYMENT.md) for production setup

### Local Development

Run locally for testing:

```bash
npm run dev
```

Access at: `http://localhost:8787`

### Monitor Your Worker

View real-time logs:

```bash
npm run tail
```

See analytics in Cloudflare Dashboard:
- Visit [dash.cloudflare.com](https://dash.cloudflare.com)
- Go to Workers & Pages
- Click "edge-abuse-detector"

### Customize

Edit the code:
- `src/index.ts` - Main Worker logic
- `src/clientSession.ts` - Durable Object state management

Deploy changes:
```bash
npm run deploy
```

---

## Troubleshooting

### "No account found"
**Fix:** Run `npx wrangler login` and authorize

### "Workers AI not enabled"
**Fix:** Workers AI is enabled by default. Just deploy and it works!

### "Module not found"
**Fix:**
```bash
rm -rf node_modules
npm install
npm run deploy
```

### Still stuck?
- Check [DEPLOYMENT.md](DEPLOYMENT.md) for detailed troubleshooting
- Visit Cloudflare Community Discord
- Open an issue on GitHub

---

## Testing Script

Use the automated test script:

**Windows:**
```powershell
.\test-deployment.ps1 "https://edge-abuse-detector.YOUR-SUBDOMAIN.workers.dev"
```

**Mac/Linux:**
```bash
chmod +x test-deployment.sh
./test-deployment.sh https://edge-abuse-detector.YOUR-SUBDOMAIN.workers.dev
```

This runs all test scenarios automatically and shows results.

---

**You're all set! Happy edge computing! 🚀**
