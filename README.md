# Edge Abuse Detector

Production-quality edge application that detects abusive or suspicious web traffic in real-time using **Cloudflare Workers AI** and **Durable Objects**.

## 🏗️ Architecture

```
User Request → Cloudflare Worker → Durable Object → Workers AI (Llama 3.3) → Structured Response
```

### Why This Architecture?

**Edge Processing:**
- Zero cold starts - instant response worldwide
- Global distribution via Cloudflare's network
- Minimal latency (<50ms typical)

**Durable Objects:**
- **Strongly consistent** per-client state
- Each client fingerprint routes to exactly ONE Durable Object instance
- State persists across Worker restarts
- Perfect for rate limiting and behavior tracking
- Automatic cleanup of stale data (60-second rolling window)

**Workers AI (Llama 3.3 70B):**
- On-demand intelligence without external API calls
- Natural language explanations of suspicious behavior
- Contextual risk classification
- No API keys or rate limits to manage

### State Management

Each client is tracked using a fingerprint: `SHA256(IP + User-Agent)`

The Durable Object stores:
- Rolling 60-second window of requests
- Request methods, paths, timestamps, and headers
- Automatically purges old data
- Calculates velocity and pattern metrics

## 📊 Output Format

```json
{
  "risk_level": "low|medium|high",
  "reason": "Human-readable explanation of the traffic pattern",
  "recommended_action": "monitor|rate_limit|block",
  "confidence": 0.85,
  "session_stats": {
    "totalRequests": 45,
    "requestRate": 3.2,
    "uniquePaths": 12,
    "methods": ["GET", "POST"],
    "sessionAge": 42,
    "suspiciousIndicators": {
      "rapidFire": true,
      "scanning": true,
      "methodVariety": false,
      "userAgentSwitch": false
    }
  }
}
```

## 🚀 Deployment

### Prerequisites

- Node.js 18+ installed
- Cloudflare account (free tier works)
- Wrangler CLI installed globally: `npm install -g wrangler`

### Setup

1. **Navigate to the worker directory:**
   ```bash
   cd edge-abuse-detector/worker
   ```

2. **Install dependencies:**
   ```bash
   npm install
   ```

3. **Authenticate with Cloudflare:**
   ```bash
   wrangler login
   ```

4. **Deploy to Cloudflare Workers:**
   ```bash
   npm run deploy
   ```

   Output will show your Worker URL:
   ```
   Published edge-abuse-detector
   https://edge-abuse-detector.<your-subdomain>.workers.dev
   ```

### Local Development

Run locally with hot reload:
```bash
npm run dev
```

Access at: `http://localhost:8787`

## 📡 API Endpoints

### `GET /analyze`
Main endpoint - records request and returns AI-powered risk analysis.

**Example Request:**
```bash
curl https://edge-abuse-detector.YOUR-SUBDOMAIN.workers.dev/analyze
```

**Example Response:**
```json
{
  "risk_level": "low",
  "reason": "Normal traffic pattern with reasonable request rate and consistent behavior",
  "recommended_action": "monitor",
  "confidence": 0.92,
  "session_stats": {
    "totalRequests": 3,
    "requestRate": 0.15,
    "uniquePaths": 1,
    "methods": ["GET"]
  }
}
```

### `GET /health`
Health check endpoint.

### `GET /demo`
Interactive web demo with visual interface.

## 🧪 Testing Scenarios

### 1. Normal Traffic Pattern
```bash
# Single request - should return "low" risk
curl https://your-worker.workers.dev/analyze
```

### 2. Burst Attack Simulation
```bash
# Send 20 rapid requests
for i in {1..20}; do
  curl -s https://your-worker.workers.dev/analyze > /dev/null
  sleep 0.1
done

# Check classification
curl https://your-worker.workers.dev/analyze
```

Expected: `risk_level: "high"`, `recommended_action: "rate_limit"` or `"block"`

### 3. Path Scanning Simulation
```bash
# Access many different paths (simulating reconnaissance)
for path in /admin /api /users /login /config /backup /wp-admin /phpmyadmin; do
  curl -s "https://your-worker.workers.dev/analyze?scan=$path" > /dev/null
  sleep 0.2
done

# Check classification
curl https://your-worker.workers.dev/analyze
```

Expected: `risk_level: "medium"` or `"high"`, reason mentions "path scanning"

### 4. Method Variety Attack
```bash
# Use different HTTP methods
curl -X GET https://your-worker.workers.dev/analyze
curl -X POST https://your-worker.workers.dev/analyze
curl -X PUT https://your-worker.workers.dev/analyze
curl -X DELETE https://your-worker.workers.dev/analyze
curl -X PATCH https://your-worker.workers.dev/analyze

# Check classification
curl https://your-worker.workers.dev/analyze
```

Expected: `suspiciousIndicators.methodVariety: true`

### 5. Interactive Demo
Visit `/demo` in your browser for a visual interface:
```
https://your-worker.workers.dev/demo
```

Features:
- Send normal requests
- Simulate burst attacks
- Simulate path scanning
- Real-time AI analysis display

## 🔍 How It Works

### Step-by-Step Flow

1. **Request Arrives at Worker**
   - Extract client IP and User-Agent
   - Generate SHA256 fingerprint

2. **Route to Durable Object**
   - Use fingerprint to get consistent DO instance
   - All requests from same client → same DO

3. **Record Request**
   - Add to rolling 60-second window
   - Timestamp, method, path, headers stored
   - Old requests automatically pruned

4. **Calculate Statistics**
   - Request rate (req/sec)
   - Unique paths accessed
   - HTTP methods used
   - Detect suspicious patterns

5. **AI Classification**
   - Build context prompt with statistics
   - Call Llama 3.3 70B via Workers AI
   - Parse structured JSON response

6. **Return Analysis**
   - Risk level (low/medium/high)
   - Human-readable reason
   - Recommended action
   - Session statistics

### Suspicious Indicators

The system detects these patterns:

| Indicator | Threshold | Meaning |
|-----------|-----------|---------|
| **Rapid Fire** | >5 req/sec | DDoS or automated scraping |
| **Path Scanning** | >10 unique paths | Reconnaissance or vulnerability scanning |
| **Method Variety** | >2 HTTP methods | API abuse or testing |
| **User-Agent Switch** | >1 UA in session | Evasion technique |

## 🛡️ Edge Intelligence Benefits

### Why Edge Computing?

**Traditional Architecture:**
```
User → CDN → Load Balancer → App Server → Database → AI API
Latency: ~200-500ms
```

**Edge Architecture:**
```
User → Worker + DO + AI (all at edge)
Latency: ~20-50ms
```

### Advantages

1. **10x Faster Response**
   - Runs in Cloudflare's 300+ data centers
   - Durable Objects colocated with Workers
   - Workers AI runs on same infrastructure

2. **Zero Cold Starts**
   - Workers are V8 isolates (not containers)
   - Instant execution

3. **Strongly Consistent State**
   - Durable Objects guarantee single-instance consistency
   - No distributed consensus complexity

4. **Built-in DDoS Protection**
   - Cloudflare's network absorbs attack traffic
   - Rate limiting at the edge

5. **Cost Effective**
   - Free tier: 100k requests/day
   - No server maintenance
   - Pay per use, no idle costs

## 📦 Project Structure

```
edge-abuse-detector/
├── worker/
│   ├── src/
│   │   ├── index.ts           # Main Worker entrypoint
│   │   └── clientSession.ts   # Durable Object implementation
│   ├── wrangler.toml          # Worker configuration
│   ├── package.json           # Dependencies
│   └── tsconfig.json          # TypeScript config
└── README.md                  # This file
```

## 🔧 Configuration

### wrangler.toml

Key settings:
```toml
# Durable Object binding
[[durable_objects.bindings]]
name = "CLIENT_SESSION"
class_name = "ClientSession"

# Workers AI binding
[ai]
binding = "AI"
```

### Environment Variables

No secrets required! Workers AI uses your Cloudflare account automatically.

## 📈 Monitoring

### View Logs
```bash
npm run tail
```

### Metrics
Monitor in Cloudflare Dashboard:
- Request count
- Error rate
- Durable Object usage
- AI model invocations

## 🚨 Security Considerations

1. **IP Privacy**: IPs are hashed (SHA256) before storage
2. **Data Retention**: Only 60-second rolling window kept
3. **No PII**: User-Agent is the only browser data stored
4. **CORS**: Configured for demo purposes (restrict in production)
5. **Rate Limiting**: Implement per-path limits for `/analyze`

## 🎯 Production Enhancements

For production deployment, consider:

1. **Persistent Storage**
   - Store high-risk IPs in KV or D1 database
   - Long-term analytics and reporting

2. **Action Enforcement**
   - Actually block/rate-limit based on AI recommendation
   - Integration with Cloudflare Firewall Rules

3. **Alert Integration**
   - Send high-risk alerts to Slack/PagerDuty
   - Real-time security dashboard

4. **Advanced Fingerprinting**
   - Canvas fingerprinting
   - TLS fingerprinting
   - Behavioral biometrics

5. **Model Fine-tuning**
   - Collect labeled data
   - Fine-tune Llama on your traffic patterns
   - Improve detection accuracy

## 📚 Learn More

- [Cloudflare Workers Docs](https://developers.cloudflare.com/workers/)
- [Durable Objects Guide](https://developers.cloudflare.com/workers/runtime-apis/durable-objects/)
- [Workers AI Documentation](https://developers.cloudflare.com/workers-ai/)
- [Llama 3.3 70B Model](https://developers.cloudflare.com/workers-ai/models/llama-3.3-70b-instruct-fp8-fast/)

## 🤝 Contributing

This is a demonstration project showcasing Cloudflare edge capabilities. Feel free to extend it for your use case.

## 📝 License

MIT License - feel free to use in your projects.

---

**Built with ❤️ on Cloudflare's Edge Platform**

*Demonstrates: Workers, Durable Objects, Workers AI, TypeScript, Edge Computing*
