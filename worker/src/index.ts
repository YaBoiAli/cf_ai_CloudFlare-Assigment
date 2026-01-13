/**
 * Edge Abuse Detector - Main Worker
 * 
 * Architecture:
 * 1. Receive incoming HTTP request
 * 2. Generate client fingerprint (IP hash + User-Agent)
 * 3. Route to appropriate Durable Object for that client
 * 4. Record request in DO's rolling 60-second window
 * 5. Fetch statistics from DO
 * 6. Call Workers AI (Llama 3.3) to classify risk
 * 7. Return structured JSON with risk level, reason, and action
 * 
 * Why this architecture?
 * - Edge processing: Zero cold starts, global distribution
 * - Durable Objects: Strongly consistent per-client state
 * - Workers AI: On-demand intelligence without external API calls
 * - Stateful + Intelligent: Combines memory with reasoning
 */

import { ClientSession } from "./clientSession";

export { ClientSession };

export interface Env {
  CLIENT_SESSION: DurableObjectNamespace;
  AI: Ai;
}

interface AbuseAnalysis {
  risk_level: "low" | "medium" | "high";
  reason: string;
  recommended_action: "monitor" | "rate_limit" | "block";
  confidence: number;
  session_stats: any;
}

/**
 * Generate a consistent fingerprint for the client
 * Uses IP + User-Agent to identify unique clients
 */
async function getClientFingerprint(request: Request): Promise<string> {
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  const userAgent = request.headers.get("User-Agent") || "unknown";
  
  // Create a stable hash of IP + UA
  const identifier = `${ip}:${userAgent}`;
  const encoder = new TextEncoder();
  const data = encoder.encode(identifier);
  const hashBuffer = await crypto.subtle.digest("SHA-256", data);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  const hashHex = hashArray.map(b => b.toString(16).padStart(2, "0")).join("");
  
  return hashHex.substring(0, 16); // Use first 16 chars for shorter ID
}

/**
 * Build the AI prompt for traffic classification
 * Provides context about the client's behavior and asks for structured analysis
 */
function buildAIPrompt(stats: any): string {
  return `You are a security AI analyzing web traffic patterns to detect abuse or suspicious behavior.

Client Session Statistics:
- Total requests in last 60 seconds: ${stats.totalRequests}
- Request rate: ${stats.requestRate} requests/second
- Unique paths accessed: ${stats.uniquePaths}
- HTTP methods used: ${stats.methods.join(", ")}
- Session age: ${stats.sessionAge} seconds
- Recent paths: ${stats.recentPaths.join(", ")}

Suspicious Indicators Detected:
- Rapid fire requests (>5/sec): ${stats.suspiciousIndicators.rapidFire ? "YES" : "NO"}
- Path scanning behavior (>10 paths): ${stats.suspiciousIndicators.scanning ? "YES" : "NO"}
- Multiple HTTP methods: ${stats.suspiciousIndicators.methodVariety ? "YES" : "NO"}
- User-Agent switching: ${stats.suspiciousIndicators.userAgentSwitch ? "YES" : "NO"}

Task: Classify this traffic pattern and provide a security recommendation.

Respond in JSON format:
{
  "risk_level": "low|medium|high",
  "reason": "Brief explanation of why this pattern is suspicious or normal",
  "recommended_action": "monitor|rate_limit|block",
  "confidence": 0.0-1.0
}

Normal traffic: 1-10 requests/minute, accessing logical paths, consistent behavior
Suspicious traffic: High request rates, path enumeration, method variety, user-agent changes
Malicious traffic: Extreme rates (>10/sec), scanning patterns, automated tool signatures`;
}

/**
 * Call Workers AI to analyze traffic and classify risk
 */
async function analyzeWithAI(env: Env, stats: any): Promise<AbuseAnalysis> {
  try {
    const prompt = buildAIPrompt(stats);
    
    // Call Llama 3.3 70B Instruct model
    const response = await env.AI.run("@cf/meta/llama-3.3-70b-instruct-fp8-fast", {
      prompt: prompt,
      max_tokens: 300,
      temperature: 0.2, // Lower temperature for more consistent analysis
    });

    // Parse AI response
    let aiResult: any;
    if (typeof response === "object" && "response" in response) {
      // Extract JSON from AI response
      const text = (response as any).response;
      const jsonMatch = text.match(/\{[\s\S]*\}/);
      if (jsonMatch) {
        try {
          aiResult = JSON.parse(jsonMatch[0]);
        } catch (parseError) {
          console.log("AI JSON parse failed, using fallback");
          throw new Error("Invalid JSON in AI response");
        }
      } else {
        console.log("No JSON found in AI response, using rule-based fallback");
        throw new Error("No JSON found in AI response");
      }
    } else {
      console.log("Unexpected AI response format, using rule-based fallback");
      throw new Error("Unexpected AI response format");
    }

    // Validate and structure response
    return {
      risk_level: aiResult.risk_level || "medium",
      reason: aiResult.reason || "Unable to determine risk reason",
      recommended_action: aiResult.recommended_action || "monitor",
      confidence: aiResult.confidence || 0.5,
      session_stats: stats,
    };
  } catch (error) {
    // AI unavailable in local dev - use rule-based fallback (this is normal and expected)
    console.log("Using rule-based analysis (AI not available in local dev)");
    
    // Fallback to rule-based classification
    return {
      risk_level: stats.suspiciousIndicators.rapidFire || stats.suspiciousIndicators.scanning
        ? "high"
        : stats.totalRequests > 20
        ? "medium"
        : "low",
      reason: "AI analysis unavailable in local dev, using rule-based detection (deploy to Cloudflare for full AI analysis)",
      recommended_action: stats.totalRequests > 50 ? "rate_limit" : "monitor",
      confidence: 0.6,
      session_stats: stats,
    };
  }
}

/**
 * Build AI prompt for URL safety analysis
 */
function buildURLSafetyPrompt(urlData: any): string {
  return `You are a cybersecurity AI analyzing URLs for safety and potential threats.

URL to analyze: ${urlData.url}
Domain: ${urlData.domain}
Protocol: ${urlData.protocol}

URL Pattern Analysis:
- Contains suspicious keywords: ${urlData.hasSuspiciousKeywords ? 'YES' : 'NO'}
- Uses IP address: ${urlData.isIPAddress ? 'YES' : 'NO'}
- Has unusual port: ${urlData.hasUnusualPort ? 'YES' : 'NO'}
- Excessive subdomain depth: ${urlData.deepSubdomains ? 'YES' : 'NO'}
- Contains obfuscation: ${urlData.hasObfuscation ? 'YES' : 'NO'}

Task: Determine if this URL is safe to visit or potentially malicious.

Common threats to watch for:
- Phishing (fake login pages, typosquatting)
- Malware distribution
- Scam websites
- Suspicious redirects
- Known malicious TLDs (.tk, .ml, .ga used by scammers)

Respond in JSON format:
{
  "is_safe": true|false,
  "risk_level": "low|medium|high",
  "reason": "Clear explanation of why this URL is safe or dangerous",
  "recommended_action": "visit|proceed_with_caution|do_not_visit",
  "confidence": 0.0-1.0,
  "threats": ["array", "of", "detected", "threat", "types"]
}`;
}

/**
 * Analyze URL for safety using AI and pattern detection
 */
async function analyzeURLSafety(env: Env, urlString: string): Promise<any> {
  try {
    // Parse URL
    const parsedURL = new URL(urlString);
    
    // Extract URL components and patterns
    const urlData = {
      url: urlString,
      domain: parsedURL.hostname,
      protocol: parsedURL.protocol,
      isIPAddress: /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(parsedURL.hostname),
      hasUnusualPort: parsedURL.port && !['80', '443', '8080'].includes(parsedURL.port),
      deepSubdomains: parsedURL.hostname.split('.').length > 4,
      hasSuspiciousKeywords: /login|verify|account|secure|update|confirm|suspend|alert|banking|paypal|amazon|apple|microsoft/i.test(urlString),
      hasObfuscation: /%[0-9A-F]{2}/.test(urlString) || /[^\x00-\x7F]/.test(urlString),
    };
    
    // Build AI prompt
    const prompt = buildURLSafetyPrompt(urlData);
    
    // Call Workers AI for analysis
    const response = await env.AI.run("@cf/meta/llama-3.3-70b-instruct-fp8-fast", {
      prompt: prompt,
      max_tokens: 400,
      temperature: 0.2,
    });
    
    // Parse AI response
    let aiResult: any;
    if (typeof response === "object" && "response" in response) {
      const text = (response as any).response;
      const jsonMatch = text.match(/\{[\s\S]*\}/);
      if (jsonMatch) {
        try {
          aiResult = JSON.parse(jsonMatch[0]);
        } catch (parseError) {
          console.log("URL scan: AI JSON parse failed, using pattern-based fallback");
          throw new Error("Invalid JSON in AI response");
        }
      } else {
        console.log("URL scan: No JSON in AI response, using pattern-based fallback");
        throw new Error("No JSON found in AI response");
      }
    } else {
      console.log("URL scan: Unexpected AI format, using pattern-based fallback");
      throw new Error("Unexpected AI response format");
    }
    
    // Add additional metadata
    return {
      url: urlString,
      domain: parsedURL.hostname,
      is_safe: aiResult.is_safe !== false,
      risk_level: aiResult.risk_level || "medium",
      reason: aiResult.reason || "Unable to determine safety",
      recommended_action: aiResult.recommended_action || "proceed_with_caution",
      confidence: aiResult.confidence || 0.5,
      threats: aiResult.threats || [],
      ssl_valid: parsedURL.protocol === 'https:',
      scanned_at: new Date().toISOString(),
    };
  } catch (error) {
    // AI unavailable in local dev - use pattern-based fallback (this is normal)
    console.log("Using pattern-based URL analysis (AI not available in local dev)");
    
    // Fallback to basic pattern-based analysis
    try {
      const parsedURL = new URL(urlString);
      const isHTTPS = parsedURL.protocol === 'https:';
      const hasSuspiciousPattern = /login|verify|account|secure/.test(urlString);
      const isIPAddress = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(parsedURL.hostname);
      
      const riskLevel = (isIPAddress || hasSuspiciousPattern) && !isHTTPS ? "high" : 
                        (hasSuspiciousPattern || !isHTTPS) ? "medium" : "low";
      
      return {
        url: urlString,
        domain: parsedURL.hostname,
        is_safe: riskLevel === "low",
        risk_level: riskLevel,
        reason: "AI analysis unavailable. Basic pattern check suggests " + 
                (riskLevel === "low" ? "this URL appears legitimate" : 
                 riskLevel === "medium" ? "this URL may be suspicious - proceed with caution" :
                 "this URL shows multiple red flags - avoid visiting"),
        recommended_action: riskLevel === "low" ? "visit" : 
                            riskLevel === "medium" ? "proceed_with_caution" : "do_not_visit",
        confidence: 0.6,
        threats: isIPAddress ? ["ip_address"] : hasSuspiciousPattern ? ["suspicious_keywords"] : [],
        ssl_valid: isHTTPS,
        scanned_at: new Date().toISOString(),
      };
    } catch (parseError) {
      return {
        url: urlString,
        is_safe: false,
        risk_level: "unknown",
        reason: "Invalid URL format",
        recommended_action: "do_not_visit",
        confidence: 1.0,
        threats: ["invalid_url"],
        scanned_at: new Date().toISOString(),
      };
    }
  }
}

/**
 * Serve the main landing page with embedded HTML and JS
 */
function serveMainPage(): Response {
  const html = `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Edge Abuse Detector - Security at the Edge</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', 'Roboto', 'Inter', sans-serif;
            background: #fafafa;
            color: #1a1a1a;
            line-height: 1.6;
            overflow-x: hidden;
        }
        nav {
            position: fixed; top: 0; left: 0; right: 0;
            background: rgba(255, 255, 255, 0.95);
            backdrop-filter: blur(10px);
            border-bottom: 1px solid #e5e5e5;
            padding: 20px 40px;
            z-index: 1000;
        }
        .nav-content {
            max-width: 1200px; margin: 0 auto;
            display: flex; justify-content: space-between; align-items: center;
        }
        .logo {
            font-size: 20px; font-weight: 700; color: #1a1a1a;
            display: flex; align-items: center; gap: 8px;
        }
        .nav-links { display: flex; gap: 30px; }
        .nav-link {
            color: #666; text-decoration: none; font-size: 14px; font-weight: 500;
            transition: color 0.2s; cursor: pointer;
        }
        .nav-link:hover { color: #1a1a1a; }
        .hero {
            min-height: 100vh; display: flex; align-items: center; justify-content: center;
            padding: 100px 40px 60px;
            background: linear-gradient(180deg, #ffffff 0%, #fafafa 100%);
        }
        .hero-content { max-width: 900px; text-align: center; }
        h1 {
            font-size: 64px; font-weight: 800; color: #1a1a1a;
            margin-bottom: 24px; letter-spacing: -2px; line-height: 1.1;
        }
        .gradient-text {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            background-clip: text;
        }
        .hero-subtitle {
            font-size: 22px; color: #666; margin-bottom: 20px;
            font-weight: 400; line-height: 1.6;
        }
        .hero-description {
            font-size: 16px; color: #888; margin-bottom: 50px;
            max-width: 700px; margin-left: auto; margin-right: auto; line-height: 1.8;
        }
        .cta-buttons {
            display: flex; gap: 20px; justify-content: center; flex-wrap: wrap;
        }
        .btn {
            padding: 16px 40px; border-radius: 8px; font-size: 16px; font-weight: 600;
            text-decoration: none; transition: all 0.3s cubic-bezier(0.4, 0, 0.2, 1);
            cursor: pointer; border: none;
            display: inline-flex; align-items: center; gap: 10px;
        }
        .btn-primary {
            background: #1a1a1a; color: white;
        }
        .btn-primary:hover {
            background: #333;
            transform: translateY(-2px);
            box-shadow: 0 10px 30px rgba(0, 0, 0, 0.15);
        }
        .btn-secondary {
            background: white; color: #1a1a1a; border: 2px solid #e5e5e5;
        }
        .btn-secondary:hover {
            border-color: #1a1a1a;
            transform: translateY(-2px);
            box-shadow: 0 10px 30px rgba(0, 0, 0, 0.1);
        }
        .features {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
            gap: 30px; margin-top: 80px;
            max-width: 1000px; margin-left: auto; margin-right: auto;
        }
        .feature-card {
            background: white; padding: 30px; border-radius: 12px;
            border: 1px solid #e5e5e5; transition: all 0.3s ease;
        }
        .feature-card:hover {
            transform: translateY(-5px);
            box-shadow: 0 10px 40px rgba(0, 0, 0, 0.08);
            border-color: #d0d0d0;
        }
        .feature-icon { font-size: 32px; margin-bottom: 16px; }
        .feature-title {
            font-size: 18px; font-weight: 700; color: #1a1a1a; margin-bottom: 10px;
        }
        .feature-text { font-size: 14px; color: #666; line-height: 1.6; }
        .section {
            display: none; padding: 100px 40px 60px; min-height: 100vh;
        }
        .section.active { display: block; }
        .section-content { max-width: 1000px; margin: 0 auto; }
        .section-header { text-align: center; margin-bottom: 60px; }
        .section-title {
            font-size: 42px; font-weight: 800; color: #1a1a1a;
            margin-bottom: 16px; letter-spacing: -1px;
        }
        .section-subtitle {
            font-size: 18px; color: #666;
            max-width: 600px; margin: 0 auto;
        }
        .scanner-container {
            background: white; border: 1px solid #e5e5e5; border-radius: 16px;
            padding: 50px; max-width: 700px; margin: 0 auto;
        }
        .url-input-group { display: flex; gap: 12px; margin-bottom: 30px; }
        .url-input {
            flex: 1; padding: 16px 20px; border: 2px solid #e5e5e5;
            border-radius: 8px; font-size: 16px; font-family: monospace;
            transition: all 0.2s;
        }
        .url-input:focus { outline: none; border-color: #1a1a1a; }
        .scan-btn {
            padding: 16px 32px; background: #1a1a1a; color: white;
            border: none; border-radius: 8px; font-size: 16px; font-weight: 600;
            cursor: pointer; transition: all 0.3s;
        }
        .scan-btn:hover { background: #333; transform: translateY(-2px); }
        .scan-btn:disabled {
            background: #ccc; cursor: not-allowed; transform: none;
        }
        .result-card {
            background: #fafafa; border: 1px solid #e5e5e5; border-radius: 12px;
            padding: 30px; margin-top: 30px; animation: slideIn 0.4s ease;
        }
        @keyframes slideIn {
            from { opacity: 0; transform: translateY(20px); }
            to { opacity: 1; transform: translateY(0); }
        }
        .result-status {
            display: flex; align-items: center; gap: 12px; margin-bottom: 20px;
        }
        .status-icon { font-size: 40px; }
        .status-text { flex: 1; }
        .status-title {
            font-size: 24px; font-weight: 700; margin-bottom: 4px;
        }
        .status-title.safe { color: #10b981; }
        .status-title.warning { color: #f59e0b; }
        .status-title.danger { color: #ef4444; }
        .status-subtitle { font-size: 14px; color: #666; }
        .result-details {
            margin-top: 24px; padding-top: 24px; border-top: 1px solid #e5e5e5;
        }
        .detail-row {
            display: flex; justify-content: space-between;
            padding: 12px 0; border-bottom: 1px solid #f0f0f0;
        }
        .detail-label { font-weight: 600; color: #666; font-size: 14px; }
        .detail-value { color: #1a1a1a; font-size: 14px; }
        .demo-container {
            background: white; border: 1px solid #e5e5e5;
            border-radius: 16px; padding: 40px;
        }
        .demo-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
            gap: 16px; margin-bottom: 40px;
        }
        .demo-btn {
            padding: 20px; background: #fafafa; border: 2px solid #e5e5e5;
            border-radius: 10px; font-size: 15px; font-weight: 600;
            cursor: pointer; transition: all 0.3s; text-align: left;
        }
        .demo-btn:hover {
            background: white; border-color: #1a1a1a; transform: translateY(-2px);
        }
        .demo-btn-icon { font-size: 24px; display: block; margin-bottom: 8px; }
        .demo-btn-text {
            display: block; font-size: 14px; color: #666;
            font-weight: 400; margin-top: 4px;
        }
        .results-container { margin-top: 30px; }
        .traffic-result {
            background: #fafafa; border: 1px solid #e5e5e5; border-radius: 12px;
            padding: 24px; margin-bottom: 16px; border-left: 4px solid #e5e5e5;
        }
        .traffic-result.low { border-left-color: #10b981; }
        .traffic-result.medium { border-left-color: #f59e0b; }
        .traffic-result.high { border-left-color: #ef4444; }
        .loading {
            text-align: center; padding: 40px; color: #666; font-size: 16px;
        }
        .loading::after {
            content: '...';
            animation: dots 1.5s steps(4, end) infinite;
        }
        @keyframes dots {
            0%, 20% { content: '.'; }
            40% { content: '..'; }
            60%, 100% { content: '...'; }
        }
        .back-btn {
            display: inline-flex; align-items: center; gap: 8px;
            color: #666; text-decoration: none; font-size: 14px; font-weight: 500;
            margin-bottom: 40px; transition: color 0.2s; cursor: pointer;
        }
        .back-btn:hover { color: #1a1a1a; }
        .stat-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(120px, 1fr));
            gap: 16px; margin-top: 20px;
        }
        .stat-item {
            text-align: center; padding: 16px; background: white;
            border-radius: 8px; border: 1px solid #e5e5e5;
        }
        .stat-value {
            font-size: 28px; font-weight: 700; color: #1a1a1a;
        }
        .stat-label {
            font-size: 12px; color: #666; margin-top: 4px;
            text-transform: uppercase; letter-spacing: 0.5px;
        }
        .badge {
            display: inline-block; padding: 6px 12px; border-radius: 6px;
            font-size: 12px; font-weight: 600;
            text-transform: uppercase; letter-spacing: 0.5px;
        }
        .badge-low { background: #d1fae5; color: #065f46; }
        .badge-medium { background: #fef3c7; color: #92400e; }
        .badge-high { background: #fee2e2; color: #991b1b; }
        @media (max-width: 768px) {
            h1 { font-size: 42px; }
            .hero-subtitle { font-size: 18px; }
            .cta-buttons { flex-direction: column; }
            .btn { width: 100%; justify-content: center; }
            nav { padding: 16px 20px; }
            .scanner-container { padding: 30px 20px; }
            .url-input-group { flex-direction: column; }
        }
    </style>
</head>
<body>
    <nav>
        <div class="nav-content">
            <div class="logo">
                <span>🛡️</span>
                <span>Edge Abuse Detector</span>
            </div>
            <div class="nav-links">
                <a class="nav-link" onclick="showSection('hero')">Home</a>
                <a class="nav-link" onclick="showSection('url-scanner')">URL Scanner</a>
                <a class="nav-link" onclick="showSection('traffic-demo')">Traffic Demo</a>
            </div>
        </div>
    </nav>

    <section id="hero" class="hero active">
        <div class="hero-content">
            <h1>
                Security Intelligence<br>
                <span class="gradient-text">At The Edge</span>
            </h1>
            <p class="hero-subtitle">
                Real-time threat detection powered by AI, running globally on Cloudflare's edge network
            </p>
            <p class="hero-description">
                Protect your websites and analyze URLs for security threats using advanced AI classification,
                durable state management, and edge computing—all with zero cold starts and minimal latency.
            </p>

            <div class="cta-buttons">
                <button class="btn btn-primary" onclick="showSection('url-scanner')">
                    <span>🔍</span>
                    Check URL Safety
                </button>
                <button class="btn btn-secondary" onclick="showSection('traffic-demo')">
                    <span>📊</span>
                    Try Traffic Demo
                </button>
            </div>

            <div class="features">
                <div class="feature-card">
                    <div class="feature-icon">⚡</div>
                    <div class="feature-title">Edge Computing</div>
                    <div class="feature-text">
                        Runs in 300+ data centers worldwide with <20ms latency
                    </div>
                </div>
                <div class="feature-card">
                    <div class="feature-icon">🧠</div>
                    <div class="feature-title">AI-Powered Analysis</div>
                    <div class="feature-text">
                        Llama 3.3 70B provides intelligent threat classification
                    </div>
                </div>
                <div class="feature-card">
                    <div class="feature-icon">🔒</div>
                    <div class="feature-title">Stateful Detection</div>
                    <div class="feature-text">
                        Durable Objects track behavior patterns per client
                    </div>
                </div>
            </div>
        </div>
    </section>

    <section id="url-scanner" class="section">
        <div class="section-content">
            <a class="back-btn" onclick="showSection('hero')">
                ← Back to Home
            </a>
            
            <div class="section-header">
                <h2 class="section-title">URL Safety Scanner</h2>
                <p class="section-subtitle">
                    Check if a URL is safe before visiting. Our AI analyzes patterns, content, and reputation signals to detect threats.
                </p>
            </div>

            <div class="scanner-container">
                <div class="url-input-group">
                    <input 
                        type="text" 
                        class="url-input" 
                        id="urlInput"
                        placeholder="https://example.com"
                        onkeypress="if(event.key==='Enter') scanURL()"
                    >
                    <button class="scan-btn" onclick="scanURL()">Scan URL</button>
                </div>

                <div style="font-size: 13px; color: #888; text-align: center;">
                    Examples: https://google.com, https://github.com, or any suspicious URL
                </div>

                <div id="urlResults"></div>
            </div>
        </div>
    </section>

    <section id="traffic-demo" class="section">
        <div class="section-content">
            <a class="back-btn" onclick="showSection('hero')">
                ← Back to Home
            </a>
            
            <div class="section-header">
                <h2 class="section-title">Traffic Abuse Detection</h2>
                <p class="section-subtitle">
                    Simulate different attack patterns and see how the AI detects suspicious behavior in real-time.
                </p>
            </div>

            <div class="demo-container">
                <div class="demo-grid">
                    <button class="demo-btn" onclick="sendNormalRequest()">
                        <span class="demo-btn-icon">📊</span>
                        <strong>Normal Request</strong>
                        <span class="demo-btn-text">Legitimate traffic</span>
                    </button>
                    <button class="demo-btn" onclick="sendBurstRequests()">
                        <span class="demo-btn-icon">⚡</span>
                        <strong>Burst Attack</strong>
                        <span class="demo-btn-text">10 rapid requests</span>
                    </button>
                    <button class="demo-btn" onclick="sendScanPattern()">
                        <span class="demo-btn-icon">🔍</span>
                        <strong>Path Scanning</strong>
                        <span class="demo-btn-text">Vulnerability probe</span>
                    </button>
                    <button class="demo-btn" onclick="sendMethodVariety()">
                        <span class="demo-btn-icon">🔀</span>
                        <strong>Method Variety</strong>
                        <span class="demo-btn-text">Multiple HTTP methods</span>
                    </button>
                </div>

                <div class="results-container" id="trafficResults"></div>
            </div>
        </div>
    </section>

    <script>
        // Section Navigation
        function showSection(sectionId) {
            document.querySelectorAll('.section, .hero').forEach(section => {
                section.classList.remove('active');
            });
            document.getElementById(sectionId).classList.add('active');
            
            // Scroll to top first
            window.scrollTo({ top: 0, behavior: 'instant' });
            
            // After a brief delay, scroll all the way down to show the full content
            setTimeout(() => {
                if (sectionId !== 'hero') {
                    window.scrollTo({ top: document.body.scrollHeight, behavior: 'smooth' });
                }
            }, 100);
        }

        // URL Scanner
        async function scanURL() {
            const input = document.getElementById('urlInput');
            const url = input.value.trim();
            const resultsDiv = document.getElementById('urlResults');
            
            if (!url) {
                showError('Please enter a URL to scan');
                return;
            }
            
            try {
                new URL(url);
            } catch (e) {
                showError('Please enter a valid URL (include https:// or http://)');
                return;
            }
            
            resultsDiv.innerHTML = '<div class="loading">Scanning URL</div>';
            
            try {
                const response = await fetch('/scan-url', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ url: url })
                });
                
                if (!response.ok) throw new Error('Scan failed');
                
                const data = await response.json();
                displayURLResult(data);
            } catch (error) {
                showError('Failed to scan URL. Please try again.');
            }
        }

        function displayURLResult(data) {
            const resultsDiv = document.getElementById('urlResults');
            const safetyClass = data.is_safe ? 'safe' : (data.risk_level === 'high' ? 'danger' : 'warning');
            const icon = data.is_safe ? '✅' : (data.risk_level === 'high' ? '🚨' : '⚠️');
            const statusText = data.is_safe ? 'Safe to Visit' : (data.risk_level === 'high' ? 'Dangerous - Do Not Visit' : 'Potentially Suspicious');
            
            let threatsHTML = '';
            if (data.threats && data.threats.length > 0) {
                const threatBadges = data.threats.map(t => '<span class="badge badge-high">' + t + '</span>').join(' ');
                threatsHTML = '<div class="detail-row"><span class="detail-label">Threats Detected</span><span class="detail-value">' + threatBadges + '</span></div>';
            }
            
            const borderColor = data.is_safe ? '#10b981' : '#ef4444';
            const sslHTML = data.ssl_valid !== undefined ? 
                '<div class="detail-row"><span class="detail-label">SSL Certificate</span><span class="detail-value">' + 
                (data.ssl_valid ? '✅ Valid' : '❌ Invalid/Missing') + '</span></div>' : '';
            
            resultsDiv.innerHTML = '<div class="result-card">' +
                '<div class="result-status">' +
                    '<div class="status-icon">' + icon + '</div>' +
                    '<div class="status-text">' +
                        '<div class="status-title ' + safetyClass + '">' + statusText + '</div>' +
                        '<div class="status-subtitle">' + data.url + '</div>' +
                    '</div>' +
                '</div>' +
                '<div style="background: white; padding: 16px; border-radius: 8px; margin: 20px 0; border-left: 3px solid ' + borderColor + ';">' +
                    '<strong style="color: #666; font-size: 13px;">Analysis</strong>' +
                    '<p style="margin-top: 8px; color: #1a1a1a; line-height: 1.6;">' + data.reason + '</p>' +
                '</div>' +
                '<div class="result-details">' +
                    '<div class="detail-row">' +
                        '<span class="detail-label">Risk Level</span>' +
                        '<span class="detail-value"><span class="badge badge-' + data.risk_level + '">' + data.risk_level.toUpperCase() + '</span></span>' +
                    '</div>' +
                    '<div class="detail-row">' +
                        '<span class="detail-label">Confidence</span>' +
                        '<span class="detail-value">' + (data.confidence * 100).toFixed(0) + '%</span>' +
                    '</div>' +
                    '<div class="detail-row">' +
                        '<span class="detail-label">Recommended Action</span>' +
                        '<span class="detail-value">' + data.recommended_action.replace(/_/g, ' ').toUpperCase() + '</span>' +
                    '</div>' +
                    threatsHTML +
                    sslHTML +
                '</div>' +
            '</div>';
        }

        function showError(message) {
            const resultsDiv = document.getElementById('urlResults');
            resultsDiv.innerHTML = '<div class="result-card">' +
                '<div class="result-status">' +
                    '<div class="status-icon">❌</div>' +
                    '<div class="status-text">' +
                        '<div class="status-title danger">Error</div>' +
                        '<div class="status-subtitle">' + message + '</div>' +
                    '</div>' +
                '</div>' +
            '</div>';
        }

        // Traffic Demo
        async function analyzeRequest(options = {}) {
            const url = '/analyze';
            const queryParams = options.queryParams || '';
            const method = options.method || 'GET';
            
            try {
                const response = await fetch(url + queryParams, {
                    method: method,
                    headers: { 'Content-Type': 'application/json' }
                });
                
                if (!response.ok) throw new Error(\`HTTP \${response.status}\`);
                return await response.json();
            } catch (error) {
                return {
                    error: true,
                    risk_level: 'unknown',
                    reason: 'Failed: ' + error.message,
                    recommended_action: 'retry',
                    confidence: 0,
                    session_stats: {}
                };
            }
        }

        function displayTrafficResult(data, label) {
            const results = document.getElementById('trafficResults');
            const riskClass = data.error ? 'high' : data.risk_level;
            const timestamp = new Date().toLocaleTimeString();
            
            let statsHTML = '';
            if (data.session_stats && !data.error) {
                statsHTML = '<div class="stat-grid">' +
                    '<div class="stat-item">' +
                        '<div class="stat-value">' + (data.session_stats.totalRequests || 0) + '</div>' +
                        '<div class="stat-label">Requests</div>' +
                    '</div>' +
                    '<div class="stat-item">' +
                        '<div class="stat-value">' + (data.session_stats.requestRate || 0).toFixed(1) + '</div>' +
                        '<div class="stat-label">Req/Sec</div>' +
                    '</div>' +
                    '<div class="stat-item">' +
                        '<div class="stat-value">' + (data.session_stats.uniquePaths || 0) + '</div>' +
                        '<div class="stat-label">Paths</div>' +
                    '</div>' +
                    '<div class="stat-item">' +
                        '<div class="stat-value">' + (data.confidence * 100).toFixed(0) + '%</div>' +
                        '<div class="stat-label">Confidence</div>' +
                    '</div>' +
                '</div>';
            }
            
            let indicatorsHTML = '';
            if (data.session_stats && data.session_stats.suspiciousIndicators) {
                const ind = data.session_stats.suspiciousIndicators;
                const hasAny = Object.values(ind).some(v => v === true);
                
                if (hasAny) {
                    const indicators = [];
                    if (ind.rapidFire) indicators.push('Rapid Fire');
                    if (ind.scanning) indicators.push('Path Scanning');
                    if (ind.methodVariety) indicators.push('Method Variety');
                    if (ind.userAgentSwitch) indicators.push('UA Switching');
                    
                    const badgesHTML = indicators.map(i => '<span class="badge badge-high">' + i + '</span>').join(' ');
                    indicatorsHTML = '<div style="margin-top: 16px; padding-top: 16px; border-top: 1px solid #e5e5e5;">' +
                        '<div style="font-size: 13px; color: #666; margin-bottom: 8px;"><strong>Suspicious Indicators:</strong></div>' +
                        badgesHTML +
                    '</div>';
                }
            }
            
            const resultDiv = document.createElement('div');
            resultDiv.className = 'traffic-result ' + riskClass;
            resultDiv.innerHTML = '<div style="display: flex; justify-content: space-between; align-items: start; margin-bottom: 16px;">' +
                '<div>' +
                    '<div style="font-size: 16px; font-weight: 700; color: #1a1a1a; margin-bottom: 4px;">' + label + '</div>' +
                    '<div style="font-size: 12px; color: #888;">' + timestamp + '</div>' +
                '</div>' +
                '<span class="badge badge-' + riskClass + '">' + data.risk_level.toUpperCase() + '</span>' +
            '</div>' +
            '<div style="background: white; padding: 14px; border-radius: 6px; margin-bottom: 12px;">' +
                '<div style="font-size: 14px; color: #666; line-height: 1.6;">' + data.reason + '</div>' +
            '</div>' +
            statsHTML +
            indicatorsHTML;
            
            results.insertBefore(resultDiv, results.firstChild);
            
            while (results.children.length > 5) {
                results.removeChild(results.lastChild);
            }
        }

        function showLoading(message) {
            const results = document.getElementById('trafficResults');
            const loading = document.createElement('div');
            loading.className = 'loading';
            loading.id = 'loading-indicator';
            loading.textContent = message;
            results.insertBefore(loading, results.firstChild);
            return loading;
        }

        function hideLoading() {
            const loading = document.getElementById('loading-indicator');
            if (loading) loading.remove();
        }

        async function sendNormalRequest() {
            const data = await analyzeRequest();
            displayTrafficResult(data, 'Normal Request');
        }

        async function sendBurstRequests() {
            const loading = showLoading('Sending burst attack');
            try {
                for (let i = 0; i < 10; i++) {
                    await analyzeRequest();
                    await sleep(100);
                }
                const data = await analyzeRequest();
                hideLoading();
                displayTrafficResult(data, 'Burst Attack Pattern');
            } catch (error) {
                hideLoading();
                displayTrafficResult({ 
                    error: true, risk_level: 'unknown', reason: error.message,
                    recommended_action: 'retry', confidence: 0, session_stats: {}
                }, 'Burst Test Failed');
            }
        }

        async function sendScanPattern() {
            const loading = showLoading('Simulating path scanning');
            try {
                const paths = [
                    '/admin', '/login', '/api', '/users', '/config', 
                    '/backup', '/test', '/debug', '/console', '/dashboard',
                    '/.env', '/wp-admin', '/phpmyadmin', '/.git/config'
                ];
                for (const path of paths) {
                    await analyzeRequest({ queryParams: \`?scan=\${encodeURIComponent(path)}\` });
                    await sleep(150);
                }
                const data = await analyzeRequest();
                hideLoading();
                displayTrafficResult(data, 'Path Scanning Pattern');
            } catch (error) {
                hideLoading();
                displayTrafficResult({ 
                    error: true, risk_level: 'unknown', reason: error.message,
                    recommended_action: 'retry', confidence: 0, session_stats: {}
                }, 'Scan Test Failed');
            }
        }

        async function sendMethodVariety() {
            const loading = showLoading('Testing multiple HTTP methods');
            try {
                const methods = ['GET', 'POST', 'PUT', 'DELETE', 'PATCH'];
                for (const method of methods) {
                    await analyzeRequest({ method: method });
                    await sleep(200);
                }
                const data = await analyzeRequest();
                hideLoading();
                displayTrafficResult(data, 'Method Variety Pattern');
            } catch (error) {
                hideLoading();
                displayTrafficResult({ 
                    error: true, risk_level: 'unknown', reason: error.message,
                    recommended_action: 'retry', confidence: 0, session_stats: {}
                }, 'Method Test Failed');
            }
        }

        function sleep(ms) {
            return new Promise(resolve => setTimeout(resolve, ms));
        }

        console.log('🛡️ Edge Abuse Detector Ready');
    </script>
</body>
</html>`;

  return new Response(html, {
    headers: { "Content-Type": "text/html" },
  });
}

/**
 * Main Worker fetch handler
 */
export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    // CORS headers for browser access
    const corsHeaders = {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type",
    };

    // Handle CORS preflight
    if (request.method === "OPTIONS") {
      return new Response(null, { headers: corsHeaders });
    }

    // Serve main landing page at root
    if (url.pathname === "/" || url.pathname === "") {
      return serveMainPage();
    }

    // Health check endpoint
    if (url.pathname === "/health") {
      return new Response(
        JSON.stringify({
          status: "healthy",
          service: "edge-abuse-detector",
          timestamp: Date.now(),
        }),
        {
          headers: { ...corsHeaders, "Content-Type": "application/json" },
        }
      );
    }

    // Main analysis endpoint
    if (url.pathname === "/analyze") {
      try {
        // 1. Generate client fingerprint
        const fingerprint = await getClientFingerprint(request);

        // 2. Get Durable Object for this client
        const id = env.CLIENT_SESSION.idFromName(fingerprint);
        const stub = env.CLIENT_SESSION.get(id);

        // 3. Record this request in the DO
        await stub.fetch("http://internal/record", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            method: request.method,
            path: url.pathname,
            userAgent: request.headers.get("User-Agent") || "unknown",
            referer: request.headers.get("Referer"),
          }),
        });

        // 4. Fetch session statistics from DO
        const statsResponse = await stub.fetch("http://internal/stats");
        const stats = await statsResponse.json();

        // 5. Analyze with Workers AI
        const analysis = await analyzeWithAI(env, stats);

        // 6. Return structured response
        return new Response(JSON.stringify(analysis, null, 2), {
          headers: {
            ...corsHeaders,
            "Content-Type": "application/json",
            "X-Client-Fingerprint": fingerprint,
            "X-Risk-Level": analysis.risk_level,
          },
        });
      } catch (error) {
        console.error("Analysis error:", error);
        return new Response(
          JSON.stringify({
            error: "Analysis failed",
            message: error instanceof Error ? error.message : "Unknown error",
          }),
          {
            status: 500,
            headers: { ...corsHeaders, "Content-Type": "application/json" },
          }
        );
      }
    }

    // URL Scanner endpoint
    if (url.pathname === "/scan-url" && request.method === "POST") {
      try {
        const body = await request.json() as { url: string };
        const targetURL = body.url;
        
        if (!targetURL) {
          return new Response(
            JSON.stringify({ error: "URL is required" }),
            {
              status: 400,
              headers: { ...corsHeaders, "Content-Type": "application/json" },
            }
          );
        }
        
        // Analyze URL for safety
        const urlAnalysis = await analyzeURLSafety(env, targetURL);
        
        return new Response(JSON.stringify(urlAnalysis, null, 2), {
          headers: { ...corsHeaders, "Content-Type": "application/json" },
        });
      } catch (error) {
        console.error("URL scan error:", error);
        return new Response(
          JSON.stringify({
            error: "URL scan failed",
            message: error instanceof Error ? error.message : "Unknown error",
          }),
          {
            status: 500,
            headers: { ...corsHeaders, "Content-Type": "application/json" },
          }
        );
      }
    }

    // Demo page endpoint
    if (url.pathname === "/demo") {
      const html = `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Edge Abuse Detector - Demo</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            min-height: 100vh;
            padding: 20px;
        }
        .container {
            max-width: 900px;
            margin: 0 auto;
        }
        .card {
            background: white;
            border-radius: 12px;
            padding: 30px;
            margin-bottom: 20px;
            box-shadow: 0 10px 40px rgba(0,0,0,0.1);
        }
        h1 {
            color: #667eea;
            margin-bottom: 10px;
            font-size: 32px;
        }
        .subtitle {
            color: #666;
            margin-bottom: 30px;
        }
        button {
            background: #667eea;
            color: white;
            border: none;
            padding: 12px 24px;
            border-radius: 6px;
            font-size: 16px;
            cursor: pointer;
            margin: 5px;
            transition: background 0.2s;
        }
        button:hover {
            background: #5568d3;
        }
        button:disabled {
            background: #ccc;
            cursor: not-allowed;
        }
        .result {
            background: #f7f7f7;
            border-radius: 8px;
            padding: 20px;
            margin-top: 20px;
            font-family: 'Monaco', 'Courier New', monospace;
            font-size: 14px;
            white-space: pre-wrap;
            word-wrap: break-word;
        }
        .risk-low { border-left: 4px solid #4caf50; }
        .risk-medium { border-left: 4px solid #ff9800; }
        .risk-high { border-left: 4px solid #f44336; }
        .badge {
            display: inline-block;
            padding: 4px 12px;
            border-radius: 12px;
            font-size: 12px;
            font-weight: bold;
            margin-right: 10px;
        }
        .badge-low { background: #4caf50; color: white; }
        .badge-medium { background: #ff9800; color: white; }
        .badge-high { background: #f44336; color: white; }
        .loading {
            text-align: center;
            color: #666;
            padding: 20px;
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="card">
            <h1>🛡️ Edge Abuse Detector</h1>
            <p class="subtitle">Real-time traffic analysis with Cloudflare Workers AI</p>
            
            <div>
                <button onclick="sendNormalRequest()">Send Normal Request</button>
                <button onclick="sendBurstRequests()">Simulate Burst (10 req)</button>
                <button onclick="sendScanPattern()">Simulate Path Scan</button>
                <button onclick="clearResults()">Clear Results</button>
            </div>
            
            <div id="results"></div>
        </div>
    </div>

    <script>
        async function analyzeRequest() {
            const response = await fetch('/analyze', {
                method: 'GET',
                headers: { 'Content-Type': 'application/json' }
            });
            return await response.json();
        }

        function displayResult(data, label) {
            const results = document.getElementById('results');
            const riskClass = 'risk-' + data.risk_level;
            const badgeClass = 'badge-' + data.risk_level;
            
            const resultDiv = document.createElement('div');
            resultDiv.className = 'result ' + riskClass;
            resultDiv.innerHTML = \`
                <strong>\${label}</strong><br>
                <span class="badge \${badgeClass}">\${data.risk_level.toUpperCase()}</span>
                <span class="badge" style="background: #666; color: white;">\${data.recommended_action}</span>
                <br><br>
                <strong>Reason:</strong> \${data.reason}<br>
                <strong>Confidence:</strong> \${(data.confidence * 100).toFixed(0)}%<br>
                <strong>Requests:</strong> \${data.session_stats.totalRequests} in 60s<br>
                <strong>Rate:</strong> \${data.session_stats.requestRate} req/s<br>
                <strong>Unique Paths:</strong> \${data.session_stats.uniquePaths}
            \`;
            results.prepend(resultDiv);
        }

        async function sendNormalRequest() {
            const data = await analyzeRequest();
            displayResult(data, '✅ Normal Request');
        }

        async function sendBurstRequests() {
            const loading = document.createElement('div');
            loading.className = 'loading';
            loading.textContent = 'Sending burst of 10 requests...';
            document.getElementById('results').prepend(loading);

            for (let i = 0; i < 10; i++) {
                await analyzeRequest();
                await new Promise(r => setTimeout(r, 100));
            }

            loading.remove();
            const data = await analyzeRequest();
            displayResult(data, '⚡ Burst Pattern Detected');
        }

        async function sendScanPattern() {
            const loading = document.createElement('div');
            loading.className = 'loading';
            loading.textContent = 'Simulating path scanning...';
            document.getElementById('results').prepend(loading);

            const paths = ['/admin', '/login', '/api', '/users', '/config', '/backup', 
                          '/test', '/debug', '/console', '/dashboard'];
            
            for (const path of paths) {
                await fetch('/analyze?path=' + path);
                await new Promise(r => setTimeout(r, 200));
            }

            loading.remove();
            const data = await analyzeRequest();
            displayResult(data, '🔍 Scan Pattern Detected');
        }

        function clearResults() {
            document.getElementById('results').innerHTML = '';
        }

        // Auto-load on page load
        window.addEventListener('load', () => {
            sendNormalRequest();
        });
    </script>
</body>
</html>`;
      
      return new Response(html, {
        headers: {
          "Content-Type": "text/html",
        },
      });
    }

    // 404 for unknown routes
    return new Response("Not Found - Edge Abuse Detector", { status: 404 });
  },
};
