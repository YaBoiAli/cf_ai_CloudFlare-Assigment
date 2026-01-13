/**
 * ClientSession Durable Object
 * 
 * Purpose: Track request activity per client fingerprint over a rolling 60-second window.
 * 
 * Why Durable Objects?
 * - Strongly consistent state: All requests from the same client hit the same DO instance
 * - Edge-local storage: State lives close to the user for low latency
 * - Automatic persistence: State survives Worker restarts
 * - Perfect for per-client rate limiting and behavior tracking
 * 
 * State Structure:
 * - requests: Array of { timestamp, method, path, headers } in last 60 seconds
 * - firstSeen: When this client was first observed
 * - lastSeen: Most recent request timestamp
 */

export interface RequestRecord {
  timestamp: number;
  method: string;
  path: string;
  userAgent: string;
  referer?: string;
}

export interface SessionState {
  requests: RequestRecord[];
  firstSeen: number;
  lastSeen: number;
}

export class ClientSession {
  private state: DurableObjectState;
  private requests: RequestRecord[] = [];
  private firstSeen: number = Date.now();
  private lastSeen: number = Date.now();

  constructor(state: DurableObjectState) {
    this.state = state;
    // Block concurrent requests to avoid race conditions
    this.state.blockConcurrencyWhile(async () => {
      const stored = await this.state.storage.get<SessionState>("session");
      if (stored) {
        this.requests = stored.requests || [];
        this.firstSeen = stored.firstSeen || Date.now();
        this.lastSeen = stored.lastSeen || Date.now();
        
        // Clean up old requests on load
        this.cleanOldRequests();
      }
    });
  }

  /**
   * Remove requests older than 60 seconds
   * This keeps our state small and relevant for real-time analysis
   */
  private cleanOldRequests(): void {
    const cutoff = Date.now() - 60000; // 60 seconds
    this.requests = this.requests.filter(req => req.timestamp > cutoff);
  }

  /**
   * Persist current state to Durable Object storage
   */
  private async saveState(): Promise<void> {
    const state: SessionState = {
      requests: this.requests,
      firstSeen: this.firstSeen,
      lastSeen: this.lastSeen,
    };
    await this.state.storage.put("session", state);
  }

  /**
   * Handle incoming HTTP requests to this Durable Object
   * Records the request and returns current session statistics
   */
  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);

    // Record this request
    if (url.pathname === "/record") {
      const body = await request.json<{
        method: string;
        path: string;
        userAgent: string;
        referer?: string;
      }>();

      // Clean old requests before adding new one
      this.cleanOldRequests();

      // Add new request record
      const record: RequestRecord = {
        timestamp: Date.now(),
        method: body.method,
        path: body.path,
        userAgent: body.userAgent,
        referer: body.referer,
      };

      this.requests.push(record);
      this.lastSeen = record.timestamp;

      // Save to persistent storage
      await this.saveState();

      return new Response(
        JSON.stringify({
          recorded: true,
          sessionAge: this.lastSeen - this.firstSeen,
          requestCount: this.requests.length,
        }),
        {
          headers: { "Content-Type": "application/json" },
        }
      );
    }

    // Get session statistics for AI analysis
    if (url.pathname === "/stats") {
      this.cleanOldRequests();

      // Analyze request patterns
      const methods = this.requests.map(r => r.method);
      const paths = this.requests.map(r => r.path);
      const uniquePaths = new Set(paths);
      const userAgents = new Set(this.requests.map(r => r.userAgent));

      // Calculate request velocity (requests per second)
      const timeSpan = this.requests.length > 0
        ? (this.lastSeen - this.requests[0].timestamp) / 1000
        : 0;
      const requestRate = timeSpan > 0 ? this.requests.length / timeSpan : 0;

      // Detect suspicious patterns
      const hasRapidFire = requestRate > 5; // > 5 req/sec
      const hasScanningPattern = uniquePaths.size > 10; // accessing many paths
      const hasMethodVariety = new Set(methods).size > 2; // using many HTTP methods
      const hasUserAgentSwitch = userAgents.size > 1; // changing user agents

      const stats = {
        totalRequests: this.requests.length,
        timeWindow: "60 seconds",
        requestRate: Math.round(requestRate * 100) / 100,
        uniquePaths: uniquePaths.size,
        methods: Array.from(new Set(methods)),
        userAgents: Array.from(userAgents),
        sessionAge: Math.round((this.lastSeen - this.firstSeen) / 1000),
        recentPaths: paths.slice(-10), // Last 10 paths
        suspiciousIndicators: {
          rapidFire: hasRapidFire,
          scanning: hasScanningPattern,
          methodVariety: hasMethodVariety,
          userAgentSwitch: hasUserAgentSwitch,
        },
      };

      return new Response(JSON.stringify(stats), {
        headers: { "Content-Type": "application/json" },
      });
    }

    return new Response("Not Found", { status: 404 });
  }
}
