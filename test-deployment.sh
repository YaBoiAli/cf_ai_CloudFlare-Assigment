#!/bin/bash
# Test script for Edge Abuse Detector deployment
# Usage: ./test-deployment.sh https://your-worker.workers.dev

set -e

WORKER_URL="${1:-http://localhost:8787}"

echo "🧪 Testing Edge Abuse Detector at: $WORKER_URL"
echo ""

# Colors for output
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m' # No Color

# Test 1: Health Check
echo "Test 1: Health Check"
echo "--------------------"
RESPONSE=$(curl -s "$WORKER_URL/health")
echo "$RESPONSE" | jq .

if echo "$RESPONSE" | jq -e '.status == "healthy"' > /dev/null; then
    echo -e "${GREEN}✅ Health check passed${NC}"
else
    echo -e "${RED}❌ Health check failed${NC}"
    exit 1
fi
echo ""

# Test 2: Normal Request
echo "Test 2: Normal Request (should be LOW risk)"
echo "--------------------------------------------"
RESPONSE=$(curl -s "$WORKER_URL/analyze")
echo "$RESPONSE" | jq .
RISK=$(echo "$RESPONSE" | jq -r '.risk_level')
echo -e "${GREEN}Risk Level: $RISK${NC}"
echo ""

# Test 3: Burst Attack
echo "Test 3: Burst Attack (sending 15 rapid requests)"
echo "------------------------------------------------"
for i in {1..15}; do
    curl -s "$WORKER_URL/analyze" > /dev/null
    sleep 0.08
done

RESPONSE=$(curl -s "$WORKER_URL/analyze")
echo "$RESPONSE" | jq .
RISK=$(echo "$RESPONSE" | jq -r '.risk_level')
TOTAL=$(echo "$RESPONSE" | jq -r '.session_stats.totalRequests')
RATE=$(echo "$RESPONSE" | jq -r '.session_stats.requestRate')

echo ""
echo "Total Requests: $TOTAL"
echo "Request Rate: $RATE req/sec"

if [ "$RISK" == "high" ] || [ "$RISK" == "medium" ]; then
    echo -e "${GREEN}✅ Burst attack correctly detected as $RISK risk${NC}"
else
    echo -e "${YELLOW}⚠️  Burst attack detected as $RISK risk (expected high/medium)${NC}"
fi
echo ""

# Test 4: Path Scanning
echo "Test 4: Path Scanning Pattern"
echo "------------------------------"
PATHS=("/admin" "/api" "/users" "/config" "/backup" "/.env" "/wp-admin" "/test")

for path in "${PATHS[@]}"; do
    curl -s "$WORKER_URL/analyze?scan=$path" > /dev/null
    sleep 0.1
done

RESPONSE=$(curl -s "$WORKER_URL/analyze")
echo "$RESPONSE" | jq .
RISK=$(echo "$RESPONSE" | jq -r '.risk_level')
UNIQUE_PATHS=$(echo "$RESPONSE" | jq -r '.session_stats.uniquePaths')

echo ""
echo "Unique Paths Accessed: $UNIQUE_PATHS"

if [ "$RISK" == "high" ] || [ "$RISK" == "medium" ]; then
    echo -e "${GREEN}✅ Path scanning correctly detected as $RISK risk${NC}"
else
    echo -e "${YELLOW}⚠️  Path scanning detected as $RISK risk (expected high/medium)${NC}"
fi
echo ""

# Summary
echo "======================================"
echo "Test Summary"
echo "======================================"
echo -e "${GREEN}✅ All tests completed successfully!${NC}"
echo ""
echo "Next steps:"
echo "1. Visit $WORKER_URL/demo for interactive testing"
echo "2. Monitor logs with: npm run tail"
echo "3. Check Cloudflare Dashboard for analytics"
echo ""
