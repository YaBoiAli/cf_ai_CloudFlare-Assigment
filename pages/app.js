/**
 * Edge Abuse Detector - Main Application
 * Handles URL scanning and traffic analysis demos
 */

// Section Navigation
function showSection(sectionId) {
    document.querySelectorAll('.section, .hero').forEach(section => {
        section.classList.remove('active');
    });
    document.getElementById(sectionId).classList.add('active');
    
    // Scroll to top
    window.scrollTo({ top: 0, behavior: 'smooth' });
}

// ============= URL SCANNER =============

async function scanURL() {
    const input = document.getElementById('urlInput');
    const url = input.value.trim();
    const resultsDiv = document.getElementById('urlResults');
    
    // Validation
    if (!url) {
        showError('Please enter a URL to scan');
        return;
    }
    
    // Basic URL validation
    try {
        new URL(url);
    } catch (e) {
        showError('Please enter a valid URL (include https:// or http://)');
        return;
    }
    
    // Show loading
    resultsDiv.innerHTML = '<div class="loading">Scanning URL</div>';
    
    try {
        const response = await fetch('/scan-url', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ url: url })
        });
        
        if (!response.ok) {
            throw new Error('Scan failed');
        }
        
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
        threatsHTML = `
            <div class="detail-row">
                <span class="detail-label">Threats Detected</span>
                <span class="detail-value">${data.threats.map(t => `<span class="badge badge-high">${t}</span>`).join(' ')}</span>
            </div>
        `;
    }
    
    resultsDiv.innerHTML = `
        <div class="result-card">
            <div class="result-status">
                <div class="status-icon">${icon}</div>
                <div class="status-text">
                    <div class="status-title ${safetyClass}">${statusText}</div>
                    <div class="status-subtitle">${data.url}</div>
                </div>
            </div>
            
            <div style="background: white; padding: 16px; border-radius: 8px; margin: 20px 0; border-left: 3px solid ${data.is_safe ? '#10b981' : '#ef4444'};">
                <strong style="color: #666; font-size: 13px;">Analysis</strong>
                <p style="margin-top: 8px; color: #1a1a1a; line-height: 1.6;">${data.reason}</p>
            </div>
            
            <div class="result-details">
                <div class="detail-row">
                    <span class="detail-label">Risk Level</span>
                    <span class="detail-value"><span class="badge badge-${data.risk_level}">${data.risk_level.toUpperCase()}</span></span>
                </div>
                <div class="detail-row">
                    <span class="detail-label">Confidence</span>
                    <span class="detail-value">${(data.confidence * 100).toFixed(0)}%</span>
                </div>
                <div class="detail-row">
                    <span class="detail-label">Recommended Action</span>
                    <span class="detail-value">${data.recommended_action.replace(/_/g, ' ').toUpperCase()}</span>
                </div>
                ${threatsHTML}
                ${data.domain_age ? `
                <div class="detail-row">
                    <span class="detail-label">Domain Age</span>
                    <span class="detail-value">${data.domain_age}</span>
                </div>
                ` : ''}
                ${data.ssl_valid !== undefined ? `
                <div class="detail-row">
                    <span class="detail-label">SSL Certificate</span>
                    <span class="detail-value">${data.ssl_valid ? '✅ Valid' : '❌ Invalid/Missing'}</span>
                </div>
                ` : ''}
            </div>
        </div>
    `;
}

function showError(message) {
    const resultsDiv = document.getElementById('urlResults');
    resultsDiv.innerHTML = `
        <div class="result-card">
            <div class="result-status">
                <div class="status-icon">❌</div>
                <div class="status-text">
                    <div class="status-title danger">Error</div>
                    <div class="status-subtitle">${message}</div>
                </div>
            </div>
        </div>
    `;
}

// ============= TRAFFIC DEMO =============

async function analyzeRequest(options = {}) {
    const url = '/analyze';
    const queryParams = options.queryParams || '';
    const method = options.method || 'GET';
    
    try {
        const response = await fetch(url + queryParams, {
            method: method,
            headers: { 'Content-Type': 'application/json' }
        });
        
        if (!response.ok) {
            throw new Error(`HTTP ${response.status}`);
        }
        
        return await response.json();
    } catch (error) {
        return {
            error: true,
            risk_level: 'unknown',
            reason: `Failed: ${error.message}`,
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
        statsHTML = `
            <div class="stat-grid">
                <div class="stat-item">
                    <div class="stat-value">${data.session_stats.totalRequests || 0}</div>
                    <div class="stat-label">Requests</div>
                </div>
                <div class="stat-item">
                    <div class="stat-value">${(data.session_stats.requestRate || 0).toFixed(1)}</div>
                    <div class="stat-label">Req/Sec</div>
                </div>
                <div class="stat-item">
                    <div class="stat-value">${data.session_stats.uniquePaths || 0}</div>
                    <div class="stat-label">Paths</div>
                </div>
                <div class="stat-item">
                    <div class="stat-value">${(data.confidence * 100).toFixed(0)}%</div>
                    <div class="stat-label">Confidence</div>
                </div>
            </div>
        `;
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
            
            indicatorsHTML = `
                <div style="margin-top: 16px; padding-top: 16px; border-top: 1px solid #e5e5e5;">
                    <div style="font-size: 13px; color: #666; margin-bottom: 8px;"><strong>Suspicious Indicators:</strong></div>
                    ${indicators.map(i => `<span class="badge badge-high">${i}</span>`).join(' ')}
                </div>
            `;
        }
    }
    
    const resultDiv = document.createElement('div');
    resultDiv.className = `traffic-result ${riskClass}`;
    resultDiv.innerHTML = `
        <div style="display: flex; justify-content: space-between; align-items: start; margin-bottom: 16px;">
            <div>
                <div style="font-size: 16px; font-weight: 700; color: #1a1a1a; margin-bottom: 4px;">${label}</div>
                <div style="font-size: 12px; color: #888;">${timestamp}</div>
            </div>
            <span class="badge badge-${riskClass}">${data.risk_level.toUpperCase()}</span>
        </div>
        
        <div style="background: white; padding: 14px; border-radius: 6px; margin-bottom: 12px;">
            <div style="font-size: 14px; color: #666; line-height: 1.6;">${data.reason}</div>
        </div>
        
        ${statsHTML}
        ${indicatorsHTML}
    `;
    
    results.insertBefore(resultDiv, results.firstChild);
    
    // Keep only last 5 results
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
            error: true, 
            risk_level: 'unknown', 
            reason: error.message,
            recommended_action: 'retry',
            confidence: 0,
            session_stats: {}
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
            await analyzeRequest({ queryParams: `?scan=${encodeURIComponent(path)}` });
            await sleep(150);
        }
        
        const data = await analyzeRequest();
        hideLoading();
        displayTrafficResult(data, 'Path Scanning Pattern');
    } catch (error) {
        hideLoading();
        displayTrafficResult({ 
            error: true, 
            risk_level: 'unknown', 
            reason: error.message,
            recommended_action: 'retry',
            confidence: 0,
            session_stats: {}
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
            error: true, 
            risk_level: 'unknown', 
            reason: error.message,
            recommended_action: 'retry',
            confidence: 0,
            session_stats: {}
        }, 'Method Test Failed');
    }
}

function sleep(ms) {
    return new Promise(resolve => setTimeout(resolve, ms));
}

// Initialize
console.log('🛡️ Edge Abuse Detector Ready');

