/* Shipcheck + Sentinel Web Application Frontend */

const API_BASE = '/api';

// State
let currentProjectId = null;
let currentScanId = null;
let currentScanProjectId = null;
let scanInterval = null;
let runtimeRefreshInterval = null;
let currentSection = 'dashboard';

// Backend Connection State
let isBackendOnline = false;
let backendHealthInterval = null;
let offlineInitialized = false;
let lastFindingsCache = [];

const DEMO_STATE = {
    project: {
        id: 'demo-vulnerable-fastapi',
        name: 'Demo Vulnerable FastAPI',
        created_at: new Date(Date.now() - 3600 * 1000).toISOString(),
        last_scan_at: new Date(Date.now() - 300 * 1000).toISOString(),
        security_score: 62,
        privacy_score: 74,
        production_readiness_score: 68,
        reliability_score: 79,
        project_context: {
            languages: ['Python', 'HTML'],
            frameworks: ['FastAPI'],
            databases: ['SQLite'],
            deployment: ['Docker']
        }
    },
    scan: {
        id: 'demo-scan-001',
        project_id: 'demo-vulnerable-fastapi',
        status: 'completed',
        created_at: new Date(Date.now() - 300 * 1000).toISOString(),
        completed_at: new Date(Date.now() - 285 * 1000).toISOString(),
        summary: {
            by_severity: { critical: 2, high: 2, medium: 2, low: 1, info: 1 }
        }
    },
    sentinelEnabled: false,
    findings: [
        {
            id: 'demo-f-1',
            category: 'security',
            severity: 'critical',
            status: 'open',
            title: 'SQL Injection via f-string query interpolation',
            file_path: 'app.py',
            line_number: 42,
            description: 'User-controlled `username` parameter is interpolated directly into a raw SQLite query.',
            evidence: 'cursor.execute(f"SELECT * FROM users WHERE username = \'{username}\'")',
            recommendation: 'Use parameterized SQL queries with ? placeholders.',
            suggested_fix: 'cursor.execute("SELECT * FROM users WHERE username = ?", (username,))',
            expected_security_effect: 'Eliminates CWE-89 SQL Injection by separating SQL syntax from user data.'
        },
        {
            id: 'demo-f-2',
            category: 'security',
            severity: 'critical',
            status: 'open',
            title: 'OS Command Injection with shell=True',
            file_path: 'app.py',
            line_number: 78,
            description: 'Diagnostic endpoint passes unvalidated host input to subprocess with shell=True.',
            evidence: 'subprocess.check_output(f"ping -c 1 {host}", shell=True)',
            recommendation: 'Pass command arguments as a list and set shell=False.',
            suggested_fix: 'subprocess.check_output(["ping", "-c", "1", host], shell=False, timeout=5)',
            expected_security_effect: 'Prevents CWE-78 command chaining via shell metacharacters.'
        },
        {
            id: 'demo-f-3',
            category: 'security',
            severity: 'high',
            status: 'open',
            title: 'Hardcoded API Secret Key in source',
            file_path: 'app.py',
            line_number: 11,
            description: 'Static secret key committed directly in application source code.',
            evidence: 'SECRET_KEY = "sk-live-demo-hardcoded-key-9921"',
            recommendation: 'Load secrets from environment variables or a secret manager.',
            suggested_fix: 'SECRET_KEY = os.environ["APP_SECRET_KEY"]',
            expected_security_effect: 'Prevents credential leakage in source control and enables key rotation.'
        },
        {
            id: 'demo-f-4',
            category: 'privacy',
            severity: 'high',
            status: 'open',
            title: 'Sensitive PII logged in plaintext',
            file_path: 'app.py',
            line_number: 95,
            description: 'User email and SSN fields are written to standard application logs.',
            evidence: 'logger.info(f"User login: email={email}, ssn={ssn}")',
            recommendation: 'Redact or mask PII fields before emitting structured log events.',
            suggested_fix: 'logger.info("User login", extra={"user_id": user_id})',
            expected_security_effect: 'Prevents PII exposure in log aggregators and supports GDPR/CCPA compliance.'
        },
        {
            id: 'demo-f-5',
            category: 'production',
            severity: 'medium',
            status: 'open',
            title: 'Debug mode enabled in production config',
            file_path: 'app.py',
            line_number: 14,
            description: 'DEBUG = True exposes interactive stack traces and internal environment details.',
            evidence: 'DEBUG = True',
            recommendation: 'Default DEBUG to False and control via environment variable.',
            suggested_fix: 'DEBUG = os.environ.get("DEBUG", "false").lower() == "true"',
            expected_security_effect: 'Prevents accidental information disclosure in production responses.'
        },
        {
            id: 'demo-f-6',
            category: 'reliability',
            severity: 'medium',
            status: 'open',
            title: 'Outbound HTTP request missing timeout',
            file_path: 'app.py',
            line_number: 118,
            description: 'Blocking HTTP call without a timeout can exhaust worker threads under upstream stalls.',
            evidence: 'requests.get(webhook_url)',
            recommendation: 'Always specify an explicit connect/read timeout.',
            suggested_fix: 'requests.get(webhook_url, timeout=(3.05, 10))',
            expected_security_effect: 'Prevents cascading thread exhaustion and denial-of-service.'
        },
        {
            id: 'demo-f-7',
            category: 'dependency',
            severity: 'low',
            status: 'acknowledged',
            title: 'Unpinned dependency version in requirements.txt',
            file_path: 'requirements.txt',
            line_number: 3,
            description: 'Floating dependency versions reduce build reproducibility.',
            evidence: 'uvicorn>=0.20.0',
            recommendation: 'Pin exact tested versions or use a lockfile.',
            suggested_fix: 'uvicorn==0.30.6',
            expected_security_effect: 'Ensures deterministic builds and prevents unexpected supply-chain drift.'
        },
        {
            id: 'demo-f-8',
            category: 'configuration',
            severity: 'info',
            status: 'open',
            title: 'Permissive CORS allow_origins=["*"]',
            file_path: 'app.py',
            line_number: 22,
            description: 'Wildcard CORS origin combined with allow_credentials=True widens cross-origin exposure.',
            evidence: 'allow_origins=["*"]',
            recommendation: 'Restrict CORS origins to explicit trusted frontend domains.',
            suggested_fix: 'allow_origins=["https://app.shipcheck.dev"]',
            expected_security_effect: 'Enforces strict origin boundaries for authenticated browser requests.'
        }
    ],
    runtimeStats: {
        total_events: 14,
        blocked: 5,
        suspicious: 4,
        sql_injection: 3,
        xss: 2,
        rate_abuse: 1
    },
    runtimeEvents: [
        {
            event_type: 'SQL_INJECTION',
            action: 'BLOCKED',
            timestamp: new Date(Date.now() - 45000).toISOString(),
            endpoint: '/api/users?username=admin\' OR 1=1--',
            evidence: 'Hyperion WAF matched tautology pattern in query string',
            confidence: 'HIGH',
            request_id: 'req-9f2a1c'
        },
        {
            event_type: 'XSS_ATTEMPT',
            action: 'BLOCKED',
            timestamp: new Date(Date.now() - 120000).toISOString(),
            endpoint: '/search?q=<script>alert(1)</script>',
            evidence: 'Script tag payload neutralized before reaching handler',
            confidence: 'HIGH',
            request_id: 'req-8c4b0e'
        },
        {
            event_type: 'RATE_ABUSE',
            action: 'THROTTLED',
            timestamp: new Date(Date.now() - 240000).toISOString(),
            endpoint: '/api/login',
            evidence: 'Exceeded 60 req/min burst threshold from 192.168.1.44',
            confidence: 'MEDIUM',
            request_id: 'req-7a1d99'
        }
    ]
};

function showToast(message, type = 'info', duration = 3500) {
    const container = $('toast-container');
    if (!container) return;
    const toast = document.createElement('div');
    toast.className = `toast ${type}`;
    toast.textContent = message;
    container.appendChild(toast);
    setTimeout(() => {
        toast.style.opacity = '0';
        toast.style.transition = 'opacity 0.2s ease';
        setTimeout(() => toast.remove(), 220);
    }, duration);
}

function showConfirm(title, message) {
    return new Promise((resolve) => {
        const modal = $('confirm-modal');
        const titleEl = $('confirm-modal-title');
        const msgEl = $('confirm-modal-message');
        const okBtn = $('confirm-modal-ok');
        const cancelBtn = $('confirm-modal-cancel');
        if (!modal || !okBtn || !cancelBtn) {
            resolve(window.confirm(message));
            return;
        }
        if (titleEl) titleEl.textContent = title;
        if (msgEl) msgEl.textContent = message;
        modal.style.display = 'flex';

        const cleanup = (result) => {
            modal.style.display = 'none';
            okBtn.removeEventListener('click', onOk);
            cancelBtn.removeEventListener('click', onCancel);
            resolve(result);
        };
        const onOk = () => cleanup(true);
        const onCancel = () => cleanup(false);
        okBtn.addEventListener('click', onOk);
        cancelBtn.addEventListener('click', onCancel);
    });
}

// DOM helpers
function $(id) {
    return document.getElementById(id);
}

function showSection(sectionName) {
    currentSection = sectionName;
    if (sectionName !== 'runtime' && runtimeRefreshInterval) {
        clearInterval(runtimeRefreshInterval);
        runtimeRefreshInterval = null;
    }
    const sections = document.querySelectorAll('.section');
    sections.forEach(section => {
        section.classList.remove('active');
        section.style.display = 'none';
    });

    const targetSection = $(sectionName + '-section');
    if (targetSection) {
        targetSection.classList.add('active');
        targetSection.style.display = 'block';
    }

    // Update nav tabs
    document.querySelectorAll('.nav-tab').forEach(tab => {
        tab.classList.remove('active');
        if (tab.dataset.section === sectionName) {
            tab.classList.add('active');
        }
    });

    // Load section data
    loadSectionData(sectionName);
}

function loadSectionData(sectionName) {
    switch (sectionName) {
        case 'dashboard':
            loadDashboard();
            break;
        case 'projects':
            loadProjects();
            break;
        case 'scan':
            break;
        case 'findings':
            loadFindings();
            break;
        case 'sandbox':
            loadSandboxStatus();
            break;
        case 'runtime':
            loadRuntimeDashboard();
            startRuntimeAutoRefresh();
            break;
        case 'sentinel':
            loadSentinelStatus();
            break;
        case 'reports':
            loadReportPreview();
            break;
        case 'history':
            loadHistory();
            break;
    }
}

// Initialize
document.addEventListener('DOMContentLoaded', function() {
    // Setup nav tabs
    document.querySelectorAll('.nav-tab').forEach(tab => {
        tab.addEventListener('click', () => {
            showSection(tab.dataset.section);
        });
    });

    // Dashboard shortcuts
    document.querySelectorAll('.dashboard-action[data-section]').forEach(button => {
        button.addEventListener('click', () => showSection(button.dataset.section));
    });
    const dashboardScan = $('dashboard-scan-btn');
    if (dashboardScan) {
        dashboardScan.addEventListener('click', () => {
            if (currentProjectId) {
                startScan(currentProjectId);
            } else {
                showSection('projects');
            }
        });
    }

    // Setup features
    setupUpload();
    setupDemoLoader();
    setupDataClear();
    setupFilters();
    setupSandbox();
    setupRuntimeScan();
    setupSentinel();
    setupReports();

    const retryBtn = $('retry-backend-btn');
    if (retryBtn) {
        retryBtn.addEventListener('click', async () => {
            showToast('Checking FastAPI backend connection...', 'info');
            const ok = await checkBackendHealth();
            if (ok) {
                showToast('Connected to live FastAPI backend!', 'success');
            } else {
                showToast('Backend still offline. Continuing in interactive demo mode.', 'warning');
            }
        });
    }

    // Check status
    checkGemmaStatus();
    checkSentinelStatus();

    // Initial backend health check & ongoing heartbeat
    checkBackendHealth().then((online) => {
        if (!online) {
            loadProjects();
            loadDashboard();
        }
    });
    backendHealthInterval = setInterval(checkBackendHealth, 6000);
});

// Backend Health
async function checkBackendHealth() {
    try {
        const controller = new AbortController();
        const timeoutId = setTimeout(() => controller.abort(), 2000);
        const res = await fetch(`${API_BASE}/health`, { signal: controller.signal });
        clearTimeout(timeoutId);

        if (res.ok) {
            setBackendStatus(true);
            return true;
        }
    } catch (e) {
        // Backend offline / connecting
    }
    setBackendStatus(false);
    return false;
}

function setBackendStatus(online) {
    const wasOffline = !isBackendOnline;
    isBackendOnline = online;

    const badge = $('backend-status-badge');
    const badgeText = $('backend-status-text');
    const offlineBanner = $('offline-banner');

    if (badge && badgeText) {
        if (online) {
            badge.className = 'hindsight-badge connected';
            badgeText.textContent = 'Backend: Online';
        } else {
            badge.className = 'hindsight-badge offline';
            badgeText.textContent = 'Demo Mode (Offline)';
        }
    }

    if (offlineBanner) {
        offlineBanner.style.display = online ? 'none' : 'flex';
    }

    if (!online && !offlineInitialized) {
        offlineInitialized = true;
        if (!currentProjectId) {
            currentProjectId = DEMO_STATE.project.id;
            currentScanId = DEMO_STATE.scan.id;
            currentScanProjectId = DEMO_STATE.project.id;
        }
        loadDashboard();
        loadProjects();
    } else if (wasOffline && online) {
        if (currentProjectId === DEMO_STATE.project.id) {
            currentProjectId = null;
            currentScanId = null;
            currentScanProjectId = null;
        }
        loadDashboard();
        loadProjects();
    }
    checkGemmaStatus();
}

function renderDashboardData(data) {
    const project = data.project || {};
    $('score-security').textContent = project.security_score ?? '--';
    $('score-privacy').textContent = project.privacy_score ?? '--';
    $('score-production').textContent = project.production_readiness_score ?? '--';
    $('score-reliability').textContent = project.reliability_score ?? '--';

    const bySeverity = data.latest_scan?.summary?.by_severity || {};
    $('count-critical').textContent = bySeverity.critical ?? 0;
    $('count-high').textContent = bySeverity.high ?? 0;
    $('count-medium').textContent = bySeverity.medium ?? 0;
    $('count-low').textContent = bySeverity.low ?? 0;
    $('count-info').textContent = bySeverity.info ?? 0;

    const runtime = data.runtime_summary || {};
    $('runtime-sentinel').textContent = data.sentinel?.enabled ? 'Active' : 'Not Enabled';
    $('runtime-events').textContent = runtime.total_events ?? 0;
    $('runtime-blocked').textContent = runtime.blocked ?? 0;
    $('runtime-suspicious').textContent = runtime.suspicious ?? 0;

    $('project-name').textContent = project.name || '--';
    const tech = project.project_context || {};
    const techStack = [
        ...(tech.languages || []),
        ...(tech.frameworks || []),
        ...(tech.databases || [])
    ].slice(0, 5).join(', ');
    $('project-tech').textContent = techStack || 'Detected upon scan';
    $('project-last-scan').textContent = project.last_scan_at ? new Date(project.last_scan_at).toLocaleString() : 'Never';
    $('project-total-scans').textContent = Array.isArray(data.scan_history) ? data.scan_history.length : 0;
}

function getDemoDashboardPayload() {
    const bySeverity = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    DEMO_STATE.findings.forEach(f => {
        if (f.status !== 'fixed' && bySeverity[f.severity] !== undefined) {
            bySeverity[f.severity] += 1;
        }
    });
    return {
        project: DEMO_STATE.project,
        latest_scan: { ...DEMO_STATE.scan, summary: { by_severity: bySeverity } },
        runtime_summary: DEMO_STATE.runtimeStats,
        sentinel: { enabled: DEMO_STATE.sentinelEnabled },
        scan_history: [DEMO_STATE.scan]
    };
}

// Dashboard
async function loadDashboard() {
    if (!isBackendOnline) {
        currentProjectId = currentProjectId || DEMO_STATE.project.id;
        currentScanId = currentScanId || DEMO_STATE.scan.id;
        currentScanProjectId = currentProjectId;
        renderDashboardData(getDemoDashboardPayload());
        return;
    }

    if (!currentProjectId) {
        try {
            const response = await fetch(`${API_BASE}/projects`);
            if (response.ok) {
                const projects = await response.json();
                if (projects.length > 0) {
                    currentProjectId = projects[0].id;
                } else {
                    clearDashboard();
                    return;
                }
            } else {
                clearDashboard();
                return;
            }
        } catch (e) {
            renderDashboardData(getDemoDashboardPayload());
            return;
        }
    }

    const requestedProjectId = currentProjectId;
    try {
        const response = await fetch(`${API_BASE}/projects/${requestedProjectId}/dashboard`);
        if (!response.ok) {
            clearDashboard();
            return;
        }
        const data = await response.json();
        if (requestedProjectId !== currentProjectId) return;
        renderDashboardData(data);
    } catch (e) {
        renderDashboardData(getDemoDashboardPayload());
    }
}

function clearDashboard() {
    const values = {
        'score-security': '--', 'score-privacy': '--', 'score-production': '--', 'score-reliability': '--',
        'count-critical': '0', 'count-high': '0', 'count-medium': '0', 'count-low': '0', 'count-info': '0',
        'runtime-sentinel': 'Not Enabled', 'runtime-events': '0', 'runtime-blocked': '0', 'runtime-suspicious': '0',
        'project-name': 'No project selected', 'project-tech': '--', 'project-last-scan': 'Never', 'project-total-scans': '0'
    };
    Object.entries(values).forEach(([id, value]) => { if ($(id)) $(id).textContent = value; });
}

// Projects
async function loadProjects() {
    const container = $('projects-list');
    if (!container) return;

    if (!isBackendOnline) {
        renderProjectsList([DEMO_STATE.project]);
        return;
    }

    container.innerHTML = '<div class="loading"><div class="spinner"></div>Loading projects...</div>';

    try {
        const response = await fetch(`${API_BASE}/projects`);
        if (!response.ok) throw new Error('API request failed');
        const projects = await response.json();

        if (projects.length === 0) {
            container.innerHTML = '<div class="empty-state">No projects yet. Upload a project ZIP below or click "Load Demo App" to get started.</div>';
            return;
        }

        renderProjectsList(projects);
    } catch (error) {
        renderProjectsList([DEMO_STATE.project]);
    }
}

function setupDemoLoader() {
    const demoBtn = $('load-demo-project-btn');
    if (!demoBtn) return;
    demoBtn.addEventListener('click', async () => {
        if (!isBackendOnline) {
            currentProjectId = DEMO_STATE.project.id;
            currentScanId = DEMO_STATE.scan.id;
            currentScanProjectId = DEMO_STATE.project.id;
            showToast('Loaded interactive Demo Vulnerable FastAPI project.', 'success');
            startScan(currentProjectId);
            return;
        }
        demoBtn.disabled = true;
        const prevText = demoBtn.textContent;
        demoBtn.textContent = 'Loading Demo...';
        try {
            const res = await fetch(`${API_BASE}/projects/demo`, { method: 'POST' });
            if (!res.ok) throw new Error('Failed to create demo project');
            const project = await res.json();
            currentProjectId = project.id;
            showToast('Demo project created! Starting security scan...', 'success');
            await startScan(project.id);
        } catch (e) {
            showToast(`Could not load demo project: ${e.message}`, 'error');
        } finally {
            demoBtn.disabled = false;
            demoBtn.textContent = prevText;
        }
    });
}

function renderProjectsList(projects) {
    const container = $('projects-list');
    if (!container) return;
    container.innerHTML = projects.map(p => `
        <div class="project-item ${p.id === currentProjectId ? 'selected-project' : ''}" onclick="selectProject('${p.id}')">
            <div class="project-info">
                <div class="project-name">${escapeHtml(p.name)}</div>
                <div class="project-meta">${new Date(p.created_at).toLocaleString()}</div>
                ${renderTechBadges(p.project_context)}
            </div>
            <div class="project-actions">
                <button class="btn btn-sm btn-primary" onclick="startScan('${p.id}'); event.stopPropagation()">Scan Now</button>
            </div>
        </div>
    `).join('');
}

function renderTechBadges(context) {
    const safeContext = context || {};
    const techs = [
        ...(safeContext.languages || []),
        ...(safeContext.frameworks || []),
        ...(safeContext.databases || []),
        ...(safeContext.deployment || [])
    ];
    if (techs.length === 0) return '<div class="project-tech"><span class="tech-badge">New</span></div>';
    return `<div class="project-tech">${techs.slice(0, 5).map(t => `<span class="tech-badge">${escapeHtml(t)}</span>`).join('')}${techs.length > 5 ? `<span class="tech-badge">+${techs.length - 5}</span>` : ''}</div>`;
}

// Upload
function setupUpload() {
    const uploadArea = $('upload-area');
    const fileInput = $('zip-upload');

    if (!uploadArea || !fileInput) return;

    uploadArea.addEventListener('click', () => fileInput.click());

    uploadArea.addEventListener('dragover', (e) => {
        e.preventDefault();
        uploadArea.classList.add('drag-over');
    });

    uploadArea.addEventListener('dragleave', () => {
        uploadArea.classList.remove('drag-over');
    });

    uploadArea.addEventListener('drop', (e) => {
        e.preventDefault();
        uploadArea.classList.remove('drag-over');
        if (e.dataTransfer.files.length > 0) {
            handleFileUpload(e.dataTransfer.files[0]);
        }
    });

    fileInput.addEventListener('change', (e) => {
        if (e.target.files.length > 0) {
            handleFileUpload(e.target.files[0]);
        }
    });
}

async function handleFileUpload(file) {
    if (!file.name.endsWith('.zip')) {
        showToast('Please upload a .zip archive.', 'warning');
        return;
    }

    if (!isBackendOnline) {
        showToast('Offline demo mode: simulating scan on uploaded archive...', 'info');
        currentProjectId = DEMO_STATE.project.id;
        startScan(currentProjectId);
        return;
    }

    const formData = new FormData();
    formData.append('file', file);

    const projectName = file.name.replace('.zip', '');
    showSection('scan');
    updateScanProgress('Creating project...', 0);

    try {
        const createResp = await fetch(`${API_BASE}/projects`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ name: projectName })
        });
        const project = await createResp.json();
        currentProjectId = project.id;

        updateScanProgress('Uploading project...', 10);

        const uploadResp = await fetch(`${API_BASE}/projects/${project.id}/upload`, {
            method: 'POST',
            body: formData
        });

        if (!uploadResp.ok) {
            const error = await uploadResp.json();
            throw new Error(error.detail || 'Upload failed');
        }

        const uploadResult = await uploadResp.json();
        currentProjectId = uploadResult.project_id;

        updateScanProgress('Project uploaded! Starting scan...', 15);
        await startScan(currentProjectId);

    } catch (error) {
        console.error('Upload error:', error);
        updateScanProgress(`Error: ${error.message}`, 'failed');
    }
}

// Scan
function resetScanUI(message = 'Initializing...') {
    clearInterval(scanInterval);
    currentScanId = null;

    const badge = $('scan-status-badge');
    if (badge) {
        badge.textContent = 'Queued';
        badge.className = 'scan-status-badge queued';
    }

    const progressFill = $('progress-fill');
    if (progressFill) {
        progressFill.style.width = '0%';
    }

    const progressMessage = $('progress-message');
    if (progressMessage) {
        progressMessage.textContent = message;
    }

    const steps = document.querySelectorAll('.step');
    steps.forEach(step => step.classList.remove('active', 'completed'));
}

async function startScan(projectId) {
    clearInterval(scanInterval);
    currentProjectId = projectId;
    resetScanUI('Scan queued...');

    if (!isBackendOnline) {
        showSection('scan');
        currentScanId = DEMO_STATE.scan.id;
        currentScanProjectId = projectId;
        const steps = [
            [15, 'Analyzing project structure...'],
            [35, 'Running security & injection checks...'],
            [55, 'Checking privacy & production readiness...'],
            [75, 'Auditing dependencies & configuration...'],
            [90, 'Synthesizing Gemma AI remediation proposals...'],
            [100, 'Scan completed!']
        ];
        let idx = 0;
        updateScanProgress('running', 'running');
        scanInterval = setInterval(() => {
            if (idx >= steps.length) {
                clearInterval(scanInterval);
                $('scan-status-badge').textContent = 'Completed';
                $('scan-status-badge').className = 'scan-status-badge completed';
                setTimeout(() => {
                    showSection('findings');
                    loadFindings();
                }, 350);
                return;
            }
            const [pct, msg] = steps[idx++];
            updateScanProgress(msg, pct);
            updateScanSteps(pct);
        }, 280);
        return;
    }

    try {
        const response = await fetch(`${API_BASE}/scans`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ project_id: projectId })
        });

        if (!response.ok) {
            const errorBody = await response.json().catch(() => ({}));
            throw new Error(errorBody.detail || 'Scan start failed');
        }

        const scan = await response.json();
        currentScanId = scan.id;
        currentScanProjectId = projectId;

        showSection('scan');
        const badge = $('scan-status-badge');
        if (badge) {
            badge.textContent = 'Queued';
            badge.className = 'scan-status-badge queued';
        }
        const progressMessage = $('progress-message');
        if (progressMessage) {
            progressMessage.textContent = 'Scan queued...';
        }

        clearInterval(scanInterval);
        scanInterval = setInterval(() => pollScanStatus(), 1200);

    } catch (error) {
        updateScanProgress(`Failed to start scan: ${error.message}`, 'failed');
    }
}

async function pollScanStatus() {
    if (!currentScanId) return;
    const polledScanId = currentScanId;
    const polledProjectId = currentScanProjectId;

    try {
        const response = await fetch(`${API_BASE}/scans/${polledScanId}/status`);
        const status = await response.json();
        if (polledScanId !== currentScanId || polledProjectId !== currentProjectId) return;

        $('scan-status-badge').textContent = status.status.charAt(0).toUpperCase() + status.status.slice(1);
        $('scan-status-badge').className = `scan-status-badge ${status.status}`;

        if (status.progress !== undefined) {
            $('progress-fill').style.width = `${status.progress}%`;
        }

        if (status.message) {
            $('progress-message').textContent = status.message;
        }

        updateScanSteps(status.progress);

        if (status.status === 'completed' || status.status === 'failed' || status.status === 'partial') {
            clearInterval(scanInterval);
            if (status.status === 'completed' || status.status === 'partial') {
                $('scan-status-badge').textContent = 'Completed';
                $('scan-status-badge').className = 'scan-status-badge completed';
                setTimeout(() => {
                    if (polledScanId !== currentScanId || polledProjectId !== currentProjectId) return;
                    showSection('findings');
                    loadFindings();
                }, 500);
            } else {
                updateScanProgress(status.error || 'Scan failed', 'failed');
                currentScanId = null;
            }
        }
    } catch (error) {
        console.error('Status poll error:', error);
    }
}

function updateScanProgress(message, progress) {
    const progressMessage = $('progress-message');
    if (progressMessage) {
        progressMessage.textContent = message;
    }

    const progressFill = $('progress-fill');
    if (progressFill && typeof progress === 'number') {
        progressFill.style.width = `${Math.max(0, Math.min(progress, 100))}%`;
    }

    const badge = $('scan-status-badge');
    if (badge) {
        if (progress === 'failed') {
            badge.textContent = 'Failed';
            badge.className = 'scan-status-badge failed';
        } else if (progress === 'running') {
            badge.textContent = 'Running';
            badge.className = 'scan-status-badge running';
        }
    }
}

function updateScanSteps(progress) {
    const steps = document.querySelectorAll('.step');
    const safeProgress = Number.isFinite(progress) ? Math.max(0, Math.min(progress, 100)) : 0;

    steps.forEach((step, index) => {
        step.classList.remove('active', 'completed');
        const stepProgress = ((index + 1) / 10) * 100;
        if (safeProgress >= stepProgress) {
            step.classList.add('completed');
        } else if (safeProgress > 0) {
            step.classList.add('active');
        }
    });
}

// Findings
async function loadFindings() {
    const category = $('filter-category') ? $('filter-category').value : 'all';
    const severity = $('filter-severity') ? $('filter-severity').value : 'all';
    const statusFilter = $('filter-status') ? $('filter-status').value : 'all';
    const searchQuery = $('filter-search') ? $('filter-search').value.trim().toLowerCase() : '';
    const container = $('findings-list');
    const summaryEl = $('findings-summary');

    if (!currentProjectId) {
        if (container) container.innerHTML = '<div class="empty-state">Select a project to view findings.</div>';
        if (summaryEl) summaryEl.textContent = 'Select a project to inspect findings';
        return;
    }

    let rawFindings = [];
    if (!isBackendOnline) {
        currentScanId = DEMO_STATE.scan.id;
        currentScanProjectId = currentProjectId;
        rawFindings = DEMO_STATE.findings;
    } else {
        const requestedProjectId = currentProjectId;
        if (!currentScanId || currentScanProjectId !== requestedProjectId) {
            try {
                const response = await fetch(`${API_BASE}/projects/${requestedProjectId}/dashboard`);
                const data = await response.json();
                if (requestedProjectId !== currentProjectId) return;
                if (data.latest_scan) {
                    currentScanId = data.latest_scan.id;
                    currentScanProjectId = requestedProjectId;
                } else {
                    if (container) container.innerHTML = '<div class="empty-state">No scans recorded for this project yet. Click "Run a scan" to begin.</div>';
                    if (summaryEl) summaryEl.textContent = '0 findings';
                    return;
                }
            } catch (e) {
                if (container) container.innerHTML = '<div class="empty-state error">Failed to retrieve scan data.</div>';
                return;
            }
        }

        const requestedScanId = currentScanId;
        try {
            const response = await fetch(`${API_BASE}/reports/scan/${requestedScanId}`);
            const report = await response.json();
            if (requestedProjectId !== currentProjectId || requestedScanId !== currentScanId) return;
            rawFindings = report.findings || [];
        } catch (error) {
            if (container) container.innerHTML = '<div class="empty-state error">Error loading findings report.</div>';
            return;
        }
    }

    lastFindingsCache = rawFindings;

    let findings = rawFindings.slice();
    if (category !== 'all') {
        findings = findings.filter(f => f.category === category);
    }
    if (severity !== 'all') {
        findings = findings.filter(f => f.severity === severity);
    }
    if (statusFilter !== 'all') {
        findings = findings.filter(f => (f.status || 'open') === statusFilter);
    }
    if (searchQuery) {
        findings = findings.filter(f =>
            (f.title || '').toLowerCase().includes(searchQuery) ||
            (f.file_path || '').toLowerCase().includes(searchQuery) ||
            (f.description || '').toLowerCase().includes(searchQuery) ||
            (f.evidence || '').toLowerCase().includes(searchQuery)
        );
    }

    if (summaryEl) {
        summaryEl.textContent = `Showing ${findings.length} of ${rawFindings.length} findings`;
    }

    renderFindings(findings);
}

function renderFindings(findings) {
    const container = $('findings-list');
    if (!container) return;

    if (findings.length === 0) {
        container.innerHTML = '<div class="empty-state success">✓ No findings matching current filters!</div>';
        return;
    }

    // Group by category
    const byCategory = {};
    findings.forEach(f => {
        if (!byCategory[f.category]) byCategory[f.category] = [];
        byCategory[f.category].push(f);
    });

    let html = '';
    Object.keys(byCategory).forEach(category => {
        const catFindings = byCategory[category];
        html += `<div class="category-section" style="margin-bottom: 2rem;">`;
        html += `<h3 style="text-transform: capitalize; margin-bottom: 1rem; color: var(--text-primary);">${escapeHtml(category)} (${catFindings.length})</h3>`;
        html += catFindings.map(f => {
            const status = f.status || 'open';
            return `
            <div class="finding-card" id="card-finding-${f.id}">
                <div class="finding-header">
                    <div class="finding-title">${escapeHtml(f.title)}</div>
                    <div class="finding-badges">
                        <span class="badge status-${escapeHtml(status)}">${escapeHtml(status)}</span>
                        <span class="badge ${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span>
                        <span class="badge category">${escapeHtml(f.category)}</span>
                    </div>
                </div>
                ${f.description ? `<p class="finding-description">${escapeHtml(f.description)}</p>` : ''}
                ${f.file_path ? `<div class="finding-location">📁 ${escapeHtml(f.file_path)}${f.line_number ? `:${f.line_number}` : ''}</div>` : ''}
                ${f.evidence ? `<pre class="finding-evidence"><code>${escapeHtml(f.evidence)}</code></pre>` : ''}
                ${f.recommendation ? `<div class="finding-recommendation">💡 <strong>Remediation Guidance:</strong> ${escapeHtml(f.recommendation)}</div>` : ''}
                
                <div class="finding-actions">
                    <button class="btn btn-sm btn-primary" id="btn-fix-${f.id}" onclick="toggleAiFix('${f.id}')">✨ Suggest AI Fix</button>
                    ${status !== 'acknowledged' && status !== 'fixed' ? `<button class="btn btn-sm btn-secondary" onclick="acknowledgeFinding('${f.id}')">Acknowledge</button>` : ''}
                </div>

                <!-- AI Fix Drawer -->
                <div id="ai-fix-container-${f.id}" class="ai-fix-container" style="display: none;"></div>
            </div>
        `;
        }).join('');
        html += `</div>`;
    });

    container.innerHTML = html;
}

// AI Fix Suggestion
async function toggleAiFix(findingId) {
    const container = $(`ai-fix-container-${findingId}`);
    const btn = $(`btn-fix-${findingId}`);
    if (!container) return;

    // Toggle close if already open
    if (container.style.display === 'block') {
        container.style.display = 'none';
        if (btn) btn.textContent = '✨ Suggest AI Fix';
        return;
    }

    container.style.display = 'block';
    container.innerHTML = '<div class="loading" style="padding: 1.5rem;"><div class="spinner"></div>Generating intelligent AI fix suggestion...</div>';
    if (btn) btn.textContent = '✕ Hide Fix';

    if (!isBackendOnline) {
        const finding = DEMO_STATE.findings.find(f => f.id === findingId);
        if (finding) {
            renderAiFixContent(findingId, {
                finding_id: findingId,
                model: 'Gemma 4 (Demo Synthesizer)',
                summary: finding.description,
                root_cause: finding.recommendation,
                suggested_fix: finding.suggested_fix,
                expected_security_effect: finding.expected_security_effect,
                recommendation: finding.recommendation
            });
        }
        return;
    }

    try {
        const response = await fetch(`${API_BASE}/fixes/${findingId}/ai-suggest`);
        if (!response.ok) {
            const err = await response.json().catch(() => ({}));
            throw new Error(err.detail || 'Could not generate AI fix.');
        }

        const data = await response.json();
        renderAiFixContent(findingId, data);

    } catch (e) {
        container.innerHTML = `<div class="empty-state error" style="padding: 1rem; margin-top: 0.75rem;">Failed to fetch AI fix: ${escapeHtml(e.message)}</div>`;
    }
}

function renderAiFixContent(findingId, data) {
    const container = $(`ai-fix-container-${findingId}`);
    if (!container) return;

    const fixCode = data.suggested_fix || data.recommendation || '';
    const finding = lastFindingsCache.find(f => f.id === findingId) || {};
    const isFixed = finding.status === 'fixed';

    container.innerHTML = `
        <div class="ai-fix-card" style="margin-top: 1rem; padding: 1.25rem; background: rgba(99, 102, 241, 0.08); border: 1px solid rgba(99, 102, 241, 0.25); border-radius: var(--radius);">
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 0.75rem;">
                <h4 style="color: #ffffff; margin: 0; font-size: 0.92rem; display: flex; align-items: center; gap: 0.5rem;">
                    <span>🤖 AI Fix Recommendation</span>
                    <span class="tech-badge" style="background: rgba(45, 212, 191, 0.15); color: #2dd4bf; border-color: rgba(45, 212, 191, 0.3);">${escapeHtml(data.model || 'Gemma 4')}</span>
                </h4>
                <button class="text-button" onclick="toggleAiFix('${findingId}')" style="font-size: 0.75rem;">✕ Close</button>
            </div>

            <div style="margin-bottom: 0.75rem; font-size: 0.85rem; color: var(--text-secondary); line-height: 1.5;">
                <p style="margin: 0 0 0.5rem 0;"><strong>Explanation:</strong> ${escapeHtml(data.summary || data.root_cause || '')}</p>
                ${data.expected_security_effect ? `<p style="margin: 0; color: #a6e3a1;"><strong>Security Benefit:</strong> ${escapeHtml(data.expected_security_effect)}</p>` : ''}
            </div>

            <div style="position: relative; margin-top: 0.75rem;">
                <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 0.35rem; gap: 0.5rem; flex-wrap: wrap;">
                    <span style="font-size: 0.75rem; font-weight: 600; color: var(--text-muted); text-transform: uppercase;">Suggested Code Patch:</span>
                    <div style="display: flex; gap: 0.5rem;">
                        <button class="btn btn-sm btn-secondary" id="btn-copy-${findingId}" onclick="copyFixCode('${findingId}')" style="padding: 0.25rem 0.55rem; font-size: 0.72rem;">📋 Copy Fix</button>
                        ${!isFixed ? `<button class="btn btn-sm btn-primary" id="btn-apply-${findingId}" onclick="applyAndVerifyFix('${findingId}')" style="padding: 0.25rem 0.65rem; font-size: 0.72rem;">✓ Apply & Verify</button>` : ''}
                    </div>
                </div>
                <pre id="code-fix-${findingId}" class="finding-evidence" style="margin-bottom: 0; max-height: 250px; background: #0f172a; border-color: rgba(99, 102, 241, 0.2); color: #a6e3a1;"><code>${escapeHtml(fixCode)}</code></pre>
            </div>
        </div>
    `;
}

async function applyAndVerifyFix(findingId) {
    const codeEl = $(`code-fix-${findingId}`);
    const applyBtn = $(`btn-apply-${findingId}`);
    const fixText = codeEl ? codeEl.textContent : '';

    if (!isBackendOnline) {
        const finding = DEMO_STATE.findings.find(f => f.id === findingId);
        if (finding) {
            finding.status = 'fixed';
            DEMO_STATE.project.security_score = Math.min(98, DEMO_STATE.project.security_score + 6);
        }
        showToast('Demo fix applied & verified in isolated workspace!', 'success');
        loadFindings();
        loadDashboard();
        return;
    }

    if (!currentProjectId || !currentScanId) {
        showToast('Select an active scan before applying a fix.', 'warning');
        return;
    }

    if (applyBtn) {
        applyBtn.disabled = true;
        applyBtn.textContent = 'Verifying...';
    }

    try {
        const res = await fetch(`${API_BASE}/fixes/${currentProjectId}/validate?scan_id=${encodeURIComponent(currentScanId)}`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                finding_id: findingId,
                fix: fixText,
                fix_type: 'replace_line'
            })
        });
        const data = await res.json();
        if (!res.ok) {
            throw new Error(data.detail || 'Validation failed');
        }
        showToast(`Fix applied (${data.validation_result || 'verified'})!`, 'success');
        loadFindings();
        loadDashboard();
    } catch (e) {
        showToast(`Could not auto-apply fix: ${e.message}. Use Copy Fix for multi-line patches.`, 'warning', 4500);
        if (applyBtn) {
            applyBtn.disabled = false;
            applyBtn.textContent = '✓ Apply & Verify';
        }
    }
}

function copyFixCode(findingId) {
    const codeEl = $(`code-fix-${findingId}`);
    const copyBtn = $(`btn-copy-${findingId}`);
    if (!codeEl) return;

    const textToCopy = codeEl.textContent;
    navigator.clipboard.writeText(textToCopy).then(() => {
        showToast('Patch copied to clipboard!', 'success', 2000);
        if (copyBtn) {
            const prev = copyBtn.textContent;
            copyBtn.textContent = '✓ Copied!';
            setTimeout(() => { copyBtn.textContent = prev; }, 1500);
        }
    }).catch(() => {
        showToast('Clipboard access unavailable in this browser context.', 'warning');
    });
}

function setupFilters() {
    const cat = $('filter-category');
    const sev = $('filter-severity');
    const status = $('filter-status');
    const search = $('filter-search');
    if (cat) cat.addEventListener('change', loadFindings);
    if (sev) sev.addEventListener('change', loadFindings);
    if (status) status.addEventListener('change', loadFindings);
    if (search) search.addEventListener('input', loadFindings);
}

// Sandbox
function setupSandbox() {
    const executeBtn = $('sandbox-execute-btn');
    const stopBtn = $('sandbox-stop-btn');

    if (executeBtn) {
        executeBtn.addEventListener('click', executeInSandbox);
    }
    if (stopBtn) {
        stopBtn.addEventListener('click', stopSandbox);
    }
}

async function executeInSandbox() {
    if (!currentProjectId) {
        showToast('Please select a project first.', 'warning');
        return;
    }

    const statusValue = $('sandbox-status-value');
    const executeBtn = $('sandbox-execute-btn');
    const stopBtn = $('sandbox-stop-btn');

    if (statusValue) statusValue.textContent = 'Starting...';
    if (executeBtn) executeBtn.disabled = true;
    if (stopBtn) stopBtn.disabled = false;

    if (!isBackendOnline) {
        setTimeout(() => {
            renderSandboxResults({
                status: 'Completed (Demo)',
                method: 'Isolated AST + Process Sandbox',
                checks_count: 6,
                results: {
                    findings: [
                        { severity: 'high', title: 'Unrestricted outbound socket attempt', description: 'Blocked outbound connection to unverified host during dry-run.' },
                        { severity: 'medium', title: 'Debug reloader spawned', description: 'Application attempted to bind with debug=True.' }
                    ]
                }
            });
            if (executeBtn) executeBtn.disabled = false;
            if (stopBtn) stopBtn.disabled = true;
            showToast('Sandbox dry-run completed.', 'success');
        }, 400);
        return;
    }

    try {
        const response = await fetch(`${API_BASE}/sandbox/execute`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ project_id: currentProjectId })
        });
        const data = await response.json();
        renderSandboxResults(data);
    } catch (e) {
        if (statusValue) statusValue.textContent = 'Error';
        $('sandbox-results').innerHTML = `<div class="error">Sandbox execution error: ${e.message}</div>`;
    } finally {
        if (executeBtn) executeBtn.disabled = false;
        if (stopBtn) stopBtn.disabled = true;
    }
}

async function stopSandbox() {
    if (!currentProjectId) return;
    try {
        await fetch(`${API_BASE}/sandbox/stop`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ project_id: currentProjectId })
        });
        $('sandbox-status-value').textContent = 'Stopped';
        $('sandbox-execute-btn').disabled = false;
        $('sandbox-stop-btn').disabled = true;
    } catch (e) {
        console.error('Stop sandbox error:', e);
    }
}

async function loadSandboxStatus() {
    if (!currentProjectId) {
        $('sandbox-status-value').textContent = 'No project selected';
        return;
    }

    try {
        const response = await fetch(`${API_BASE}/sandbox/status/${currentProjectId}`);
        const data = await response.json();
        renderSandboxResults(data);
    } catch (e) {
        $('sandbox-status-value').textContent = 'Idle';
    }
}

function renderSandboxResults(data) {
    if ($('sandbox-status-value')) $('sandbox-status-value').textContent = data.status || 'Idle';
    if ($('sandbox-method')) $('sandbox-method').textContent = data.method || 'Native/Docker';
    if ($('sandbox-checks')) $('sandbox-checks').textContent = data.checks_count || 0;

    const resultsContainer = $('sandbox-results');
    if (!resultsContainer) return;

    if (data.results) {
        let html = '<div class="sandbox-results-view">';
        if (data.results.findings) {
            html += `<h4>Runtime Findings (${data.results.findings.length})</h4>`;
            html += data.results.findings.map(f => `
                <div class="finding-item ${f.severity}">
                    <strong>${escapeHtml(f.title)}</strong> - ${escapeHtml(f.description || '')}
                </div>
            `).join('');
        }
        html += '</div>';
        resultsContainer.innerHTML = html;
    } else {
        resultsContainer.innerHTML = '';
    }
}

// Runtime
function setupRuntimeScan() {
    const scanBtn = $('runtime-scan-btn');
    const connectBtn = $('runtime-connect-btn');

    if (scanBtn) scanBtn.addEventListener('click', runLocalRuntimeScan);
    if (connectBtn) connectBtn.addEventListener('click', createProtectedProxy);
}

async function runLocalRuntimeScan() {
    const urlInput = $('runtime-url-input');
    const msg = $('runtime-scan-message');
    const targetUrl = urlInput ? urlInput.value.trim() : 'http://127.0.0.1:8001';

    if (!targetUrl) {
        if (msg) msg.textContent = 'Please provide a valid application URL.';
        return;
    }

    if (msg) msg.textContent = `Scanning ${targetUrl} for runtime vulnerabilities...`;

    try {
        const res = await fetch(`${API_BASE}/runtime/scan-direct`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ url: targetUrl, project_id: currentProjectId })
        });
        const data = await res.json();
        if (msg) msg.textContent = `Scan completed. Found ${data.findings_count || 0} issues.`;
        loadRuntimeDashboard();
    } catch (e) {
        if (msg) msg.textContent = `Runtime scan error: ${e.message}`;
    }
}

async function createProtectedProxy() {
    const urlInput = $('runtime-url-input');
    const proxyResult = $('runtime-proxy-result');
    const targetUrl = urlInput ? urlInput.value.trim() : 'http://127.0.0.1:8001';

    if (!targetUrl) {
        if (proxyResult) proxyResult.innerHTML = '<div class="error-msg" style="padding: 0.75rem; background: rgba(243,139,168,0.1); border: 1px solid #f38ba8; border-radius: 6px; color: #f38ba8;">Please specify a target application URL (e.g. http://127.0.0.1:8001).</div>';
        return;
    }

    if (proxyResult) proxyResult.innerHTML = '<div class="loading"><div class="spinner"></div>Initializing Sentinel runtime protection proxy...</div>';

    try {
        const res = await fetch(`${API_BASE}/proxy/create`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ target_url: targetUrl, project_id: currentProjectId })
        });
        const data = await res.json();

        if (!res.ok) {
            const errorDetail = data.detail || data.message || `Server returned error status ${res.status}`;
            if (proxyResult) {
                proxyResult.innerHTML = `<div class="error-msg" style="padding: 0.75rem; background: rgba(243,139,168,0.1); border: 1px solid #f38ba8; border-radius: 6px; color: #f38ba8; margin-top: 1rem;">
                    <strong>Proxy Startup Failed:</strong> ${escapeHtml(errorDetail)}
                </div>`;
            }
            return;
        }

        if (data.proxy_url && typeof data.proxy_url === 'string' && data.proxy_url.startsWith('http')) {
            if (proxyResult) {
                proxyResult.innerHTML = `
                    <div class="proxy-success" style="padding: 1rem; background: rgba(166,227,161,0.08); border: 1px solid #a6e3a1; border-radius: 6px; margin-top: 1rem;">
                        <div style="display: flex; justify-content: space-between; align-items: flex-start; flex-wrap: wrap; gap: 0.5rem;">
                            <div>
                                <div style="display: flex; align-items: center; gap: 0.5rem; flex-wrap: wrap;">
                                    <strong style="color: #a6e3a1;">Protected Proxy Active:</strong>
                                    <a href="${escapeHtml(data.proxy_url)}" target="_blank" style="color: #89b4fa; font-weight: 600; text-decoration: underline;">${escapeHtml(data.proxy_url)}</a>
                                    <span style="font-size: 0.75rem; background: rgba(137,180,250,0.2); color: #89b4fa; padding: 2px 6px; border-radius: 4px;">${escapeHtml(data.waf_engine || 'Hyperion C++ Engine')}</span>
                                </div>
                                <div style="font-size: 0.8rem; color: var(--text-muted, #a6adc8); margin-top: 0.35rem;">
                                    Forwarding to upstream target: <code style="color: #cdd6f4;">${escapeHtml(data.target_url)}</code>
                                </div>
                            </div>
                            <button class="btn btn-sm btn-secondary" onclick="disconnectProtectedProxy('${escapeHtml(data.project_id || currentProjectId || '')}')" style="font-size: 0.8rem; padding: 0.3rem 0.65rem;">Disconnect</button>
                        </div>
                        <p style="font-size: 0.82rem; margin-top: 0.65rem; color: #bac2de; line-height: 1.4;">
                            Route your client/browser traffic through <strong>${escapeHtml(data.proxy_url)}</strong> to enable real-time C++ Hyperion WAF inspection and RASP blocking. <em>Direct requests to ${escapeHtml(data.target_url)} will bypass this proxy.</em>
                        </p>
                    </div>
                `;
            }
        } else {
            if (proxyResult) {
                proxyResult.innerHTML = `<div class="error-msg" style="padding: 0.75rem; background: rgba(243,139,168,0.1); border: 1px solid #f38ba8; border-radius: 6px; color: #f38ba8; margin-top: 1rem;">
                    Proxy listener started, but received an unexpected response format.
                </div>`;
            }
        }
        loadRuntimeDashboard();
    } catch (e) {
        if (proxyResult) {
            proxyResult.innerHTML = `<div class="error-msg" style="padding: 0.75rem; background: rgba(243,139,168,0.1); border: 1px solid #f38ba8; border-radius: 6px; color: #f38ba8; margin-top: 1rem;">
                Proxy creation error: ${escapeHtml(e.message)}
            </div>`;
        }
    }
}

async function disconnectProtectedProxy(projectId) {
    const proxyResult = $('runtime-proxy-result');
    try {
        const url = projectId ? `${API_BASE}/proxy/${projectId}/disconnect` : `${API_BASE}/proxy/disconnect`;
        const res = await fetch(url, { method: 'POST' });
        if (proxyResult) {
            proxyResult.innerHTML = '<div style="padding: 0.75rem; background: rgba(147,154,183,0.1); border: 1px solid #6c7086; border-radius: 6px; color: #bac2de; margin-top: 1rem;">Protected proxy disconnected.</div>';
        }
        loadRuntimeDashboard();
    } catch (e) {
        if (proxyResult) proxyResult.innerHTML = `<div class="error">Disconnect error: ${escapeHtml(e.message)}</div>`;
    }
}

async function loadRuntimeDashboard() {
    if (!isBackendOnline) {
        renderRuntimeDashboardData(DEMO_STATE.runtimeStats, DEMO_STATE.runtimeEvents);
        return;
    }
    try {
        const statsRes = await fetch(`${API_BASE}/runtime/stats`);
        const stats = await statsRes.json();

        const eventsRes = await fetch(`${API_BASE}/runtime/events?limit=25`);
        const eventsData = await eventsRes.json();
        const events = eventsData.events || [];
        renderRuntimeDashboardData(stats, events);
    } catch (e) {
        renderRuntimeDashboardData(DEMO_STATE.runtimeStats, DEMO_STATE.runtimeEvents);
    }
}

function renderRuntimeDashboardData(stats, events) {
    if ($('runtime-total-events')) $('runtime-total-events').textContent = stats.total_events || 0;
    if ($('runtime-blocked-events')) $('runtime-blocked-events').textContent = stats.blocked || 0;
    if ($('runtime-suspicious-events')) $('runtime-suspicious-events').textContent = stats.suspicious || 0;
    if ($('runtime-sql-injection')) $('runtime-sql-injection').textContent = stats.sql_injection || 0;
    if ($('runtime-xss')) $('runtime-xss').textContent = stats.xss || 0;
    if ($('runtime-rate-abuse')) $('runtime-rate-abuse').textContent = stats.rate_abuse || 0;

    const listContainer = $('runtime-events-list');
    if (!listContainer) return;

    if (!events || events.length === 0) {
        listContainer.innerHTML = '<div class="empty-state">No runtime security events recorded yet. Send requests through the protected proxy to monitor live traffic.</div>';
        return;
    }

    let html = '<div class="events-list">';
    events.forEach(event => {
        const actionClass = event.action === 'BLOCKED' ? 'danger' :
                          event.action === 'THROTTLED' ? 'warning' : 'info';
        html += `<div class="event-item ${actionClass}">
            <div class="event-header">
                <span class="event-type">${escapeHtml(event.event_type)}</span>
                <span class="event-action">${escapeHtml(event.action)}</span>
                <span class="event-time">${event.timestamp ? new Date(event.timestamp).toLocaleTimeString() : ''}</span>
            </div>
            ${event.endpoint ? `<div class="event-endpoint">Endpoint: ${escapeHtml(event.endpoint)}</div>` : ''}
            ${event.evidence ? `<div class="event-evidence">${escapeHtml(event.evidence)}</div>` : ''}
            <div class="event-meta">
                <span>Confidence: ${escapeHtml(event.confidence || 'HIGH')}</span>
                ${event.request_id ? `<span>Request: ${escapeHtml(event.request_id)}</span>` : ''}
            </div>
        </div>`;
    });
    html += '</div>';
    listContainer.innerHTML = html;
}

function startRuntimeAutoRefresh() {
    if (runtimeRefreshInterval) clearInterval(runtimeRefreshInterval);
    runtimeRefreshInterval = setInterval(loadRuntimeDashboard, 3000);
}

// Sentinel
async function loadSentinelStatus() {
    if (!currentProjectId) {
        $('sentinel-status-value').textContent = 'No project selected';
        return;
    }

    if (!isBackendOnline) {
        $('sentinel-status-value').textContent = DEMO_STATE.sentinelEnabled ? 'Enabled (Demo)' : 'Not Integrated';
        $('sentinel-framework').textContent = 'FastAPI RASP · C++ Hyperion Engine (Demo)';
        const demoProtections = [
            { name: 'SQL Injection Guard', description: 'Blocks tautologies, UNION SELECT, and stacked queries at runtime.', enabled: DEMO_STATE.sentinelEnabled },
            { name: 'XSS & Script Shield', description: 'Detects and blocks reflected/stored script injection payloads.', enabled: DEMO_STATE.sentinelEnabled },
            { name: 'Path Traversal Lock', description: 'Prevents ../ directory escapes on file parameters.', enabled: DEMO_STATE.sentinelEnabled },
            { name: 'Rate Abuse Limiter', description: 'Throttles brute-force and credential stuffing bursts.', enabled: DEMO_STATE.sentinelEnabled }
        ];
        $('protections-list').innerHTML = `<div class="protections-grid">${demoProtections.map(protection => `
            <div class="protection-item">
                <div class="protection-name">${escapeHtml(protection.name)}</div>
                <div class="protection-description">${escapeHtml(protection.description)}</div>
                <div class="protection-status ${protection.enabled ? 'enabled' : 'disabled'}">
                    ${protection.enabled ? '✓ Enabled' : '○ Available'}
                </div>
            </div>`).join('')}</div>`;
        return;
    }

    try {
        const response = await fetch(`${API_BASE}/sentinel/${currentProjectId}/status`);
        const data = await response.json();

        $('sentinel-status-value').textContent = data.enabled ? 'Enabled' : 'Not Integrated';
        const policy = data.integration?.policy_name || 'Runtime proxy';
        const engine = data.native_engine?.available ? 'C++ Hyperion Engine active' : 'Python fallback';
        $('sentinel-framework').textContent = policy + ' · ' + engine;

        // Load protections
        const protectionsResp = await fetch(`${API_BASE}/sentinel/${currentProjectId}/protections`);
        const protectionsData = await protectionsResp.json();

        let html = '<div class="protections-grid">';
        (protectionsData.protections || []).forEach(protection => {
            html += `<div class="protection-item">
                <div class="protection-name">${escapeHtml(protection.name)}</div>
                <div class="protection-description">${escapeHtml(protection.description)}</div>
                <div class="protection-status ${protection.enabled ? 'enabled' : 'disabled'}">
                    ${protection.enabled ? '✓ Enabled' : '○ Available'}
                </div>
            </div>`;
        });
        html += '</div>';
        $('protections-list').innerHTML = html;

    } catch (e) {
        console.error('Failed to load Sentinel status:', e);
    }
}

function setupSentinel() {
    const previewBtn = $('sentinel-preview-btn');
    const enableBtn = $('sentinel-enable-btn');
    const confirmBtn = $('sentinel-confirm-btn');
    const cancelBtn = $('sentinel-cancel-btn');

    if (previewBtn) previewBtn.addEventListener('click', previewSentinelIntegration);
    if (enableBtn) enableBtn.addEventListener('click', enableSentinel);
    if (confirmBtn) confirmBtn.addEventListener('click', enableSentinel);
    if (cancelBtn) cancelBtn.addEventListener('click', () => {
        const preview = $('sentinel-preview');
        if (preview) preview.style.display = 'none';
    });
}

async function previewSentinelIntegration() {
    if (!currentProjectId) {
        showToast('Select a project first.', 'warning');
        return;
    }
    const previewEl = $('sentinel-preview');
    const contentEl = $('sentinel-preview-content');
    if (!isBackendOnline) {
        if (contentEl && previewEl) {
            contentEl.textContent = '--- a/app.py\n+++ b/app.py\n@@ -1,4 +1,6 @@\n from fastapi import FastAPI\n+from sentinel.runtime import SentinelMiddleware\n \n app = FastAPI()\n+app.add_middleware(SentinelMiddleware, policy="strict")';
            previewEl.style.display = 'block';
        }
        if ($('sentinel-enable-btn')) $('sentinel-enable-btn').disabled = false;
        return;
    }
    try {
        const res = await fetch(`${API_BASE}/sentinel/${currentProjectId}/preview`);
        const data = await res.json();
        if (contentEl && previewEl) {
            contentEl.textContent = data.patch_diff || data.preview || 'Ready to inject Sentinel RASP middleware.';
            previewEl.style.display = 'block';
        }
        if ($('sentinel-enable-btn')) $('sentinel-enable-btn').disabled = false;
    } catch (e) {
        showToast('Preview failed: ' + e.message, 'error');
    }
}

async function enableSentinel() {
    if (!currentProjectId) return;
    if (!isBackendOnline) {
        DEMO_STATE.sentinelEnabled = true;
        showToast('Sentinel RASP enabled in demo workspace!', 'success');
        loadSentinelStatus();
        checkSentinelStatus();
        loadDashboard();
        return;
    }
    try {
        const res = await fetch(`${API_BASE}/sentinel/${currentProjectId}/enable`, { method: 'POST' });
        if (res.ok) {
            showToast('Sentinel RASP enabled successfully for project!', 'success');
            loadSentinelStatus();
            checkSentinelStatus();
        } else {
            showToast('Failed to enable Sentinel.', 'error');
        }
    } catch (e) {
        showToast('Enable failed: ' + e.message, 'error');
    }
}

// Reports
function setupReports() {
    const jsonBtn = $('report-json-btn');
    const htmlBtn = $('report-html-btn');
    const pdfBtn = $('report-pdf-btn');

    if (jsonBtn) jsonBtn.addEventListener('click', () => exportReport('json'));
    if (htmlBtn) htmlBtn.addEventListener('click', () => exportReport('html'));
    if (pdfBtn) pdfBtn.addEventListener('click', () => exportReport('pdf'));
}

function downloadBlob(content, filename, mimeType) {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
}

async function exportReport(format) {
    if (!currentScanId) {
        showToast('No scan selected to export.', 'warning');
        return;
    }
    if (!isBackendOnline) {
        const reportPayload = {
            scan: DEMO_STATE.scan,
            project: DEMO_STATE.project,
            findings: DEMO_STATE.findings,
            total_findings: DEMO_STATE.findings.length
        };
        if (format === 'json') {
            downloadBlob(JSON.stringify(reportPayload, null, 2), `shipcheck-report-${DEMO_STATE.scan.id}.json`, 'application/json');
            showToast('JSON report downloaded.', 'success');
        } else if (format === 'html') {
            const rows = DEMO_STATE.findings.map(f =>
                `<tr><td>${escapeHtml(f.severity)}</td><td>${escapeHtml(f.category)}</td><td>${escapeHtml(f.title)}</td><td>${escapeHtml(f.file_path)}:${f.line_number || ''}</td><td>${escapeHtml(f.status)}</td></tr>`
            ).join('');
            const html = `<!DOCTYPE html><html><head><meta charset="utf-8"><title>Shipcheck Report</title><style>body{font-family:system-ui,sans-serif;padding:2rem;color:#0f172a}table{width:100%;border-collapse:collapse;margin-top:1rem}th,td{border:1px solid #cbd5e1;padding:0.6rem;text-align:left}th{background:#f1f5f9}</style></head><body><h1>Shipcheck Security Report</h1><p>Project: ${escapeHtml(DEMO_STATE.project.name)}</p><table><thead><tr><th>Severity</th><th>Category</th><th>Title</th><th>Location</th><th>Status</th></tr></thead><tbody>${rows}</tbody></table></body></html>`;
            downloadBlob(html, `shipcheck-report-${DEMO_STATE.scan.id}.html`, 'text/html');
            showToast('HTML report downloaded.', 'success');
        } else {
            window.print();
        }
        return;
    }
    window.open(`${API_BASE}/reports/scan/${currentScanId}/export?format=${format}`, '_blank');
}

async function loadReportPreview() {
    const previewEl = $('report-preview-content');
    if (!previewEl) return;

    if (!currentScanId) {
        previewEl.innerHTML = '<div class="empty-state">No scan report selected. Run or select a scan first.</div>';
        return;
    }

    if (!isBackendOnline) {
        const demoReport = {
            scan: DEMO_STATE.scan,
            findings: DEMO_STATE.findings,
            total_findings: DEMO_STATE.findings.length
        };
        previewEl.innerHTML = `<pre style="max-height: 400px; overflow: auto; background: #1e1e2e; color: #cdd6f4; padding: 1rem; border-radius: 6px;">${escapeHtml(JSON.stringify(demoReport, null, 2))}</pre>`;
        return;
    }

    try {
        const res = await fetch(`${API_BASE}/reports/scan/${currentScanId}`);
        const data = await res.json();
        previewEl.innerHTML = `<pre style="max-height: 400px; overflow: auto; background: #1e1e2e; color: #cdd6f4; padding: 1rem; border-radius: 6px;">${escapeHtml(JSON.stringify(data, null, 2))}</pre>`;
    } catch (e) {
        previewEl.innerHTML = '<div class="error">Failed to load report preview.</div>';
    }
}

// Gemma AI & Sentinel Badges
async function checkGemmaStatus() {
    const badgeText = $('gemma-status-text');
    const badge = $('gemma-status-badge');
    if (!badgeText || !badge) return;

    if (!isBackendOnline) {
        badgeText.textContent = 'Gemma AI (Demo)';
        badge.className = 'hindsight-badge configured';
        return;
    }

    try {
        const response = await fetch(`${API_BASE}/health`);
        if (response.ok) {
            badgeText.textContent = 'Gemma AI Security';
            badge.className = 'hindsight-badge connected';
        } else {
            badgeText.textContent = 'Gemma Offline';
            badge.className = 'hindsight-badge offline';
        }
    } catch (e) {
        badgeText.textContent = 'Gemma AI (Demo)';
        badge.className = 'hindsight-badge configured';
    }
}

async function checkSentinelStatus() {
    const badgeText = $('sentinel-status-text');
    const badge = $('sentinel-status-badge');
    if (!badgeText || !badge) return;

    if (!isBackendOnline) {
        if (DEMO_STATE.sentinelEnabled) {
            badgeText.textContent = 'Sentinel Active (Demo)';
            badge.className = 'sentinel-badge connected';
        } else {
            badgeText.textContent = 'Sentinel RASP';
            badge.className = 'sentinel-badge';
        }
        return;
    }

    if (!currentProjectId) {
        badgeText.textContent = 'Sentinel RASP';
        return;
    }

    try {
        const response = await fetch(`${API_BASE}/sentinel/${currentProjectId}/status`);
        const data = await response.json();
        if (data.enabled) {
            badgeText.textContent = 'Sentinel Active';
            badge.className = 'sentinel-badge connected';
        } else {
            badgeText.textContent = 'Sentinel RASP';
            badge.className = 'sentinel-badge';
        }
    } catch (e) {
        badgeText.textContent = 'Sentinel RASP';
    }
}

// History
async function loadHistory() {
    const container = $('history-list');
    if (!container) return;

    if (!currentProjectId) {
        container.innerHTML = '<div class="empty-state">Select a project to view its scan history.</div>';
        return;
    }

    if (!isBackendOnline) {
        const history = [DEMO_STATE.scan];
        container.innerHTML = history.map(h => `
            <div class="history-item" style="padding: 1rem; background: rgba(255,255,255,0.03); border-radius: 6px; margin-bottom: 0.75rem; display: flex; justify-content: space-between; align-items: center;">
                <div>
                    <strong>Scan #${escapeHtml(h.id)}</strong>
                    <div style="font-size: 0.85rem; color: var(--text-muted);">${new Date(h.created_at).toLocaleString()}</div>
                </div>
                <div style="display: flex; gap: 1rem; align-items: center;">
                    <span class="badge status-fixed">${escapeHtml(h.status)}</span>
                    <button class="btn btn-sm btn-secondary" onclick="viewHistoricScan('${escapeHtml(h.id)}')">View Report</button>
                </div>
            </div>
        `).join('');
        return;
    }

    try {
        const response = await fetch(`${API_BASE}/projects/${currentProjectId}/dashboard`);
        const data = await response.json();
        const history = data.scan_history || [];

        if (history.length === 0) {
            container.innerHTML = '<div class="empty-state">No scan history recorded for this project yet.</div>';
            return;
        }

        container.innerHTML = history.map(h => `
            <div class="history-item" style="padding: 1rem; background: rgba(255,255,255,0.03); border-radius: 6px; margin-bottom: 0.75rem; display: flex; justify-content: space-between; align-items: center;">
                <div>
                    <strong>Scan #${h.id.slice(0, 8)}</strong>
                    <div style="font-size: 0.85rem; color: var(--text-muted);">${new Date(h.created_at).toLocaleString()}</div>
                </div>
                <div style="display: flex; gap: 1rem; align-items: center;">
                    <span class="badge ${h.status === 'completed' ? 'success' : 'warning'}">${h.status}</span>
                    <button class="btn btn-sm btn-secondary" onclick="viewHistoricScan('${h.id}')">View Report</button>
                </div>
            </div>
        `).join('');
    } catch (e) {
        container.innerHTML = '<div class="empty-state error">Failed to load scan history.</div>';
    }
}

function viewHistoricScan(scanId) {
    currentScanId = scanId;
    showSection('findings');
    loadFindings();
}

// Actions
async function acknowledgeFinding(findingId) {
    if (!isBackendOnline) {
        const f = DEMO_STATE.findings.find(item => item.id === findingId);
        if (f) f.status = 'acknowledged';
        showToast('Finding acknowledged.', 'info');
        loadFindings();
        return;
    }
    try {
        await fetch(`${API_BASE}/reports/findings/${findingId}/status`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ status: 'acknowledged' })
        });
        showToast('Finding acknowledged.', 'info');
        loadFindings();
    } catch (e) {
        showToast('Failed to acknowledge finding.', 'error');
    }
}

async function selectProject(projectId) {
    clearInterval(scanInterval);
    currentProjectId = projectId;
    currentScanId = null;
    currentScanProjectId = null;
    showSection('dashboard');
}

function setupDataClear() {
    const clearBtn = $('clear-data-btn');
    if (!clearBtn) return;
    clearBtn.addEventListener('click', async () => {
        const confirmed = await showConfirm(
            'Clear All Shipcheck Data',
            'Are you sure you want to delete all projects, scans, and finding data? This action cannot be undone.'
        );
        if (!confirmed) return;

        if (!isBackendOnline) {
            DEMO_STATE.findings.forEach(f => { f.status = 'open'; });
            DEMO_STATE.sentinelEnabled = false;
            showToast('Demo workspace reset to initial state.', 'info');
            loadDashboard();
            loadProjects();
            return;
        }

        try {
            const res = await fetch(`${API_BASE}/projects/clear-all`, { method: 'DELETE' });
            if (res.ok) {
                currentProjectId = null;
                currentScanId = null;
                clearDashboard();
                loadProjects();
                showToast('All Shipcheck data cleared.', 'success');
            } else {
                showToast('Failed to clear data from server: ' + res.statusText, 'error');
            }
        } catch (e) {
            showToast('Error clearing data: ' + e.message, 'error');
        }
    });
}

function escapeHtml(text) {
    if (!text) return '';
    const div = document.createElement('div');
    div.textContent = String(text);
    return div.innerHTML;
}
