/* ═══════════════════════════════════════════════════════
   OC-O CONTROL CENTER — Interactive Engine
   Toggle-aware agent simulation & HUD data flow
   ═══════════════════════════════════════════════════════ */

(function () {
    'use strict';

    // ─── UI References ────────────────────────────────────
    const $ = id => document.getElementById(id);
    const hudClock = $('hudClock');
    const uptimeCounter = $('uptimeCounter');
    const auditLog = $('auditLog');
    const gateTerminal = $('gateTerminal');
    const deployBtn = $('deployBtn');
    const objectiveInput = $('objectiveInput');
    const finalOutput = $('finalOutput');
    const matrixStats = $('matrixStats');
    const secGatesLabel = $('secGatesLabel');
    const vpnStatus = $('vpnStatus');
    const clearLogBtn = $('clearLogBtn');

    // ─── Feature Toggles (live state) ─────────────────────
    const toggles = {
        gate1: $('toggleGate1'),
        gate2: $('toggleGate2'),
        sanitize: $('toggleSanitize'),
        vpn: $('toggleVPN'),
        audit: $('toggleAudit'),
        parallel: $('toggleParallel'),
        strict: $('toggleStrict')
    };

    function isOn(key) { return toggles[key] && toggles[key].checked; }

    // Log toggle changes
    Object.entries(toggles).forEach(([key, el]) => {
        if (!el) return;
        el.addEventListener('change', () => {
            const state = el.checked ? 'ENABLED' : 'DISABLED';
            addLog('TOGGLE', `${key.toUpperCase()} → ${state}`, 'type-toggle');

            // Live UI updates
            if (key === 'vpn') vpnStatus.textContent = el.checked ? 'VPN: ACTIVE' : 'VPN: OFF';
            if (key === 'gate1' || key === 'gate2') {
                const g1 = isOn('gate1'), g2 = isOn('gate2');
                secGatesLabel.textContent = (g1 && g2) ? 'FAIL-CLOSED' : (g1 || g2) ? 'PARTIAL' : 'OPEN';
                secGatesLabel.style.color = (g1 && g2) ? '#ff3c3c' : (g1 || g2) ? '#ffb800' : '#00ff88';
            }
            if (key === 'audit') {
                const bar = $('barAudit');
                if (bar) bar.style.width = el.checked ? '100%' : '0%';
            }
        });
    });

    // ─── State ────────────────────────────────────────────
    let startTime = Date.now();
    let isDeploying = false;
    let runCount = 0;

    const agents = {
        brain: { el: $('agent-brain'), name: 'BRAIN_AGENT' },
        research: { el: $('agent-research'), name: 'RESEARCH_W_01' },
        code: { el: $('agent-code'), name: 'CODE_W_01' },
        security: { el: $('agent-security'), name: 'SECURITY_W_01' },
        data: { el: $('agent-data'), name: 'DATA_W_01' },
        validation: { el: $('agent-validation'), name: 'VALIDATION_W_01' }
    };

    // ─── Clock & Uptime ──────────────────────────────────
    function tick() {
        const now = new Date();
        hudClock.textContent = now.toTimeString().split(' ')[0];
        const up = Math.floor((Date.now() - startTime) / 1000);
        uptimeCounter.textContent = [
            String(Math.floor(up / 3600)).padStart(2, '0'),
            String(Math.floor((up % 3600) / 60)).padStart(2, '0'),
            String(up % 60).padStart(2, '0')
        ].join(':');
        requestAnimationFrame(tick);
    }
    tick();

    // ─── Logging ─────────────────────────────────────────
    function addLog(type, msg, cls = '') {
        if (type !== 'TOGGLE' && type !== 'ERROR' && !isOn('audit')) return; // skip if audit off
        const entry = document.createElement('div');
        entry.className = 'log-entry';
        const t = new Date().toTimeString().split(' ')[0];
        const typeClass = cls || (
            type === 'SYSTEM' ? 'type-system' :
                type.startsWith('GATE') ? 'type-gate' :
                    type === 'BRAIN' ? 'type-brain' :
                        type === 'TOGGLE' ? 'type-toggle' : 'type-worker'
        );
        entry.innerHTML = `<span class="log-time">${t}</span><span class="log-type ${typeClass}">[${type}]</span><span class="log-msg">${msg}</span>`;
        auditLog.prepend(entry);
        // Keep max 80 entries
        while (auditLog.children.length > 80) auditLog.removeChild(auditLog.lastChild);
    }

    function termLine(text, cls = '') {
        const d = document.createElement('div');
        d.className = `terminal-line ${cls}`;
        d.textContent = `> ${text}`;
        gateTerminal.appendChild(d);
        gateTerminal.scrollTop = gateTerminal.scrollHeight;
    }

    clearLogBtn.addEventListener('click', () => { auditLog.innerHTML = ''; addLog('SYSTEM', 'AUDIT_LOG_CLEARED'); });

    // ─── Agent State ─────────────────────────────────────
    function setAgent(key, state, task) {
        const a = agents[key];
        if (!a || !a.el) return;
        const statusEl = a.el.querySelector('.agent-status');
        const taskEl = a.el.querySelector('.agent-task');
        a.el.classList.remove('active-agent', 'complete-agent', 'disabled-agent');
        statusEl.className = 'agent-status';

        if (state === 'ACTIVE') {
            a.el.classList.add('active-agent');
            statusEl.classList.add('status-active');
            statusEl.textContent = 'ACTIVE';
        } else if (state === 'SCANNING') {
            a.el.classList.add('active-agent');
            statusEl.classList.add('status-scanning');
            statusEl.textContent = 'SCANNING';
        } else if (state === 'DONE') {
            a.el.classList.add('complete-agent');
            statusEl.classList.add('status-done');
            statusEl.textContent = 'DONE';
        } else if (state === 'DISABLED') {
            a.el.classList.add('disabled-agent');
            statusEl.classList.add('status-idle');
            statusEl.textContent = 'OFF';
        } else {
            statusEl.classList.add('status-idle');
            statusEl.textContent = 'IDLE';
        }
        if (task) taskEl.textContent = task;
    }

    function resetAllAgents() {
        Object.keys(agents).forEach(k => setAgent(k, 'IDLE', 'WAITING'));
        setAgent('brain', 'ACTIVE', 'ORCHESTRATING');
    }

    // ─── Simulation Engine ───────────────────────────────
    async function deploy(objective) {
        if (isDeploying) return;
        isDeploying = true;
        runCount++;
        deployBtn.disabled = true;
        deployBtn.classList.add('processing');
        deployBtn.querySelector('span').textContent = 'EXECUTING...';
        matrixStats.innerHTML = '<span>WORKERS: 6</span><span>STATE: COORDINATING</span>';
        finalOutput.innerHTML = '<div class="placeholder-text">PROCESSING...</div>';

        const sid = Math.random().toString(16).slice(2, 10);
        addLog('SYSTEM', `NEW_SESSION SID:${sid} RUN:${runCount}`);

        // 1. Brain decomposes
        setAgent('brain', 'ACTIVE', 'DECOMPOSING...');
        addLog('BRAIN', 'OBJECTIVE_RECEIVED → DECOMPOSING');
        termLine('BRAIN: Analyzing objective structure...', 'sys-line');
        await wait(1000);

        // 2. Gate 1: PII Detection
        if (isOn('gate1')) {
            setAgent('security', 'SCANNING', 'GATE_1_SCANNING...');
            termLine('GATE_1: Scanning for sensitive patterns...', '');
            addLog('GATE-1', 'PII_SCAN_INITIATED');
            await wait(800);

            const hasSensitive = /sk-|password|secret|api.?key|\d{3}-\d{2}-\d{4}/i.test(objective);
            if (hasSensitive) {
                termLine('GATE_1: ⚠ SENSITIVE_DATA_DETECTED → REDACTING', 'warn-line');
                addLog('GATE-1', 'SENSITIVE_DATA_DETECTED: REDACTING');
                await wait(500);
                termLine('GATE_1: Tokens sanitized → SAFE', 'ok-line');
                addLog('GATE-1', 'REDACTION_COMPLETE');
            } else {
                termLine('GATE_1: CONTENT_CLEAN ✓', 'ok-line');
                addLog('GATE-1', 'CONTENT_CLEAN');
            }
        } else {
            termLine('GATE_1: BYPASSED (toggle OFF)', 'warn-line');
            addLog('GATE-1', 'BYPASSED_BY_OPERATOR');
        }
        await wait(300);

        // 3. Gate 2: Policy
        if (isOn('gate2')) {
            termLine('GATE_2: Verifying policy rules...', '');
            addLog('GATE-2', 'POLICY_CHECK_INITIATED');
            await wait(600);

            if (isOn('strict')) {
                termLine('GATE_2: STRICT_MODE → Full verification', 'ok-line');
                addLog('GATE-2', 'STRICT_POLICY_VERIFIED: APPROVED');
            } else {
                termLine('GATE_2: RELAXED_MODE → Basic check', 'sys-line');
                addLog('GATE-2', 'BASIC_POLICY_VERIFIED: APPROVED');
            }
        } else {
            termLine('GATE_2: BYPASSED (toggle OFF)', 'warn-line');
            addLog('GATE-2', 'BYPASSED_BY_OPERATOR');
        }
        await wait(300);

        // 4. Sanitizer
        if (isOn('sanitize')) {
            termLine('SANITIZER: Stripping metadata...', '');
            addLog('SANITIZE', 'METADATA_STRIPPED');
            await wait(400);
        } else {
            termLine('SANITIZER: BYPASSED (toggle OFF)', 'warn-line');
        }

        // 5. Workers
        addLog('BRAIN', 'DISPATCHING_WORKERS');
        termLine('BRAIN: Dispatching workers...', 'sys-line');

        const workerDelay = isOn('parallel') ? 200 : 1000;

        // Research
        setAgent('research', 'ACTIVE', 'GATHERING_DATA...');
        addLog('RESEARCH', `TASK_START: ${sid}-R1`);
        await wait(isOn('parallel') ? 1200 : 2000);
        setAgent('research', 'DONE', 'DATA_ACQUIRED');
        addLog('RESEARCH', `TASK_DONE: ${sid}-R1`);

        // Code
        setAgent('code', 'ACTIVE', 'GENERATING...');
        addLog('CODE', `TASK_START: ${sid}-C1`);
        await wait(isOn('parallel') ? 1500 : 2500);
        setAgent('code', 'DONE', 'CODE_READY');
        addLog('CODE', `TASK_DONE: ${sid}-C1`);

        // Security
        setAgent('security', 'ACTIVE', 'VULN_SCAN...');
        addLog('SECURITY', `TASK_START: ${sid}-S1`);
        await wait(isOn('parallel') ? 800 : 1500);
        setAgent('security', 'DONE', 'SCAN_COMPLETE');
        addLog('SECURITY', `TASK_DONE: ${sid}-S1`);

        // Data
        setAgent('data', 'ACTIVE', 'TRANSFORMING...');
        addLog('DATA', `TASK_START: ${sid}-D1`);
        await wait(isOn('parallel') ? 600 : 1200);
        setAgent('data', 'DONE', 'DATA_READY');
        addLog('DATA', `TASK_DONE: ${sid}-D1`);

        // 6. Validation
        setAgent('validation', 'ACTIVE', 'CROSS_CHECKING...');
        addLog('VALIDATION', 'INTEGRITY_CHECK_RUNNING');
        await wait(1000);
        setAgent('validation', 'DONE', 'VERIFIED');
        addLog('VALIDATION', 'INTEGRITY_VERIFIED ✓');

        // 7. Synthesis
        setAgent('brain', 'ACTIVE', 'SYNTHESIZING...');
        termLine('BRAIN: Merging worker outputs...', 'sys-line');
        await wait(800);

        const gatesUsed = [isOn('gate1') ? 'PII' : null, isOn('gate2') ? 'POLICY' : null, isOn('sanitize') ? 'SANITIZE' : null].filter(Boolean).join(', ') || 'NONE';
        const confidence = isOn('strict') ? '0.99' : '0.92';

        const output = [
            `OBJECTIVE_COMPLETE [SID: ${sid}]`,
            `${'─'.repeat(40)}`,
            `WORKERS_ENGAGED  : 5`,
            `PARALLEL_MODE    : ${isOn('parallel') ? 'ON' : 'OFF'}`,
            `SECURITY_GATES   : ${gatesUsed}`,
            `STRICT_MODE      : ${isOn('strict') ? 'ON' : 'OFF'}`,
            `VPN_ENFORCED     : ${isOn('vpn') ? 'YES' : 'NO'}`,
            `AUDIT_LOGGED     : ${isOn('audit') ? 'YES' : 'NO'}`,
            `FINAL_CONFIDENCE : ${confidence}`,
            ``,
            `Objective: "${objective.substring(0, 50)}${objective.length > 50 ? '...' : ''}"`,
            ``,
            `All worker outputs have been synthesized,`,
            `sanitized, and cryptographically logged.`
        ].join('\n');

        finalOutput.innerHTML = `<pre>${output}</pre>`;
        addLog('SYSTEM', `EXECUTION_COMPLETE SHA256:${sid}...`);
        termLine('COMPLETE: All outputs merged and hashed.', 'ok-line');

        matrixStats.innerHTML = '<span>WORKERS: 6</span><span>STATE: COMPLETE ✓</span>';
        setAgent('brain', 'DONE', 'SYNTHESIS_COMPLETE');

        // Update progress bars
        $('barBrain').style.width = '12%';
        setTimeout(() => { $('barBrain').style.width = '42%'; }, 3000);

        isDeploying = false;
        deployBtn.disabled = false;
        deployBtn.classList.remove('processing');
        deployBtn.querySelector('span').textContent = 'DEPLOY_AGENTS';
    }

    function wait(ms) { return new Promise(r => setTimeout(r, ms)); }

    // ─── Events ──────────────────────────────────────────
    deployBtn.addEventListener('click', () => {
        const obj = objectiveInput.value.trim();
        if (!obj) { addLog('ERROR', 'EMPTY_OBJECTIVE_REJECTED'); return; }
        resetAllAgents();
        deploy(obj);
    });

    objectiveInput.addEventListener('keydown', e => {
        if (e.ctrlKey && e.key === 'Enter') deployBtn.click();
    });

    // ─── Boot Sequence ───────────────────────────────────
    (function boot() {
        const steps = [
            [0, 'SYSTEM', 'KERNEL_LOADED'],
            [300, 'SYSTEM', 'SECURITY_LAYER_INIT'],
            [500, 'SYSTEM', 'GATE_1: PII_PATTERNS_LOADED (13 regex)'],
            [700, 'SYSTEM', 'GATE_2: POLICY_ENGINE_ACTIVE'],
            [900, 'SYSTEM', 'WORKER_POOL_READY: 6_INSTANCES'],
            [1100, 'SYSTEM', 'BRAIN_ORCHESTRATOR_ONLINE'],
            [1300, 'SYSTEM', 'ALL_SYSTEMS_NOMINAL ✓'],
        ];
        steps.forEach(([delay, type, msg]) => setTimeout(() => addLog(type, msg), delay));

        const termSteps = [
            [200, 'SYS_BOOT: Security layer initializing...', 'sys-line'],
            [600, 'GATE_1: 13 sensitive patterns loaded', ''],
            [800, 'GATE_2: Policy engine ACTIVE', ''],
            [1000, 'VPN_MONITOR: Network adapter check → OK', 'ok-line'],
            [1200, 'WORKER_POOL: 6 agents standing by', 'ok-line'],
            [1400, 'READY FOR OBJECTIVE INGESTION ████████', 'ok-line'],
        ];
        termSteps.forEach(([delay, text, cls]) => setTimeout(() => termLine(text, cls), delay));
    })();

    console.log('%c OC-O %c Control Center Online ',
        'background:#00f2ff;color:#05070a;padding:4px 8px;font-family:monospace;font-weight:bold;',
        'background:#05070a;color:#00f2ff;padding:4px 8px;font-family:monospace;'
    );

})();
