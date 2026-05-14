/* AegisPay - Live Trust Score polling
   Updates the topbar widget and (if present) the dashboard signals grid
   every 5 seconds. This is what makes the demo feel "alive". */

(function () {
    const POLL_INTERVAL = 5000;
    const widget = document.getElementById('trust-widget');
    const scoreEl = document.getElementById('trust-score');
    const verdictEl = document.getElementById('trust-verdict');
    const grid = document.getElementById('signals-grid');
    const warningBox = document.getElementById('trust-warning');
    const submitBtn = document.getElementById('submit-btn');

    if (!widget || !scoreEl || !verdictEl) return;

    function setWidgetClass(verdict) {
        widget.classList.remove('warn', 'crit');
        if (verdict === 'caution') widget.classList.add('warn');
        if (verdict === 'blocked') widget.classList.add('crit');
    }

    function renderSignals(signals) {
        if (!grid) return;
        grid.innerHTML = '';
        signals.forEach(s => {
            const card = document.createElement('div');
            card.className = `signal-card signal-${s.status}`;
            card.innerHTML = `
                <div class="signal-card-name">${escapeHtml(s.name)}</div>
                <div class="signal-card-status">${s.status.toUpperCase()}</div>
                <div class="signal-card-detail">${escapeHtml(s.detail)}</div>
            `;
            grid.appendChild(card);
        });
    }

    function renderTransferWarning(data) {
        if (!warningBox) return;
        if (data.verdict === 'blocked') {
            warningBox.style.color = 'var(--blood)';
            warningBox.textContent = '// network compromised — transfers will be blocked';
            if (submitBtn) {
                submitBtn.disabled = true;
                submitBtn.style.opacity = '0.4';
                submitBtn.style.cursor = 'not-allowed';
            }
        } else if (data.verdict === 'caution') {
            warningBox.style.color = 'var(--amber)';
            warningBox.textContent = '// caution — step-up auth may be required for amounts > $200';
            if (submitBtn) {
                submitBtn.disabled = false;
                submitBtn.style.opacity = '1';
                submitBtn.style.cursor = 'pointer';
            }
        } else {
            warningBox.textContent = '';
            if (submitBtn) {
                submitBtn.disabled = false;
                submitBtn.style.opacity = '1';
                submitBtn.style.cursor = 'pointer';
            }
        }
    }

    function escapeHtml(s) {
        if (s === null || s === undefined) return '';
        return String(s)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    }

    async function poll() {
        try {
            const r = await fetch('/api/trust', { cache: 'no-store' });
            const data = await r.json();

            scoreEl.textContent = data.score;
            verdictEl.textContent = data.verdict;
            setWidgetClass(data.verdict);

            renderSignals(data.signals || []);
            renderTransferWarning(data);
        } catch (e) {
            scoreEl.textContent = 'ERR';
            verdictEl.textContent = 'offline';
        }
    }

    // initial + interval
    poll();
    setInterval(poll, POLL_INTERVAL);

    // Register service worker for PWA installability
    if ('serviceWorker' in navigator) {
        navigator.serviceWorker.register('/service-worker.js').catch(() => {});
    }
})();
