document.addEventListener("DOMContentLoaded", () => {
    let latestOverview = null;

    /* XSS-safe HTML escaping for all external target/header/email data */
    function esc(val) {
        return String(val ?? "")
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;")
            .replace(/'/g, "&#39;");
    }

    /* SVG Circular Gauge Generator */
    function renderGauge(percent, label, colorHex) {
        const clamped = Math.max(0, Math.min(100, Number(percent) || 0));
        const radius = 38;
        const circ = 2 * Math.PI * radius;
        const offset = circ - (clamped / 100) * circ;
        return `
            <div class="gauge-wrap">
                <svg viewBox="0 0 96 96">
                    <circle class="gauge-bg" cx="48" cy="48" r="${radius}"></circle>
                    <circle class="gauge-fg" cx="48" cy="48" r="${radius}"
                        stroke="${colorHex}"
                        stroke-dasharray="${circ}"
                        stroke-dashoffset="${offset}"></circle>
                </svg>
                <div class="gauge-text" style="color:${colorHex};">${esc(label)}</div>
            </div>
        `;
    }

    function downloadFile(filename, content, mimeType) {
        const blob = new Blob([content], { type: mimeType });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = filename;
        a.click();
        URL.revokeObjectURL(url);
    }

    /* Tab Switching + Keyboard Shortcuts (Alt+1 to Alt+5) */
    const tabBtns = Array.from(document.querySelectorAll(".tab-btn"));
    function activateTab(tabId) {
        tabBtns.forEach(b => b.classList.toggle("active", b.dataset.tab === tabId));
        document.querySelectorAll(".tab-panel").forEach(p => p.classList.toggle("active", p.id === tabId));
    }
    tabBtns.forEach(btn => btn.addEventListener("click", () => activateTab(btn.dataset.tab)));

    document.addEventListener("keydown", (e) => {
        if (e.altKey && e.key >= "1" && e.key <= "5") {
            const targetBtn = tabBtns[Number(e.key) - 1];
            if (targetBtn) activateTab(targetBtn.dataset.tab);
        }
    });

    /* Phishing Mode Sub-Toggle */
    document.querySelectorAll(".sub-btn").forEach(btn => {
        btn.addEventListener("click", () => {
            document.querySelectorAll(".sub-btn").forEach(b => b.classList.remove("active"));
            btn.classList.add("active");
            const isUrl = btn.dataset.mode === "url";
            document.getElementById("form-phish-url").classList.toggle("hidden", !isUrl);
            document.getElementById("form-phish-eml").classList.toggle("hidden", isUrl);
        });
    });

    /* Drag & Drop .EML File Handler */
    const dropzone = document.getElementById("eml-dropzone");
    const emlInput = document.getElementById("eml-file");
    function readEmlFile(file) {
        if (!file) return;
        document.getElementById("eml-filename").textContent = `Loaded: ${file.name}`;
        const reader = new FileReader();
        reader.onload = ev => { document.getElementById("phish-eml-input").value = ev.target.result; };
        reader.readAsText(file);
    }
    dropzone.addEventListener("click", () => emlInput.click());
    emlInput.addEventListener("change", e => readEmlFile(e.target.files[0]));
    dropzone.addEventListener("dragover", e => { e.preventDefault(); dropzone.classList.add("dragover"); });
    dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
    dropzone.addEventListener("drop", e => {
        e.preventDefault();
        dropzone.classList.remove("dragover");
        readEmlFile(e.dataTransfer.files[0]);
    });

    /* Password Visibility + Local CSPRNG Passphrase Generator */
    document.getElementById("toggle-pwd").addEventListener("click", e => {
        const input = document.getElementById("pwd-input");
        const hidden = input.type === "password";
        input.type = hidden ? "text" : "password";
        e.target.textContent = hidden ? "Hide" : "Show";
    });

    const WORDLIST = [
        "obsidian", "cipher", "vector", "quasar", "cobalt", "matrix", "zenith", "photon",
        "anchor", "falcon", "nebula", "prism", "quartz", "summit", "vortex", "beacon",
        "arctic", "canyon", "delta", "ember", "granite", "horizon", "indigo", "kinetic",
        "lantern", "meridian", "nexus", "orbital", "pioneer", "sentinel", "timber", "zephyr"
    ];
    document.getElementById("btn-gen-pass").addEventListener("click", () => {
        const buf = new Uint32Array(5);
        window.crypto.getRandomValues(buf);
        const words = Array.from(buf.slice(0, 4), n => WORDLIST[n % WORDLIST.length]);
        const num = (buf[4] % 900) + 100;
        const pass = `${words.join("-")}-${num}!`;
        const out = document.getElementById("gen-output");
        out.textContent = pass;
        out.classList.remove("hidden");
        document.getElementById("pwd-input").value = pass;
    });

    /* Shared Fetch Helper */
    async function postJSON(endpoint, payload, boxId) {
        const box = document.getElementById(boxId);
        box.classList.remove("hidden");
        box.innerHTML = `<p class="muted">Running security telemetry pipeline...</p>`;
        try {
            const res = await fetch(endpoint, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(payload)
            });
            const data = await res.json();
            if (!res.ok) {
                box.innerHTML = `<p class="badge-danger">Error: ${esc(data.error || "Request failed")}</p>`;
                return null;
            }
            loadOverview();
            return data;
        } catch (err) {
            box.innerHTML = `<p class="badge-danger">Network error: ${esc(err.message)}</p>`;
            return null;
        }
    }

    /* MODULE 1: Web Posture Scanner */
    document.getElementById("form-web").addEventListener("submit", async e => {
        e.preventDefault();
        const url = document.getElementById("web-url").value;
        const d = await postJSON("/api/scan/web", { url }, "result-web");
        if (!d) return;

        const color = d.score >= 80 ? "#10b981" : d.score >= 55 ? "#f59e0b" : "#f43f5e";
        const box = document.getElementById("result-web");
        box.innerHTML = `
            <div class="result-hero">
                ${renderGauge(d.score, d.grade, color)}
                <div class="metric-grid">
                    <div class="metric-tile"><div class="metric-label">Posture Score</div><div class="metric-val" style="color:${color};">${d.score}/100</div></div>
                    <div class="metric-tile"><div class="metric-label">TLS Protocol</div><div class="metric-val">${esc(d.tls.version)}</div></div>
                    <div class="metric-tile"><div class="metric-label">Cert Expiry</div><div class="metric-val">${d.tls.days_remaining !== null ? esc(d.tls.days_remaining) + " days" : "N/A"}</div></div>
                    <div class="metric-tile"><div class="metric-label">security.txt</div><div class="metric-val">${d.has_security_txt ? "Present" : "Missing"}</div></div>
                </div>
            </div>
            <strong>Passive Security Findings:</strong>
            <ul class="finding-list">${d.findings.map(f => `<li>${esc(f)}</li>`).join("") || "<li>All checked passive controls passed.</li>"}</ul>
            <div class="btn-group" style="margin-top:0.85rem;">
                <button type="button" id="web-copy-md" class="btn-secondary">Copy Markdown</button>
                <button type="button" id="web-dl-md" class="btn-secondary">Download .MD Report</button>
                <button type="button" id="web-dl-json" class="btn-secondary">Download .JSON</button>
            </div>
        `;
        document.getElementById("web-copy-md").addEventListener("click", ev => {
            navigator.clipboard.writeText(d.markdown_report);
            ev.target.textContent = "Copied!";
        });
        document.getElementById("web-dl-md").addEventListener("click", () => downloadFile("sentinel-x-web-report.md", d.markdown_report, "text/markdown"));
        document.getElementById("web-dl-json").addEventListener("click", () => downloadFile("sentinel-x-web-report.json", JSON.stringify(d, null, 2), "application/json"));
    });

    /* MODULE 2A: Phishing URL */
    document.getElementById("form-phish-url").addEventListener("submit", async e => {
        e.preventDefault();
        const target = document.getElementById("phish-url-input").value;
        const d = await postJSON("/api/scan/phishing", { mode: "url", target }, "result-phish");
        if (!d) return;

        const color = d.verdict === "LOW RISK" ? "#10b981" : d.verdict === "SUSPICIOUS" ? "#f59e0b" : "#f43f5e";
        document.getElementById("result-phish").innerHTML = `
            <div class="result-hero">
                ${renderGauge(d.risk_score, d.risk_score + "%", color)}
                <div class="metric-grid">
                    <div class="metric-tile"><div class="metric-label">Verdict</div><div class="metric-val" style="color:${color};">${esc(d.verdict)}</div></div>
                    <div class="metric-tile"><div class="metric-label">Shannon Entropy</div><div class="metric-val">${esc(d.metrics.shannon_entropy)} bits</div></div>
                    <div class="metric-tile"><div class="metric-label">Typosquat Match</div><div class="metric-val">${esc(d.metrics.typosquat_brand)}</div></div>
                    <div class="metric-tile"><div class="metric-label">ML / URLhaus</div><div class="metric-val">${d.metrics.ml_anomaly ? "ANOMALY" : "NORMAL"} / ${d.metrics.urlhaus_listed ? "LISTED" : "CLEAN"}</div></div>
                </div>
            </div>
            <strong>Detection Signals:</strong>
            <ul class="finding-list">${d.signals.map(s => `<li>${esc(s)}</li>`).join("")}</ul>
        `;
    });

    /* MODULE 2B: Phishing Email (.EML) */
    document.getElementById("form-phish-eml").addEventListener("submit", async e => {
        e.preventDefault();
        const raw_eml = document.getElementById("phish-eml-input").value;
        const d = await postJSON("/api/scan/phishing", { mode: "email", raw_eml }, "result-phish");
        if (!d) return;

        const color = d.verdict === "LOW RISK" ? "#10b981" : d.verdict === "SUSPICIOUS" ? "#f59e0b" : "#f43f5e";
        const linkHtml = d.extracted_urls.length
            ? d.extracted_urls.map(u => `<li>[${esc(u.verdict)} - ${u.risk_score}/100] <code>${esc(u.url)}</code></li>`).join("")
            : "<li>No HTTP/HTTPS links extracted from body.</li>";

        document.getElementById("result-phish").innerHTML = `
            <div class="result-hero">
                ${renderGauge(d.risk_score, d.risk_score + "%", color)}
                <div class="metric-grid">
                    <div class="metric-tile"><div class="metric-label">Email Verdict</div><div class="metric-val" style="color:${color};">${esc(d.verdict)}</div></div>
                    <div class="metric-tile"><div class="metric-label">Sender Domain</div><div class="metric-val">${esc(d.dns_auth.sender_domain)}</div></div>
                    <div class="metric-tile"><div class="metric-label">Received Hops</div><div class="metric-val">${esc(d.hop_count)}</div></div>
                    <div class="metric-tile"><div class="metric-label">Embedded Links</div><div class="metric-val">${d.extracted_urls.length}</div></div>
                </div>
            </div>
            <p class="muted" style="margin-bottom:0.4rem;"><strong>DMARC DNS:</strong> <code>${esc(d.dns_auth.dmarc_record)}</code></p>
            <p class="muted" style="margin-bottom:0.85rem;"><strong>SPF DNS:</strong> <code>${esc(d.dns_auth.spf_record)}</code></p>
            <strong>Forensic Findings:</strong>
            <ul class="finding-list">${d.signals.map(s => `<li>${esc(s)}</li>`).join("")}</ul>
            <strong style="display:block; margin-top:0.85rem;">Extracted Body Links:</strong>
            <ul class="finding-list">${linkHtml}</ul>
        `;
    });

    /* MODULE 3: OSINT Threat Intelligence */
    document.getElementById("form-osint").addEventListener("submit", async e => {
        e.preventDefault();
        const target = document.getElementById("osint-target").value;
        const force_refresh = document.getElementById("osint-force").checked;
        const d = await postJSON("/api/osint/lookup", { target, force_refresh }, "result-osint");
        if (!d) return;

        const color = d.exposure_score < 35 ? "#10b981" : d.exposure_score < 65 ? "#f59e0b" : "#f43f5e";
        const feedBadges = Object.entries(d.threat_feeds || {})
            .map(([k, v]) => `<span class="tag">${esc(k)}: ${esc(v)}</span>`).join("");

        document.getElementById("result-osint").innerHTML = `
            <div class="result-hero">
                ${renderGauge(d.exposure_score, d.exposure_score, color)}
                <div class="metric-grid">
                    <div class="metric-tile"><div class="metric-label">Resolved IP ${d.cached ? "(CACHED)" : ""}</div><div class="metric-val">${esc(d.resolved_ip)}</div></div>
                    <div class="metric-tile"><div class="metric-label">Domain Age</div><div class="metric-val">${d.rdap.age_days !== null ? esc(d.rdap.age_days) + " days" : "N/A"}</div></div>
                    <div class="metric-tile"><div class="metric-label">Registrar</div><div class="metric-val" style="font-size:0.86rem;">${esc(d.rdap.registrar)}</div></div>
                    <div class="metric-tile"><div class="metric-label">DNS TXT Count</div><div class="metric-val">${esc(d.dns_records.TXT_count)}</div></div>
                </div>
            </div>
            <div><strong>Open Ports (Shodan InternetDB):</strong>
                <div class="tag-cloud">${d.infrastructure.ports.map(p => `<span class="tag">Port ${esc(p)}</span>`).join("") || `<span class="muted">None indexed</span>`}</div>
            </div>
            <div style="margin-top:0.85rem;"><strong>Known CVEs:</strong>
                <div class="tag-cloud">${d.infrastructure.vulns.map(v => `<span class="tag badge-danger">${esc(v)}</span>`).join("") || `<span class="muted">None reported</span>`}</div>
            </div>
            <div style="margin-top:0.85rem;"><strong>Certificate Transparency Subdomains (crt.sh):</strong>
                <div class="tag-cloud">${d.subdomains.map(s => `<span class="tag">${esc(s)}</span>`).join("") || `<span class="muted">None discovered</span>`}</div>
            </div>
            ${feedBadges ? `<div style="margin-top:0.85rem;"><strong>External Reputation Feeds:</strong><div class="tag-cloud">${feedBadges}</div></div>` : ""}
        `;
    });

    /* MODULE 4: Breach & Password Checker */
    document.getElementById("form-pwd").addEventListener("submit", async e => {
        e.preventDefault();
        const password = document.getElementById("pwd-input").value;
        const d = await postJSON("/api/audit/password", { password }, "result-pwd");
        if (!d) return;

        const color = d.strength_label === "STRONG" ? "#10b981" : d.strength_label === "MODERATE" ? "#f59e0b" : "#f43f5e";
        const pct = d.pwned_count > 0 ? 5 : Math.min(100, Math.round((d.entropy_bits / 100) * 100));
        document.getElementById("result-pwd").innerHTML = `
            <div class="result-hero">
                ${renderGauge(pct, d.strength_label.slice(0, 6), color)}
                <div class="metric-grid">
                    <div class="metric-tile"><div class="metric-label">Adjusted Entropy</div><div class="metric-val">${esc(d.entropy_bits)} bits</div></div>
                    <div class="metric-tile"><div class="metric-label">Breach Matches</div><div class="metric-val" style="color:${d.pwned_count > 0 ? '#f43f5e' : '#10b981'};">${d.pwned_count.toLocaleString()}</div></div>
                    <div class="metric-tile"><div class="metric-label">GPU Crack Time</div><div class="metric-val">${esc(d.crack_time_est)}</div></div>
                    <div class="metric-tile"><div class="metric-label">SHA-1 Prefix Sent</div><div class="metric-val">${esc(d.k_anonymity_prefix)}*****</div></div>
                </div>
            </div>
            <p class="muted" style="margin-bottom:0.55rem;">${esc(d.hibp_status)}</p>
            <ul class="finding-list">${d.recommendations.map(r => `<li>${esc(r)}</li>`).join("")}</ul>
        `;
    });

    /* TAB 00: Load Live Overview Telemetry */
    async function loadOverview() {
        try {
            const res = await fetch("/api/overview");
            const d = await res.json();
            latestOverview = d;

            document.getElementById("overview-kpis").innerHTML = `
                <div class="kpi-card"><div class="kpi-label">Total Audits Logged</div><div class="kpi-value" style="color:var(--cyan);">${d.stats.total_scans}</div></div>
                <div class="kpi-card"><div class="kpi-label">Avg Web Posture</div><div class="kpi-value" style="color:var(--blue);">${d.stats.web_avg_score !== null ? d.stats.web_avg_score + "/100" : "—"}</div></div>
                <div class="kpi-card"><div class="kpi-label">High-Risk Phishing</div><div class="kpi-value" style="color:var(--danger);">${d.stats.high_risk_phish}</div></div>
                <div class="kpi-card"><div class="kpi-label">Compromised Passwords</div><div class="kpi-value" style="color:var(--warn);">${d.stats.compromised_pwds}</div></div>
            `;

            const feedItems = [
                ...d.recent_web.map(w => `<div class="log-item"><span class="badge-ok">[WEB]</span> ${esc(w.target_url)} → <strong>${esc(w.grade)} (${w.score})</strong><div class="log-meta">${esc(w.created_at)} | TLS: ${esc(w.tls_version)}</div></div>`),
                ...d.recent_phish.map(p => `<div class="log-item"><span class="${p.verdict === 'HIGH RISK' ? 'badge-danger' : 'badge-warn'}">[${esc(p.input_type)}]</span> ${esc(p.indicator)} → <strong>${esc(p.verdict)}</strong><div class="log-meta">${esc(p.created_at)} | Risk: ${p.risk_score}/100</div></div>`),
                ...d.recent_osint.map(o => `<div class="log-item"><span style="color:var(--purple);">[OSINT]</span> ${esc(o.query_target)} (${esc(o.target_type)})<div class="log-meta">${esc(o.created_at)} | Exposure: ${o.exposure_score}/100</div></div>`)
            ];

            document.getElementById("overview-feed").innerHTML = feedItems.length
                ? feedItems.join("")
                : `<p class="muted">No telemetry recorded yet. Use tabs 01–04 (or Alt+2 to Alt+5) to run your first audit.</p>`;
        } catch (err) {
            console.error(err);
        }
    }

    document.getElementById("btn-refresh-all").addEventListener("click", loadOverview);
    document.getElementById("btn-export-json").addEventListener("click", () => {
        if (latestOverview) downloadFile("sentinel-x-telemetry.json", JSON.stringify(latestOverview, null, 2), "application/json");
    });
    document.getElementById("btn-clear-logs").addEventListener("click", async () => {
        await fetch("/api/history", { method: "DELETE" });
        loadOverview();
    });

    loadOverview();
});