document.addEventListener("DOMContentLoaded", () => {
    let latestOverview = null;
    let selectedTriageFile = null;

    function esc(val) {
        return String(val ?? "")
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;")
            .replace(/'/g, "&#39;");
    }

    function showToast(msg) {
        const toast = document.getElementById("ps-toast");
        if (!toast) return;
        toast.textContent = msg;
        toast.classList.remove("hidden");
        setTimeout(() => toast.classList.add("hidden"), 2800);
    }

    function getSessionKeys() {
        try {
            return JSON.parse(sessionStorage.getItem("ps_sentinel_keys") || "{}");
        } catch {
            return {};
        }
    }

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

    /* Stealth 5-click diamond logo trigger */
    let logoClicks = 0, logoTimer = null;
    const logoMark = document.getElementById("ps-logo-mark");
    if (logoMark) {
        logoMark.addEventListener("click", () => {
            logoClicks += 1;
            clearTimeout(logoTimer);
            logoTimer = setTimeout(() => { logoClicks = 0; }, 1400);
            if (logoClicks >= 5) {
                logoClicks = 0;
                showToast("P·S CORE // STEALTH SIGNATURE ACTIVE");
            }
        });
    }

    /* Tab Switching + Alt+1..7 Shortcuts */
    const tabBtns = Array.from(document.querySelectorAll(".tab-btn"));
    function activateTab(tabId) {
        tabBtns.forEach(b => b.classList.toggle("active", b.dataset.tab === tabId));
        document.querySelectorAll(".tab-panel").forEach(p => p.classList.toggle("active", p.id === tabId));
    }
    tabBtns.forEach(btn => btn.addEventListener("click", () => activateTab(btn.dataset.tab)));
    document.addEventListener("keydown", e => {
        if (e.altKey && e.key >= "1" && e.key <= "7") {
            const btn = tabBtns[Number(e.key) - 1];
            if (btn) activateTab(btn.dataset.tab);
        }
    });

    /* Health & Session API Keys Modal */
    const healthModal = document.getElementById("health-modal");
    async function runHealthCheck() {
        const list = document.getElementById("health-feed-list");
        list.innerHTML = `<span class="muted">Pinging external intelligence feeds...</span>`;
        try {
            const res = await fetch("/api/health", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ api_keys: getSessionKeys() })
            });
            const d = await res.json();
            list.innerHTML = Object.entries(d.feeds || {}).map(([name, st]) =>
                `<span class="tag ${st.online ? 'badge-ok' : 'badge-danger'}">${esc(name)}: ${st.online ? 'ONLINE' : 'OFFLINE'}</span>`
            ).join("");
        } catch {
            list.innerHTML = `<span class="badge-danger">Health check failed.</span>`;
        }
    }

    document.getElementById("btn-open-health").addEventListener("click", () => {
        const k = getSessionKeys();
        document.getElementById("key-otx").value = k.OTX_API_KEY || "";
        document.getElementById("key-abuse").value = k.ABUSEIPDB_API_KEY || "";
        document.getElementById("key-urlhaus").value = k.URLHAUS_AUTH_KEY || "";
        document.getElementById("key-mb").value = k.MALWAREBAZAAR_KEY || "";
        document.getElementById("key-vt").value = k.VT_API_KEY || "";
        healthModal.classList.remove("hidden");
        runHealthCheck();
    });
    document.getElementById("btn-close-health").addEventListener("click", () => healthModal.classList.add("hidden"));
    document.getElementById("btn-ping-feeds").addEventListener("click", runHealthCheck);
    document.getElementById("btn-save-keys").addEventListener("click", () => {
        const keys = {
            OTX_API_KEY: document.getElementById("key-otx").value.trim(),
            ABUSEIPDB_API_KEY: document.getElementById("key-abuse").value.trim(),
            URLHAUS_AUTH_KEY: document.getElementById("key-urlhaus").value.trim(),
            MALWAREBAZAAR_KEY: document.getElementById("key-mb").value.trim(),
            VT_API_KEY: document.getElementById("key-vt").value.trim(),
        };
        sessionStorage.setItem("ps_sentinel_keys", JSON.stringify(keys));
        showToast("Session API keys saved.");
        healthModal.classList.add("hidden");
    });

    /* Phishing Sub-Toggle (URL / EML / Batch) */
    document.querySelectorAll(".sub-btn").forEach(btn => {
        btn.addEventListener("click", () => {
            document.querySelectorAll(".sub-btn").forEach(b => b.classList.remove("active"));
            btn.classList.add("active");
            const mode = btn.dataset.mode;
            document.getElementById("form-phish-url").classList.toggle("hidden", mode !== "url");
            document.getElementById("form-phish-eml").classList.toggle("hidden", mode !== "email");
            document.getElementById("form-phish-batch").classList.toggle("hidden", mode !== "batch");
        });
    });

    /* Drag & Drop .EML Reader */
    const emlDrop = document.getElementById("eml-dropzone");
    const emlInput = document.getElementById("eml-file");
    function readEml(file) {
        if (!file) return;
        document.getElementById("eml-filename").textContent = `Loaded: ${file.name}`;
        const reader = new FileReader();
        reader.onload = ev => { document.getElementById("phish-eml-input").value = ev.target.result; };
        reader.readAsText(file);
    }
    emlDrop.addEventListener("click", () => emlInput.click());
    emlInput.addEventListener("change", e => readEml(e.target.files[0]));
    emlDrop.addEventListener("dragover", e => { e.preventDefault(); emlDrop.classList.add("dragover"); });
    emlDrop.addEventListener("dragleave", () => emlDrop.classList.remove("dragover"));
    emlDrop.addEventListener("drop", e => { e.preventDefault(); emlDrop.classList.remove("dragover"); readEml(e.dataTransfer.files[0]); });

    /* Drag & Drop File Triage Selector */
    const fileDrop = document.getElementById("file-dropzone");
    const fileInput = document.getElementById("triage-file-input");
    function setTriageFile(file) {
        if (!file) return;
        selectedTriageFile = file;
        document.getElementById("triage-filename").textContent = `Selected: ${file.name} (${(file.size / 1024).toFixed(1)} KB)`;
    }
    fileDrop.addEventListener("click", () => fileInput.click());
    fileInput.addEventListener("change", e => setTriageFile(e.target.files[0]));
    fileDrop.addEventListener("dragover", e => { e.preventDefault(); fileDrop.classList.add("dragover"); });
    fileDrop.addEventListener("dragleave", () => fileDrop.classList.remove("dragover"));
    fileDrop.addEventListener("drop", e => { e.preventDefault(); fileDrop.classList.remove("dragover"); setTriageFile(e.dataTransfer.files[0]); });

    /* Password Show/Hide + CSPRNG Passphrase Generator */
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

    /* Shared POST Helper */
    async function postJSON(endpoint, payload, boxId) {
        const box = document.getElementById(boxId);
        box.classList.remove("hidden");
        box.innerHTML = `<p class="muted">Running PS-SENTINEL telemetry pipeline...</p>`;
        try {
            const res = await fetch(endpoint, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ ...payload, api_keys: getSessionKeys() })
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

    /* TAB 00: Unified Full Target Sweep */
    document.getElementById("form-sweep").addEventListener("submit", async e => {
        e.preventDefault();
        const target = document.getElementById("sweep-target").value;
        const d = await postJSON("/api/sweep", { target }, "result-sweep");
        if (!d) return;

        const color = d.trust_score >= 78 ? "#10b981" : d.trust_score >= 50 ? "#f59e0b" : "#f43f5e";
        document.getElementById("result-sweep").innerHTML = `
            <div class="result-hero">
                ${renderGauge(d.trust_score, d.trust_score + "%", color)}
                <div class="metric-grid">
                    <div class="metric-tile"><div class="metric-label">Overall Trust</div><div class="metric-val" style="color:${color};">${esc(d.trust_label)}</div></div>
                    <div class="metric-tile"><div class="metric-label">Web Posture</div><div class="metric-val">${d.web.grade ? esc(d.web.grade) + " (" + d.web.score + ")" : "N/A"}</div></div>
                    <div class="metric-tile"><div class="metric-label">Phishing Risk</div><div class="metric-val">${esc(d.phishing.risk_score)}/100 (${esc(d.phishing.verdict)})</div></div>
                    <div class="metric-tile"><div class="metric-label">OSINT Exposure</div><div class="metric-val">${d.osint.exposure_score !== undefined ? d.osint.exposure_score + "/100" : "N/A"}</div></div>
                </div>
            </div>
            <p class="muted">Resolved IP: <code>${esc(d.osint.resolved_ip || "N/A")}</code> &bull; TLS: <code>${esc(d.web.tls?.version || "N/A")}</code> &bull; Subdomains Discovered: <code>${d.osint.subdomains?.length || 0}</code></p>
        `;
    });

    /* MODULE 01: Web Posture + Drift Diff + PDF Export */
    document.getElementById("form-web").addEventListener("submit", async e => {
        e.preventDefault();
        const url = document.getElementById("web-url").value;
        const d = await postJSON("/api/scan/web", { url }, "result-web");
        if (!d) return;

        const color = d.score >= 80 ? "#10b981" : d.score >= 55 ? "#f59e0b" : "#f43f5e";
        let driftHtml = "";
        if (d.drift) {
            const sign = d.drift.score_delta > 0 ? "+" : "";
            driftHtml = `<div class="drift-banner"><strong>SCAN DRIFT vs. ${esc(d.drift.previous_date)}:</strong> Grade ${esc(d.drift.previous_grade)} → ${esc(d.grade)} (${sign}${d.drift.score_delta} pts)${d.drift.newly_missing_headers.length ? " | Newly Missing: " + esc(d.drift.newly_missing_headers.join(", ")) : ""}</div>`;
        }

        const box = document.getElementById("result-web");
        box.innerHTML = `
            ${driftHtml}
            <div class="result-hero">
                ${renderGauge(d.score, d.grade, color)}
                <div class="metric-grid">
                    <div class="metric-tile"><div class="metric-label">Posture Score</div><div class="metric-val" style="color:${color};">${d.score}/100</div></div>
                    <div class="metric-tile"><div class="metric-label">TLS Protocol</div><div class="metric-val">${esc(d.tls.version)}</div></div>
                    <div class="metric-tile"><div class="metric-label">Cert Expiry</div><div class="metric-val">${d.tls.days_remaining !== null ? esc(d.tls.days_remaining) + " days" : "N/A"}</div></div>
                    <div class="metric-tile"><div class="metric-label">DNS CAA / sec.txt</div><div class="metric-val">${d.caa_records.length} CAA / ${d.has_security_txt ? "Yes" : "No"}</div></div>
                </div>
            </div>
            <p class="muted" style="margin-bottom:0.6rem;"><strong>Redirect Chain:</strong> ${d.redirect_chain.map(r => `<code>${esc(r)}</code>`).join(" → ")}</p>
            <strong>Passive Security Findings:</strong>
            <ul class="finding-list">${d.findings.map(f => `<li>${esc(f)}</li>`).join("") || "<li>All passive checks passed.</li>"}</ul>
            <div class="btn-group" style="margin-top:0.85rem;">
                <button type="button" id="web-dl-pdf" class="btn-primary">Download Executive PDF</button>
                <button type="button" id="web-dl-md" class="btn-secondary">Download .MD</button>
                <button type="button" id="web-dl-json" class="btn-secondary">Download .JSON</button>
            </div>
        `;
        document.getElementById("web-dl-pdf").addEventListener("click", async () => {
            const res = await fetch("/api/report/pdf", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(d)
            });
            const blob = await res.blob();
            const isPdf = blob.type.includes("pdf");
            const urlObj = URL.createObjectURL(blob);
            const a = document.createElement("a");
            a.href = urlObj;
            a.download = isPdf ? "ps-sentinel-executive-report.pdf" : "ps-sentinel-executive-report.html";
            a.click();
            URL.revokeObjectURL(urlObj);
        });
        document.getElementById("web-dl-md").addEventListener("click", () => downloadFile("ps-sentinel-web-report.md", d.markdown_report, "text/markdown"));
        document.getElementById("web-dl-json").addEventListener("click", () => downloadFile("ps-sentinel-web-report.json", JSON.stringify(d, null, 2), "application/json"));
    });

    /* MODULE 02A: Phishing URL + ML Explainability */
    document.getElementById("form-phish-url").addEventListener("submit", async e => {
        e.preventDefault();
        const target = document.getElementById("phish-url-input").value;
        const d = await postJSON("/api/scan/phishing", { mode: "url", target }, "result-phish");
        if (!d) return;

        const color = d.verdict === "LOW RISK" ? "#10b981" : d.verdict === "SUSPICIOUS" ? "#f59e0b" : "#f43f5e";
        const factorBars = (d.top_factors || []).map(f => `
            <div class="factor-row">
                <span class="factor-name">${esc(f.feature)} (${esc(f.value)})</span>
                <div class="factor-track"><div class="factor-fill" style="width:${Math.min(100, f.impact * 3)}%;"></div></div>
                <span>${esc(f.impact)}%</span>
            </div>
        `).join("");

        document.getElementById("result-phish").innerHTML = `
            <div class="result-hero">
                ${renderGauge(d.risk_score, d.risk_score + "%", color)}
                <div class="metric-grid">
                    <div class="metric-tile"><div class="metric-label">Verdict</div><div class="metric-val" style="color:${color};">${esc(d.verdict)}</div></div>
                    <div class="metric-tile"><div class="metric-label">RF ML Prob</div><div class="metric-val">${esc(d.metrics.ml_probability)}%</div></div>
                    <div class="metric-tile"><div class="metric-label">Typosquat Match</div><div class="metric-val">${esc(d.metrics.typosquat_brand)}</div></div>
                    <div class="metric-tile"><div class="metric-label">Entropy / URLhaus</div><div class="metric-val">${esc(d.metrics.shannon_entropy)} / ${d.metrics.urlhaus_listed ? "LISTED" : "CLEAN"}</div></div>
                </div>
            </div>
            <strong>Top ML Explainability Factors:</strong>
            <div class="factor-bar-wrap">${factorBars}</div>
            <strong style="display:block; margin-top:0.85rem;">Detection Signals:</strong>
            <ul class="finding-list">${d.signals.map(s => `<li>${esc(s)}</li>`).join("")}</ul>
        `;
    });

    /* MODULE 02B: Phishing Email (.EML + MTA-STS) */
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
                    <div class="metric-tile"><div class="metric-label">MTA-STS</div><div class="metric-val" style="font-size:0.78rem;">${esc(d.dns_auth.mta_sts_record)}</div></div>
                </div>
            </div>
            <p class="muted" style="margin-bottom:0.35rem;"><strong>DMARC DNS:</strong> <code>${esc(d.dns_auth.dmarc_record)}</code></p>
            <p class="muted" style="margin-bottom:0.75rem;"><strong>SPF DNS:</strong> <code>${esc(d.dns_auth.spf_record)}</code></p>
            <strong>Forensic Findings:</strong>
            <ul class="finding-list">${d.signals.map(s => `<li>${esc(s)}</li>`).join("")}</ul>
            <strong style="display:block; margin-top:0.85rem;">Extracted Body Links:</strong>
            <ul class="finding-list">${linkHtml}</ul>
        `;
    });

    /* MODULE 02C: Bulk Batch URL Scanner + CSV Export */
    document.getElementById("form-phish-batch").addEventListener("submit", async e => {
        e.preventDefault();
        const urls = document.getElementById("phish-batch-input").value;
        const d = await postJSON("/api/scan/batch", { urls }, "result-phish");
        if (!d) return;

        const rows = d.results.map(r => {
            const cls = r.verdict === "HIGH RISK" ? "badge-danger" : r.verdict === "SUSPICIOUS" ? "badge-warn" : "badge-ok";
            return `<tr><td><code>${esc(r.indicator)}</code></td><td class="${cls}"><strong>${esc(r.verdict)}</strong></td><td>${r.risk_score}/100</td><td>${esc(r.metrics.typosquat_brand)}</td></tr>`;
        }).join("");

        document.getElementById("result-phish").innerHTML = `
            <div class="section-header">
                <p><strong>Scanned ${d.count} URLs:</strong> <span class="badge-danger">${d.high_risk} High Risk</span> &bull; <span class="badge-warn">${d.suspicious} Suspicious</span> &bull; <span class="badge-ok">${d.low_risk} Low Risk</span></p>
                <button type="button" id="btn-batch-csv" class="btn-secondary">Export CSV</button>
            </div>
            <table class="data-table">
                <thead><tr><th>URL</th><th>Verdict</th><th>Risk Score</th><th>Typosquat</th></tr></thead>
                <tbody>${rows}</tbody>
            </table>
        `;
        document.getElementById("btn-batch-csv").addEventListener("click", () => {
            const csv = ["URL,Verdict,RiskScore,MLProb,Entropy,Typosquat"]
                .concat(d.results.map(r => `"${r.indicator.replace(/"/g, '""')}",${r.verdict},${r.risk_score},${r.metrics.ml_probability},${r.metrics.shannon_entropy},${r.metrics.typosquat_brand}`))
                .join("\n");
            downloadFile("ps-sentinel-batch-triage.csv", csv, "text/csv");
        });
    });

    /* MODULE 03: OSINT + Interactive Canvas Attack-Surface Graph */
    function drawOsintGraph(canvas, graph) {
        if (!canvas || !graph || !graph.nodes.length) return;
        const ctx = canvas.getContext("2d");
        const w = canvas.width = canvas.offsetWidth || 860;
        const h = canvas.height = 340;
        ctx.clearRect(0, 0, w, h);

        const cx = w / 2, cy = h / 2;
        const pos = {};
        const outerNodes = graph.nodes.filter(n => n.id !== "root");
        pos["root"] = { x: cx, y: cy };

        outerNodes.forEach((n, idx) => {
            const angle = (idx / Math.max(1, outerNodes.length)) * Math.PI * 2 - Math.PI / 2;
            const rx = Math.min(w * 0.39, 310);
            const ry = Math.min(h * 0.38, 125);
            pos[n.id] = { x: cx + Math.cos(angle) * rx, y: cy + Math.sin(angle) * ry };
        });

        // Draw edges
        ctx.strokeStyle = "rgba(56, 189, 248, 0.35)";
        ctx.lineWidth = 1.4;
        graph.edges.forEach(([a, b]) => {
            if (!pos[a] || !pos[b]) return;
            ctx.beginPath();
            ctx.moveTo(pos[a].x, pos[a].y);
            ctx.lineTo(pos[b].x, pos[b].y);
            ctx.stroke();
        });

        const colors = { target: "#00f5d4", ip: "#38bdf8", port: "#a78bfa", cve: "#f43f5e", subdomain: "#10b981", registrar: "#f59e0b" };
        ctx.font = "11px monospace";
        ctx.textAlign = "center";

        graph.nodes.forEach(n => {
            const p = pos[n.id];
            const col = colors[n.type] || "#e2e8f0";
            ctx.beginPath();
            ctx.arc(p.x, p.y, n.id === "root" ? 13 : 8, 0, Math.PI * 2);
            ctx.fillStyle = col;
            ctx.fill();
            ctx.fillStyle = "#e2e8f0";
            ctx.fillText(n.label, p.x, p.y + (n.id === "root" ? 26 : 20));
        });
    }

    document.getElementById("form-osint").addEventListener("submit", async e => {
        e.preventDefault();
        const target = document.getElementById("osint-target").value;
        const force_refresh = document.getElementById("osint-force").checked;
        const d = await postJSON("/api/osint/lookup", { target, force_refresh }, "result-osint");
        if (!d) return;

        const color = d.exposure_score < 35 ? "#10b981" : d.exposure_score < 65 ? "#f59e0b" : "#f43f5e";
        const driftHtml = d.drift
            ? `<div class="drift-banner"><strong>OSINT DRIFT:</strong> Exposure delta ${d.drift.exposure_delta >= 0 ? "+" : ""}${d.drift.exposure_delta} | New Ports: ${d.drift.new_ports.length ? esc(d.drift.new_ports.join(", ")) : "None"} | New CVEs: ${d.drift.new_vulns.length ? esc(d.drift.new_vulns.join(", ")) : "None"}</div>`
            : "";

        document.getElementById("result-osint").innerHTML = `
            ${driftHtml}
            <div class="result-hero">
                ${renderGauge(d.exposure_score, d.exposure_score, color)}
                <div class="metric-grid">
                    <div class="metric-tile"><div class="metric-label">Resolved IP ${d.cached ? "(CACHED)" : ""}</div><div class="metric-val">${esc(d.resolved_ip)}</div></div>
                    <div class="metric-tile"><div class="metric-label">Domain Age</div><div class="metric-val">${d.rdap.age_days !== null ? esc(d.rdap.age_days) + " days" : "N/A"}</div></div>
                    <div class="metric-tile"><div class="metric-label">Registrar</div><div class="metric-val" style="font-size:0.84rem;">${esc(d.rdap.registrar)}</div></div>
                    <div class="metric-tile"><div class="metric-label">Subdomains / Ports</div><div class="metric-val">${d.subdomains.length} / ${d.infrastructure.ports.length}</div></div>
                </div>
            </div>
            <div class="graph-box"><canvas id="osint-canvas"></canvas></div>
            <div style="margin-top:0.85rem;"><strong>Open Ports:</strong>
                <div class="tag-cloud">${d.infrastructure.ports.map(p => `<span class="tag">Port ${esc(p)}</span>`).join("") || `<span class="muted">None indexed</span>`}</div>
            </div>
            <div style="margin-top:0.75rem;"><strong>Known CVEs:</strong>
                <div class="tag-cloud">${d.infrastructure.vulns.map(v => `<span class="tag badge-danger">${esc(v)}</span>`).join("") || `<span class="muted">None reported</span>`}</div>
            </div>
            <div style="margin-top:0.75rem;"><strong>CT Subdomains (crt.sh):</strong>
                <div class="tag-cloud">${d.subdomains.map(s => `<span class="tag">${esc(s)}</span>`).join("") || `<span class="muted">None discovered</span>`}</div>
            </div>
        `;
        requestAnimationFrame(() => drawOsintGraph(document.getElementById("osint-canvas"), d.graph));
    });

    /* MODULE 04: Breach & Password Checker */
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

    /* MODULE 05: Static File & Malware Hash Triage */
    document.getElementById("form-file").addEventListener("submit", async e => {
        e.preventDefault();
        const box = document.getElementById("result-file");
        if (!selectedTriageFile) {
            box.classList.remove("hidden");
            box.innerHTML = `<p class="badge-danger">Select or drop a file first.</p>`;
            return;
        }
        box.classList.remove("hidden");
        box.innerHTML = `<p class="muted">Computing SHA-256, C byte entropy, and magic-byte signatures...</p>`;

        const formData = new FormData();
        formData.append("file", selectedTriageFile);
        const k = getSessionKeys();
        if (k.MALWAREBAZAAR_KEY) formData.append("MALWAREBAZAAR_KEY", k.MALWAREBAZAAR_KEY);
        if (k.VT_API_KEY) formData.append("VT_API_KEY", k.VT_API_KEY);

        try {
            const res = await fetch("/api/triage/file", { method: "POST", body: formData });
            const d = await res.json();
            if (!res.ok) {
                box.innerHTML = `<p class="badge-danger">Error: ${esc(d.error)}</p>`;
                return;
            }
            loadOverview();
            const color = d.verdict === "LOW RISK" ? "#10b981" : d.verdict === "SUSPICIOUS" ? "#f59e0b" : "#f43f5e";
            box.innerHTML = `
                <div class="result-hero">
                    ${renderGauge(d.risk_score, d.risk_score + "%", color)}
                    <div class="metric-grid">
                        <div class="metric-tile"><div class="metric-label">Verdict</div><div class="metric-val" style="color:${color};">${esc(d.verdict)}</div></div>
                        <div class="metric-tile"><div class="metric-label">C Byte Entropy</div><div class="metric-val">${esc(d.entropy)} / 8.0</div></div>
                        <div class="metric-tile"><div class="metric-label">Magic Signature</div><div class="metric-val">${esc(d.magic_type)}</div></div>
                        <div class="metric-tile"><div class="metric-label">Ext Spoofing</div><div class="metric-val ${d.spoofed ? 'badge-danger' : 'badge-ok'}">${d.spoofed ? "DETECTED" : "NONE"}</div></div>
                    </div>
                </div>
                <p class="muted" style="margin-bottom:0.5rem;"><strong>SHA-256:</strong> <code>${esc(d.sha256)}</code></p>
                <p class="muted" style="margin-bottom:0.7rem;"><strong>Hash Intel:</strong> MB: <code>${esc(d.hash_intel.malwarebazaar)}</code> &bull; VT: <code>${esc(d.hash_intel.virustotal)}</code></p>
                <strong>Static Findings:</strong>
                <ul class="finding-list">${d.findings.map(f => `<li>${esc(f)}</li>`).join("")}</ul>
                <div style="margin-top:0.75rem;"><strong>Extracted Printable IOCs (URLs / IPs):</strong>
                    <div class="tag-cloud">${[...d.iocs.urls, ...d.iocs.ips].map(x => `<span class="tag">${esc(x)}</span>`).join("") || `<span class="muted">None found</span>`}</div>
                </div>
            `;
        } catch (err) {
            box.innerHTML = `<p class="badge-danger">Error: ${esc(err.message)}</p>`;
        }
    });

    /* MODULE 06: JWT Auditor */
    document.getElementById("form-jwt").addEventListener("submit", async e => {
        e.preventDefault();
        const token = document.getElementById("jwt-input").value;
        const d = await postJSON("/api/audit/jwt", { token }, "result-jwt");
        if (!d) return;

        const color = d.verdict === "PASS" ? "#10b981" : d.verdict === "WARNING" ? "#f59e0b" : "#f43f5e";
        document.getElementById("result-jwt").innerHTML = `
            <div class="result-hero">
                ${renderGauge(100 - d.risk_score, d.verdict, color)}
                <div class="metric-grid">
                    <div class="metric-tile"><div class="metric-label">Algorithm</div><div class="metric-val">${esc(d.alg)}</div></div>
                    <div class="metric-tile"><div class="metric-label">Signature</div><div class="metric-val">${d.has_signature ? "Present" : "UNSIGNED"}</div></div>
                    <div class="metric-tile"><div class="metric-label">Risk Score</div><div class="metric-val" style="color:${color};">${d.risk_score}/100</div></div>
                </div>
            </div>
            <strong>Security Audit Findings:</strong>
            <ul class="finding-list">${d.findings.map(f => `<li>${esc(f)}</li>`).join("")}</ul>
            <strong style="display:block; margin-top:0.85rem;">Decoded Header:</strong>
            <pre class="json-view">${esc(JSON.stringify(d.header, null, 2))}</pre>
            <strong style="display:block; margin-top:0.85rem;">Decoded Payload:</strong>
            <pre class="json-view">${esc(JSON.stringify(d.payload, null, 2))}</pre>
        `;
    });

    /* TAB 00: Live SQLite Overview */
    async function loadOverview() {
        try {
            const res = await fetch("/api/overview");
            const d = await res.json();
            latestOverview = d;

            document.getElementById("overview-kpis").innerHTML = `
                <div class="kpi-card"><div class="kpi-label">Total Audits</div><div class="kpi-value" style="color:var(--cyan);">${d.stats.total_scans}</div></div>
                <div class="kpi-card"><div class="kpi-label">Avg Web Posture</div><div class="kpi-value" style="color:var(--blue);">${d.stats.web_avg_score !== null ? d.stats.web_avg_score + "/100" : "—"}</div></div>
                <div class="kpi-card"><div class="kpi-label">High-Risk Phishing</div><div class="kpi-value" style="color:var(--danger);">${d.stats.high_risk_phish}</div></div>
                <div class="kpi-card"><div class="kpi-label">Files / JWTs Audited</div><div class="kpi-value" style="color:var(--purple);">${d.stats.file_count} / ${d.stats.jwt_count}</div></div>
            `;

            const feedItems = [
                ...d.recent_web.map(w => `<div class="log-item"><span class="badge-ok">[WEB]</span> ${esc(w.target_url)} → <strong>${esc(w.grade)} (${w.score})</strong><div class="log-meta">${esc(w.created_at)} | TLS: ${esc(w.tls_version)}</div></div>`),
                ...d.recent_phish.map(p => `<div class="log-item"><span class="${p.verdict === 'HIGH RISK' ? 'badge-danger' : 'badge-warn'}">[${esc(p.input_type)}]</span> ${esc(p.indicator)} → <strong>${esc(p.verdict)}</strong><div class="log-meta">${esc(p.created_at)} | Risk: ${p.risk_score}/100</div></div>`),
                ...d.recent_osint.map(o => `<div class="log-item"><span style="color:var(--purple);">[OSINT]</span> ${esc(o.query_target)} (${esc(o.target_type)})<div class="log-meta">${esc(o.created_at)} | Exposure: ${o.exposure_score}/100</div></div>`),
                ...d.recent_files.map(f => `<div class="log-item"><span class="badge-warn">[FILE]</span> ${esc(f.filename)} (${esc(f.magic_type)}) → <strong>${esc(f.verdict)}</strong><div class="log-meta">${esc(f.created_at)} | Risk: ${f.risk_score}/100</div></div>`)
            ];

            document.getElementById("overview-feed").innerHTML = feedItems.length
                ? feedItems.join("")
                : `<p class="muted">No telemetry recorded yet. Run a Full Target Sweep above or use tabs 01–06 (Alt+1 to Alt+7).</p>`;
        } catch (err) {
            console.error(err);
        }
    }

    document.getElementById("btn-refresh-all").addEventListener("click", loadOverview);
    document.getElementById("btn-export-json").addEventListener("click", () => {
        if (latestOverview) downloadFile("ps-sentinel-telemetry.json", JSON.stringify(latestOverview, null, 2), "application/json");
    });
    document.getElementById("btn-clear-logs").addEventListener("click", async () => {
        await fetch("/api/history", { method: "DELETE" });
        loadOverview();
    });

    loadOverview();
});
