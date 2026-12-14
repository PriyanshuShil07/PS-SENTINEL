CREATE TABLE IF NOT EXISTS web_scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_url TEXT NOT NULL,
    grade TEXT NOT NULL,
    score INTEGER NOT NULL,
    tls_version TEXT,
    missing_headers TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS phishing_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    input_type TEXT NOT NULL,
    indicator TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    verdict TEXT NOT NULL,
    details TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS osint_cache (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    query_target TEXT NOT NULL,
    target_type TEXT NOT NULL,
    exposure_score INTEGER NOT NULL,
    summary_json TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_osint_target_time
    ON osint_cache (query_target, created_at DESC);

/* Privacy-preserving metrics: stores NO password, NO hash, NO k-anonymity prefix */
CREATE TABLE IF NOT EXISTS password_audits (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    strength_label TEXT NOT NULL,
    entropy_bits REAL NOT NULL,
    pwned_count INTEGER NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);