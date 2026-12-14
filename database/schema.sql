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

CREATE TABLE IF NOT EXISTS file_triages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    filename TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    file_size INTEGER NOT NULL,
    entropy REAL NOT NULL,
    magic_type TEXT NOT NULL,
    spoofed INTEGER NOT NULL,
    risk_score INTEGER NOT NULL,
    verdict TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

/* Privacy-preserving JWT audit log: stores NO raw token or payload claims */
CREATE TABLE IF NOT EXISTS jwt_audits (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alg TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    verdict TEXT NOT NULL,
    issues_count INTEGER NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);
