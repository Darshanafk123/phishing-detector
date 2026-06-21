import { useState, useEffect, useCallback } from "react";

const API_BASE = "http://localhost:5000/api";

// Mock API for demo (replace with real fetch when backend is running)
async function mockAnalyze({ sender, subject, body }) {
  const response = await fetch(`${API_BASE}/analyze`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ sender, subject, body }),
  });
  return await response.json();
}
  

const CLASSIFICATION_CONFIG = {
  PHISHING: { color: "#ef4444", bg: "#fef2f2", border: "#fecaca", icon: "🚨", label: "PHISHING" },
  SUSPICIOUS: { color: "#f97316", bg: "#fff7ed", border: "#fed7aa", icon: "⚠️", label: "SUSPICIOUS" },
  SAFE: { color: "#22c55e", bg: "#f0fdf4", border: "#bbf7d0", icon: "✅", label: "SAFE" },
};

const SAMPLE_EMAILS = [
  {
    label: "Phishing: PayPal Suspension",
    sender: "support@paypal-security.xyz",
    subject: "URGENT! Your PayPal account has been suspended",
    body: "Dear Customer,\n\nYour account has been suspended due to unauthorized activity. Click here immediately to verify your credentials and reactivate your account:\n\nhttp://paypal-secure-login.xyz/verify?reset=true\n\nFailure to respond within 24 hours will result in permanent account closure.\n\nPayPal Security Team",
  },
  {
    label: "Phishing: Prize Winner",
    sender: "winner@lottery-international.tk",
    subject: "Congratulations! You've Won $1,000,000",
    body: "Dear Winner,\n\nCongratulations! You have been selected as our lucky lottery winner. You have won ONE MILLION DOLLARS.\n\nTo claim your prize, provide your bank account number and social security number immediately.\n\nClick here: http://bit.ly/claim-prize-now\n\nLimited time offer - Act NOW!",
  },
  {
    label: "Legitimate: GitHub Notification",
    sender: "noreply@github.com",
    subject: "New pull request on your repository",
    body: "Hi,\n\nUser johndoe opened a pull request #42 titled 'Fix login bug' on your repository my-project.\n\nView the pull request at: https://github.com/user/my-project/pull/42\n\nYou're receiving this because you're watching this repository.\n\nGitHub",
  },
  {
    label: "Suspicious: Apple ID",
    sender: "no-reply@apple-id-support.com",
    subject: "Action Required: Verify your Apple ID",
    body: "Your Apple ID has been locked. To unlock your account, you need to verify your identity.\n\nClick here to verify: https://apple-id-login.verify-account.com\n\nIf you don't verify within 48 hours, your account may be permanently disabled.",
  },
];

function ScoreMeter({ score, classification }) {
  const cfg = CLASSIFICATION_CONFIG[classification] || CLASSIFICATION_CONFIG.SAFE;
  const circumference = 2 * Math.PI * 54;
  const offset = circumference - (score / 100) * circumference;

  return (
    <div style={{ display: "flex", flexDirection: "column", alignItems: "center", gap: 8 }}>
      <svg width="140" height="140" viewBox="0 0 140 140">
        <circle cx="70" cy="70" r="54" fill="none" stroke="#e5e7eb" strokeWidth="12" />
        <circle
          cx="70" cy="70" r="54"
          fill="none"
          stroke={cfg.color}
          strokeWidth="12"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          strokeLinecap="round"
          transform="rotate(-90 70 70)"
          style={{ transition: "stroke-dashoffset 0.8s ease, stroke 0.4s ease" }}
        />
        <text x="70" y="65" textAnchor="middle" fontSize="28" fontWeight="700" fill={cfg.color}>{score}</text>
        <text x="70" y="85" textAnchor="middle" fontSize="11" fill="#6b7280">Risk Score</text>
      </svg>
      <div style={{
        background: cfg.bg,
        border: `2px solid ${cfg.border}`,
        color: cfg.color,
        borderRadius: 8,
        padding: "6px 20px",
        fontWeight: 700,
        fontSize: 15,
        letterSpacing: 1,
      }}>
        {cfg.icon} {cfg.label}
      </div>
    </div>
  );
}

function BreakdownBar({ label, value, max = 40, color }) {
  const pct = Math.min((value / max) * 100, 100);
  return (
    <div style={{ marginBottom: 8 }}>
      <div style={{ display: "flex", justifyContent: "space-between", fontSize: 12, color: "#6b7280", marginBottom: 3 }}>
        <span style={{ textTransform: "capitalize" }}>{label}</span>
        <span style={{ fontWeight: 600, color: "#374151" }}>{value}/{max}</span>
      </div>
      <div style={{ background: "#f3f4f6", borderRadius: 4, height: 6, overflow: "hidden" }}>
        <div style={{
          width: `${pct}%`, height: "100%", borderRadius: 4,
          background: color, transition: "width 0.7s ease",
        }} />
      </div>
    </div>
  );
}

function HistoryRow({ item }) {
  const cfg = CLASSIFICATION_CONFIG[item.classification] || CLASSIFICATION_CONFIG.SAFE;
  return (
    <div style={{
      display: "flex", alignItems: "center", gap: 12,
      padding: "10px 14px", borderBottom: "1px solid #f3f4f6",
      fontSize: 13,
    }}>
      <span style={{ fontSize: 16 }}>{cfg.icon}</span>
      <div style={{ flex: 1, minWidth: 0 }}>
        <div style={{ fontWeight: 600, color: "#111827", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
          {item.subject || "(no subject)"}
        </div>
        <div style={{ color: "#9ca3af", fontSize: 11 }}>{item.sender}</div>
      </div>
      <div style={{ textAlign: "right", flexShrink: 0 }}>
        <div style={{ fontWeight: 700, color: cfg.color }}>{item.risk_score}%</div>
        <div style={{ fontSize: 10, color: cfg.color }}>{item.classification}</div>
      </div>
    </div>
  );
}

export default function PhishingDetector() {
  const [tab, setTab] = useState("scan");
  const [form, setForm] = useState({ sender: "", subject: "", body: "" });
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState(null);
  const [history, setHistory] = useState([]);
  const [stats, setStats] = useState({ total: 0, safe: 0, suspicious: 0, phishing: 0 });
  const [urlInput, setUrlInput] = useState("");
  const [urlResult, setUrlResult] = useState(null);
  const [urlLoading, setUrlLoading] = useState(false);

  const analyze = useCallback(async () => {
    setLoading(true);
    setResult(null);
    try {
      const res = await mockAnalyze(form);
      setResult(res);
      const entry = {
        subject: form.subject.slice(0, 60) + (form.subject.length > 60 ? "..." : ""),
        sender: form.sender,
        risk_score: res.risk_score,
        classification: res.classification,
        timestamp: new Date().toISOString(),
      };
      setHistory(h => [entry, ...h.slice(0, 49)]);
      setStats(s => ({
        total: s.total + 1,
        safe: s.safe + (res.classification === "SAFE" ? 1 : 0),
        suspicious: s.suspicious + (res.classification === "SUSPICIOUS" ? 1 : 0),
        phishing: s.phishing + (res.classification === "PHISHING" ? 1 : 0),
      }));
    } finally {
      setLoading(false);
    }
  }, [form]);

  const analyzeUrl = async () => {
    setUrlLoading(true);
    setUrlResult(null);
    await new Promise(r => setTimeout(r, 600));
    const url = urlInput.toLowerCase();
    const flags = [];
    let score = 0;
    if (/\d+\.\d+\.\d+\.\d+/.test(url)) { flags.push("IP-based URL"); score += 20; }
    if (/\.(xyz|tk|ml|pw|top|loan|click)/.test(url)) { flags.push("Suspicious TLD"); score += 15; }
    if (/bit\.ly|tinyurl|goo\.gl/.test(url)) { flags.push("URL shortener"); score += 10; }
    if (/(paypal|apple|google|amazon|microsoft|bank)/.test(url) && !/(paypal\.com|apple\.com|google\.com|amazon\.com|microsoft\.com)/.test(url)) {
      flags.push("Lookalike domain mimicking trusted brand"); score += 25;
    }
    if (/(login|verify|secure|account|update|confirm)/.test(url)) { flags.push(`Suspicious keyword in URL`); score += 8; }
    if (url.length > 100) { flags.push("Unusually long URL"); score += 5; }
    if (!url.startsWith("https")) { flags.push("Non-HTTPS link"); score += 8; }
    score = Math.min(score, 100);
    setUrlResult({ flags, score, is_suspicious: score > 10 });
    setUrlLoading(false);
  };

  const loadSample = (s) => {
    setForm({ sender: s.sender, subject: s.subject, body: s.body });
    setResult(null);
  };

  const styles = {
    root: {
      fontFamily: "'Inter', -apple-system, BlinkMacSystemFont, sans-serif",
      background: "#f8fafc",
      minHeight: "100vh",
      color: "#111827",
    },
    header: {
      background: "linear-gradient(135deg, #1e1b4b 0%, #312e81 50%, #1e3a5f 100%)",
      padding: "20px 28px",
      color: "white",
      display: "flex",
      alignItems: "center",
      gap: 14,
    },
    shieldIcon: {
      width: 44, height: 44,
      background: "rgba(255,255,255,0.15)",
      borderRadius: 12,
      display: "flex", alignItems: "center", justifyContent: "center",
      fontSize: 22,
      backdropFilter: "blur(4px)",
    },
    tabs: {
      display: "flex",
      background: "white",
      borderBottom: "1px solid #e5e7eb",
      padding: "0 24px",
    },
    tab: (active) => ({
      padding: "14px 20px",
      cursor: "pointer",
      fontSize: 13,
      fontWeight: active ? 600 : 400,
      color: active ? "#4f46e5" : "#6b7280",
      borderBottom: active ? "2px solid #4f46e5" : "2px solid transparent",
      background: "none",
      border: "none",
      borderBottomWidth: 2,
      borderBottomStyle: "solid",
      borderBottomColor: active ? "#4f46e5" : "transparent",
      outline: "none",
      marginBottom: -1,
    }),
    main: { padding: "24px", maxWidth: 900, margin: "0 auto" },
    card: {
      background: "white",
      borderRadius: 14,
      border: "1px solid #e5e7eb",
      overflow: "hidden",
      marginBottom: 20,
    },
    cardHeader: {
      padding: "16px 20px",
      borderBottom: "1px solid #f3f4f6",
      fontWeight: 600,
      fontSize: 14,
      color: "#374151",
      display: "flex", alignItems: "center", gap: 8,
    },
    label: {
      fontSize: 12, fontWeight: 600, color: "#374151",
      display: "block", marginBottom: 6,
    },
    input: {
      width: "100%", padding: "10px 13px",
      border: "1.5px solid #e5e7eb", borderRadius: 8,
      fontSize: 13, color: "#111827",
      background: "#ffffff",
      outline: "none", boxSizing: "border-box",
      transition: "border-color 0.2s",
      fontFamily: "inherit",
    },
    textarea: {
      width: "100%", padding: "10px 13px",
      border: "1.5px solid #e5e7eb", borderRadius: 8,
      fontSize: 13, color: "#111827",
      background: "#ffffff",
      outline: "none", boxSizing: "border-box",
      resize: "vertical", minHeight: 120,
      fontFamily: "inherit",
    },
    btn: {
      background: "linear-gradient(135deg, #4f46e5, #7c3aed)",
      color: "white", border: "none",
      padding: "11px 28px",
      borderRadius: 8,
      fontSize: 14, fontWeight: 600,
      cursor: "pointer",
      display: "flex", alignItems: "center", gap: 8,
    },
    sampleBtn: {
      background: "none",
      border: "1px solid #e5e7eb",
      borderRadius: 6,
      padding: "6px 12px",
      fontSize: 12,
      color: "#6b7280",
      cursor: "pointer",
      fontFamily: "inherit",
    },
    statCard: (color) => ({
      background: "white",
      border: `1px solid #e5e7eb`,
      borderRadius: 12,
      padding: "18px 20px",
      borderTop: `3px solid ${color}`,
      flex: 1,
    }),
  };

  const renderScan = () => (
    <div style={{ display: "grid", gridTemplateColumns: "1fr 360px", gap: 20, alignItems: "start" }}>
      <div>
        <div style={styles.card}>
          <div style={styles.cardHeader}>
            <span>🛡️</span> Email Content
            <div style={{ marginLeft: "auto", display: "flex", gap: 6, flexWrap: "wrap" }}>
              {SAMPLE_EMAILS.map((s, i) => (
                <button key={i} style={styles.sampleBtn} onClick={() => loadSample(s)}>
                  {s.label}
                </button>
              ))}
            </div>
          </div>
          <div style={{ padding: "20px", display: "flex", flexDirection: "column", gap: 14 }}>
            <div>
              <label style={styles.label}>Sender Email</label>
              <input
                style={styles.input}
                placeholder="support@example.com"
                value={form.sender}
                onChange={e => setForm(f => ({ ...f, sender: e.target.value }))}
              />
            </div>
            <div>
              <label style={styles.label}>Subject Line</label>
              <input
                style={styles.input}
                placeholder="Email subject..."
                value={form.subject}
                onChange={e => setForm(f => ({ ...f, subject: e.target.value }))}
              />
            </div>
            <div>
              <label style={styles.label}>Email Body</label>
              <textarea
                style={styles.textarea}
                placeholder="Paste the full email body here..."
                value={form.body}
                onChange={e => setForm(f => ({ ...f, body: e.target.value }))}
              />
            </div>
            <div>
              <button
                style={{ ...styles.btn, opacity: loading ? 0.7 : 1 }}
                onClick={analyze}
                disabled={loading}
              >
                {loading ? (
                  <>
                    <span style={{ display: "inline-block", animation: "spin 1s linear infinite" }}>⟳</span>
                    Analyzing...
                  </>
                ) : "🔍 Analyze Email"}
              </button>
            </div>
          </div>
        </div>
      </div>

      <div>
        {result ? (
          <>
            <div style={styles.card}>
              <div style={styles.cardHeader}>📊 Analysis Result</div>
              <div style={{ padding: 20, display: "flex", flexDirection: "column", alignItems: "center", gap: 16 }}>
                <ScoreMeter score={result.risk_score} classification={result.classification} />
                <div style={{ width: "100%" }}>
                  <div style={{ fontSize: 12, fontWeight: 600, color: "#6b7280", marginBottom: 8 }}>SCORE BREAKDOWN</div>
                  <BreakdownBar label="Keywords" value={result.score_breakdown?.keywords || 0} max={40} color="#ef4444" />
                  <BreakdownBar label="URLs" value={result.score_breakdown?.urls || 0} max={30} color="#f97316" />
                  <BreakdownBar label="Sender" value={result.score_breakdown?.sender || 0} max={30} color="#8b5cf6" />
                  <BreakdownBar label="Structure" value={result.score_breakdown?.structure || 0} max={20} color="#06b6d4" />
                </div>
              </div>
            </div>

            {result.reasons?.length > 0 && (
              <div style={styles.card}>
                <div style={styles.cardHeader}>⚑ Detection Reasons</div>
                <div style={{ padding: "14px 20px" }}>
                  {result.reasons.map((r, i) => (
                    <div key={i} style={{
                      display: "flex", alignItems: "flex-start", gap: 8,
                      padding: "6px 0", fontSize: 13, color: "#374151",
                      borderBottom: i < result.reasons.length - 1 ? "1px solid #f9fafb" : "none",
                    }}>
                      <span style={{ color: "#ef4444", marginTop: 1 }}>✓</span>
                      {r}
                    </div>
                  ))}
                </div>
              </div>
            )}

            {result.urls_found?.length > 0 && (
              <div style={styles.card}>
                <div style={styles.cardHeader}>🔗 URLs Found ({result.urls_found.length})</div>
                <div style={{ padding: "14px 20px" }}>
                  {result.urls_found.map((url, i) => (
                    <div key={i} style={{
                      fontSize: 11, color: "#6b7280",
                      wordBreak: "break-all",
                      padding: "5px 8px",
                      background: "#fef2f2",
                      borderRadius: 4,
                      marginBottom: 4,
                      fontFamily: "monospace",
                    }}>
                      {url}
                    </div>
                  ))}
                </div>
              </div>
            )}
          </>
        ) : (
          <div style={{
            ...styles.card,
            padding: 40,
            textAlign: "center",
            color: "#9ca3af",
          }}>
            <div style={{ fontSize: 48, marginBottom: 12 }}>🛡️</div>
            <div style={{ fontWeight: 600, color: "#6b7280", marginBottom: 6 }}>Ready to analyze</div>
            <div style={{ fontSize: 13 }}>Paste email content or choose a sample to get started</div>
          </div>
        )}
      </div>
    </div>
  );

  const renderUrlChecker = () => (
    <div style={{ maxWidth: 620 }}>
      <div style={styles.card}>
        <div style={styles.cardHeader}>🔗 URL Analyzer</div>
        <div style={{ padding: 20 }}>
          <label style={styles.label}>Enter URL to Check</label>
          <div style={{ display: "flex", gap: 10 }}>
            <input
              style={{ ...styles.input, flex: 1 }}
              placeholder="https://example.com/login"
              value={urlInput}
              onChange={e => setUrlInput(e.target.value)}
              onKeyDown={e => e.key === "Enter" && analyzeUrl()}
            />
            <button style={styles.btn} onClick={analyzeUrl} disabled={urlLoading}>
              {urlLoading ? "..." : "Check"}
            </button>
          </div>

          {urlResult && (
            <div style={{
              marginTop: 20,
              padding: 16,
              background: urlResult.score > 30 ? "#fef2f2" : urlResult.score > 10 ? "#fff7ed" : "#f0fdf4",
              borderRadius: 10,
              border: `1px solid ${urlResult.score > 30 ? "#fecaca" : urlResult.score > 10 ? "#fed7aa" : "#bbf7d0"}`,
            }}>
              <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 12 }}>
                <span style={{ fontWeight: 700, fontSize: 15 }}>
                  {urlResult.score > 30 ? "🚨 Suspicious" : urlResult.score > 10 ? "⚠️ Potentially Risky" : "✅ Looks Safe"}
                </span>
                <span style={{ fontWeight: 700, color: urlResult.score > 30 ? "#ef4444" : urlResult.score > 10 ? "#f97316" : "#22c55e" }}>
                  Score: {urlResult.score}/100
                </span>
              </div>
              {urlResult.flags.length > 0 ? (
                urlResult.flags.map((f, i) => (
                  <div key={i} style={{ fontSize: 13, color: "#374151", padding: "4px 0", display: "flex", gap: 8 }}>
                    <span>⚑</span>{f}
                  </div>
                ))
              ) : (
                <div style={{ fontSize: 13, color: "#16a34a" }}>No suspicious indicators found.</div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );

  const renderDashboard = () => (
    <div>
      <div style={{ display: "flex", gap: 16, marginBottom: 20 }}>
        {[
          { label: "Total Scanned", value: stats.total, color: "#6366f1", icon: "📧" },
          { label: "Safe", value: stats.safe, color: "#22c55e", icon: "✅" },
          { label: "Suspicious", value: stats.suspicious, color: "#f97316", icon: "⚠️" },
          { label: "Phishing", value: stats.phishing, color: "#ef4444", icon: "🚨" },
        ].map((s, i) => (
          <div key={i} style={styles.statCard(s.color)}>
            <div style={{ fontSize: 24, marginBottom: 4 }}>{s.icon}</div>
            <div style={{ fontSize: 28, fontWeight: 700, color: s.color }}>{s.value}</div>
            <div style={{ fontSize: 12, color: "#6b7280", fontWeight: 500 }}>{s.label}</div>
          </div>
        ))}
      </div>

      {stats.total > 0 && (
        <div style={styles.card}>
          <div style={styles.cardHeader}>📊 Detection Breakdown</div>
          <div style={{ padding: 20 }}>
            <div style={{ display: "flex", gap: 4, height: 24, borderRadius: 6, overflow: "hidden" }}>
              {[
                { v: stats.safe, c: "#22c55e" },
                { v: stats.suspicious, c: "#f97316" },
                { v: stats.phishing, c: "#ef4444" },
              ].map((b, i) => b.v > 0 && (
                <div key={i} style={{ flex: b.v, background: b.c, transition: "flex 0.5s ease" }} />
              ))}
            </div>
            <div style={{ display: "flex", gap: 20, marginTop: 10, fontSize: 12, color: "#6b7280" }}>
              <span><span style={{ color: "#22c55e" }}>■</span> Safe {stats.total > 0 ? Math.round(stats.safe / stats.total * 100) : 0}%</span>
              <span><span style={{ color: "#f97316" }}>■</span> Suspicious {stats.total > 0 ? Math.round(stats.suspicious / stats.total * 100) : 0}%</span>
              <span><span style={{ color: "#ef4444" }}>■</span> Phishing {stats.total > 0 ? Math.round(stats.phishing / stats.total * 100) : 0}%</span>
            </div>
          </div>
        </div>
      )}

      <div style={styles.card}>
        <div style={styles.cardHeader}>🕐 Scan History ({history.length})</div>
        {history.length === 0 ? (
          <div style={{ padding: 40, textAlign: "center", color: "#9ca3af", fontSize: 13 }}>
            No emails scanned yet. Go to the Scan tab to analyze your first email.
          </div>
        ) : (
          history.map((item, i) => <HistoryRow key={i} item={item} />)
        )}
      </div>
    </div>
  );

  return (
    <div style={styles.root}>
      <style>{`
        * { box-sizing: border-box; }
        @keyframes spin { from { transform: rotate(0deg); } to { transform: rotate(360deg); } }
        input:focus, textarea:focus { border-color: #6366f1 !important; box-shadow: 0 0 0 3px rgba(99,102,241,0.12); }
        button:active { transform: scale(0.98); }
      `}</style>

      <div style={styles.header}>
        <div style={styles.shieldIcon}>🛡️</div>
        <div>
          <div style={{ fontWeight: 700, fontSize: 18, letterSpacing: -0.5 }}>PhishGuard</div>
          <div style={{ fontSize: 12, opacity: 0.7, marginTop: 1 }}>AI-powered phishing email detection</div>
        </div>
        <div style={{
          marginLeft: "auto", background: "rgba(255,255,255,0.12)",
          border: "1px solid rgba(255,255,255,0.2)",
          borderRadius: 20, padding: "4px 12px",
          fontSize: 11, color: "rgba(255,255,255,0.85)",
        }}>
          ● Live
        </div>
      </div>

      <div style={styles.tabs}>
        {[
          { id: "scan", label: "🔍 Scan Email" },
          { id: "url", label: "🔗 URL Checker" },
          { id: "dashboard", label: "📊 Dashboard" },
        ].map(t => (
          <button key={t.id} style={styles.tab(tab === t.id)} onClick={() => setTab(t.id)}>
            {t.label}
          </button>
        ))}
      </div>

      <div style={styles.main}>
        {tab === "scan" && renderScan()}
        {tab === "url" && renderUrlChecker()}
        {tab === "dashboard" && renderDashboard()}
      </div>
    </div>
  );
}
