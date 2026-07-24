import React, { useState, useEffect } from 'react';
import { 
  Shield, Upload, FileText, AlertTriangle, CheckCircle, Search, LogOut, User, 
  Folder, Calendar, Loader2, ArrowRight, ExternalLink, Plus, Copy, Lock, Mail, 
  Users, BarChart3, Database, MessageSquare, RefreshCw, ChevronRight, X, Clock, 
  FileSpreadsheet, FileJson, AlertCircle, Layers, Activity, CheckSquare, Zap, Cpu
} from 'lucide-react';
import { 
  ResponsiveContainer, LineChart, Line, XAxis, YAxis, CartesianGrid, 
  Tooltip, PieChart, Pie, Cell 
} from 'recharts';
import { api, User as ApiUser, EmailAnalysis, Case, DashboardData, IOC, GmailAccount } from './services/api';

export default function App() {
  const [user, setUser] = useState<ApiUser | null>(null);
  const [loading, setLoading] = useState(true);
  const [currentPage, setCurrentPage] = useState<string>('dashboard');
  const [selectedEmailId, setSelectedEmailId] = useState<number | null>(null);
  const [selectedCaseId, setSelectedCaseId] = useState<number | null>(null);
  
  // Search & Toast state
  const [searchQuery, setSearchQuery] = useState('');
  const [searchResults, setSearchResults] = useState<{ emails: any[]; cases: any[]; iocs: any[] } | null>(null);
  const [searchLoading, setSearchLoading] = useState(false);
  const [toast, setToast] = useState<{ message: string; type: 'success' | 'error' | 'info' } | null>(null);

  const showToast = (message: string, type: 'success' | 'error' | 'info' = 'info') => {
    setToast({ message, type });
    setTimeout(() => setToast(null), 4000);
  };

  useEffect(() => {
    async function checkAuth() {
      const token = localStorage.getItem('token');
      if (token) {
        try {
          const userData = await api.auth.me();
          setUser(userData);

          // Check if returning from Google OAuth Callback
          const urlParams = new URLSearchParams(window.location.search);
          const code = urlParams.get('code');
          const state = urlParams.get('state');
          if (code && state) {
            try {
              showToast("Exchanging authorization code with Google OAuth...", "info");
              const res = await fetch(`/api/v1/gmail/callback?code=${encodeURIComponent(code)}&state=${encodeURIComponent(state)}`, {
                headers: { 'Authorization': `Bearer ${token}` }
              });
              if (res.ok) {
                const acc = await res.json();
                window.history.replaceState({}, document.title, window.location.pathname);
                setCurrentPage('gmail');
                showToast(`Google Gmail Account Connected: ${acc.email_address}`, "success");
              }
            } catch (err: any) {
              logger.error("OAuth callback error", err);
            }
          }
        } catch (err) {
          localStorage.removeItem('token');
          setUser(null);
          setCurrentPage('login');
        }
      }
      setLoading(false);
    }
    checkAuth();
  }, []);

  const handleLogout = () => {
    api.auth.logout();
    setUser(null);
    setCurrentPage('login');
    showToast('Logged out of SOC console', 'info');
  };

  if (loading) {
    return (
      <div className="flex h-screen w-screen items-center justify-center bg-cyber-dark text-cyber-text">
        <div className="flex flex-col items-center gap-3">
          <Loader2 className="h-10 w-10 animate-spin text-cyber-primary" />
          <p className="text-sm font-semibold tracking-widest text-gray-400">INITIALIZING PHISHGUARD AI 2.0 ENTERPRISE...</p>
        </div>
      </div>
    );
  }

  if (!user && currentPage !== 'login' && currentPage !== 'register') {
    return <LoginPage setUser={setUser} setCurrentPage={setCurrentPage} showToast={showToast} />;
  }

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-cyber-dark text-cyber-text">
      {/* Toast Alert */}
      {toast && (
        <div className={`fixed right-5 top-5 z-50 flex items-center gap-2 rounded-lg border px-4 py-3 shadow-lg glass-panel ${
          toast.type === 'success' ? 'border-cyber-accent text-cyber-accent' :
          toast.type === 'error' ? 'border-cyber-danger text-cyber-danger' :
          'border-cyber-primary text-cyber-primary'
        }`}>
          {toast.type === 'success' && <CheckCircle className="h-5 w-5" />}
          {toast.type === 'error' && <AlertTriangle className="h-5 w-5" />}
          {toast.type === 'info' && <AlertCircle className="h-5 w-5" />}
          <span className="text-sm font-medium">{toast.message}</span>
        </div>
      )}

      {/* Sidebar */}
      {user && (
        <aside className="w-64 border-r border-cyber-border bg-cyber-card flex flex-col justify-between">
          <div>
            <div className="p-6 border-b border-cyber-border flex items-center gap-3">
              <div className="bg-cyber-primary/20 p-2 rounded-lg border border-cyber-primary/50">
                <Shield className="h-6 w-6 text-cyber-primary" />
              </div>
              <div>
                <h1 className="font-extrabold text-md tracking-wider text-cyber-text">PHISHGUARD <span className="text-cyber-primary">2.0</span></h1>
                <p className="text-[9px] text-gray-500 font-bold tracking-widest uppercase">ENTERPRISE SECURITY</p>
              </div>
            </div>

            <nav className="p-4 space-y-1">
              {[
                { id: 'dashboard', label: 'SOC Console', icon: BarChart3 },
                { id: 'gmail', label: 'Gmail OAuth Inboxes', icon: Mail },
                { id: 'upload', label: 'Threat Intake Portal', icon: Upload },
                { id: 'cases', label: 'Incident Desk', icon: Folder },
                { id: 'search', label: 'Global Threat Search', icon: Search },
              ].map((item) => (
                <button 
                  key={item.id}
                  onClick={() => { setCurrentPage(item.id); setSelectedEmailId(null); setSelectedCaseId(null); }}
                  className={`w-full flex items-center gap-3 px-4 py-3 rounded-lg text-xs font-semibold transition-all ${
                    currentPage === item.id 
                      ? 'bg-cyber-primary text-white shadow-lg shadow-cyber-primary/20' 
                      : 'text-gray-400 hover:text-white hover:bg-gray-800/50'
                  }`}
                >
                  <item.icon className="h-4.5 w-4.5" />
                  <span>{item.label}</span>
                </button>
              ))}
            </nav>
          </div>

          <div className="p-4 border-t border-cyber-border space-y-4">
            <div className="flex items-center gap-3 px-2">
              <div className="h-10 w-10 rounded-full bg-gray-800 flex items-center justify-center border border-cyber-border">
                <User className="h-5 w-5 text-cyber-primary" />
              </div>
              <div className="overflow-hidden">
                <p className="text-xs font-bold truncate text-gray-200">{user.full_name || user.email}</p>
                <span className="inline-block text-[9px] bg-cyber-primary/10 border border-cyber-primary/30 text-cyber-primary px-2 py-0.5 rounded-full font-extrabold">
                  {user.role}
                </span>
              </div>
            </div>
            <button 
              onClick={handleLogout}
              className="w-full flex items-center gap-3 px-4 py-2.5 rounded-lg text-xs font-semibold text-cyber-danger hover:bg-cyber-danger/10 border border-transparent hover:border-cyber-danger/20 transition-all"
            >
              <LogOut className="h-4.5 w-4.5" />
              <span>Logout Terminal</span>
            </button>
          </div>
        </aside>
      )}

      {/* Main Container */}
      <main className="flex-1 flex flex-col h-full overflow-hidden bg-cyber-dark">
        {currentPage === 'login' && <LoginPage setUser={setUser} setCurrentPage={setCurrentPage} showToast={showToast} />}
        {currentPage === 'register' && <RegisterPage setUser={setUser} setCurrentPage={setCurrentPage} showToast={showToast} />}
        
        {user && (
          <div className="flex-1 flex flex-col overflow-hidden">
            <header className="h-16 border-b border-cyber-border flex items-center justify-between px-8 bg-cyber-card/50 backdrop-blur-md">
              <div className="flex items-center gap-2">
                <span className="h-2.5 w-2.5 rounded-full bg-cyber-accent cyber-pulse-green" />
                <span className="text-xs font-mono font-bold tracking-widest text-gray-400">SOC ENGINE: REAL-TIME PIPELINE ACTIVE</span>
              </div>
              
              <form 
                onSubmit={async (e) => {
                  e.preventDefault();
                  if (!searchQuery) return;
                  setSearchLoading(true);
                  setCurrentPage('search');
                  try {
                    const res = await api.search.globalSearch(searchQuery);
                    setSearchResults(res.results);
                  } catch (err: any) {
                    showToast(err.message, 'error');
                  } finally {
                    setSearchLoading(false);
                  }
                }}
                className="relative w-80"
              >
                <Search className="absolute left-3 top-2.5 h-4.5 w-4.5 text-gray-500" />
                <input 
                  type="text" 
                  placeholder="Search sender, hash, URL, indicator..." 
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  className="w-full pl-10 pr-4 py-2 text-xs rounded-lg bg-cyber-dark border border-cyber-border focus:border-cyber-primary focus:outline-none text-cyber-text transition-all"
                />
              </form>
            </header>

            <div className="flex-1 overflow-y-auto p-8">
              {currentPage === 'dashboard' && (
                <DashboardView 
                  setCurrentPage={setCurrentPage} 
                  setSelectedEmailId={setSelectedEmailId} 
                  setSelectedCaseId={setSelectedCaseId}
                  showToast={showToast}
                />
              )}
              {currentPage === 'gmail' && (
                <GmailConnectView showToast={showToast} />
              )}
              {currentPage === 'upload' && (
                <UploadView 
                  setCurrentPage={setCurrentPage}
                  setSelectedEmailId={setSelectedEmailId}
                  showToast={showToast}
                />
              )}
              {currentPage === 'cases' && (
                <CasesView 
                  selectedCaseId={selectedCaseId}
                  setSelectedCaseId={setSelectedCaseId}
                  setSelectedEmailId={setSelectedEmailId}
                  setCurrentPage={setCurrentPage}
                  showToast={showToast}
                />
              )}
              {currentPage === 'search' && (
                <SearchView 
                  query={searchQuery}
                  setQuery={setSearchQuery}
                  results={searchResults}
                  setResults={setSearchResults}
                  loading={searchLoading}
                  setLoading={setSearchLoading}
                  setSelectedEmailId={setSelectedEmailId}
                  setSelectedCaseId={setSelectedCaseId}
                  setCurrentPage={setCurrentPage}
                  showToast={showToast}
                />
              )}
              {currentPage === 'analysis-detail' && selectedEmailId && (
                <AnalysisDetailView 
                  emailId={selectedEmailId}
                  setCurrentPage={setCurrentPage}
                  setSelectedCaseId={setSelectedCaseId}
                  showToast={showToast}
                />
              )}
            </div>
          </div>
        )}
      </main>
    </div>
  );
}

// --- AUTH COMPONENTS ---
interface AuthProps {
  setUser: React.Dispatch<React.SetStateAction<ApiUser | null>>;
  setCurrentPage: React.Dispatch<React.SetStateAction<string>>;
  showToast: (msg: string, type?: 'success' | 'error' | 'info') => void;
}

function LoginPage({ setUser, setCurrentPage, showToast }: AuthProps) {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [loading, setLoading] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    try {
      const data = await api.auth.login(email, password);
      setUser(data.user);
      setCurrentPage('dashboard');
      showToast(`Welcome to SOC Console, ${data.user.full_name || data.user.email}`, 'success');
    } catch (err: any) {
      showToast(err.message || 'Authentication failed', 'error');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="flex h-screen w-screen items-center justify-center bg-cyber-dark px-4">
      <div className="w-full max-w-md rounded-2xl glass-panel p-8 space-y-6">
        <div className="text-center space-y-2">
          <div className="mx-auto h-12 w-12 rounded-xl bg-cyber-primary/20 flex items-center justify-center border border-cyber-primary/40">
            <Shield className="h-6 w-6 text-cyber-primary" />
          </div>
          <h2 className="text-2xl font-extrabold tracking-wider text-cyber-text">PHISHGUARD AI 2.0</h2>
          <p className="text-xs text-gray-500 font-semibold tracking-widest uppercase">ENTERPRISE SOC CONSOLE</p>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4">
          <div className="space-y-1">
            <label className="text-xs font-semibold text-gray-400">Analyst Email</label>
            <div className="relative">
              <Mail className="absolute left-3 top-3 h-4.5 w-4.5 text-gray-500" />
              <input 
                type="email" 
                required 
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="admin@phishguard.ai" 
                className="w-full pl-10 pr-4 py-2.5 rounded-lg bg-cyber-dark border border-cyber-border focus:border-cyber-primary focus:outline-none text-sm text-cyber-text"
              />
            </div>
          </div>

          <div className="space-y-1">
            <label className="text-xs font-semibold text-gray-400">Password</label>
            <div className="relative">
              <Lock className="absolute left-3 top-3 h-4.5 w-4.5 text-gray-500" />
              <input 
                type="password" 
                required 
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="••••••••" 
                className="w-full pl-10 pr-4 py-2.5 rounded-lg bg-cyber-dark border border-cyber-border focus:border-cyber-primary focus:outline-none text-sm text-cyber-text"
              />
            </div>
          </div>

          <button 
            type="submit" 
            disabled={loading}
            className="w-full py-2.5 bg-cyber-primary hover:bg-cyber-primary/80 transition-all font-bold rounded-lg text-sm text-white flex items-center justify-center gap-2"
          >
            {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <><span>Unlock Console</span><ArrowRight className="h-4 w-4" /></>}
          </button>

          <div className="text-center text-xs text-gray-500 font-semibold">
            Need an analyst profile?{' '}
            <button type="button" onClick={() => setCurrentPage('register')} className="text-cyber-primary hover:underline font-bold">
              Register Account
            </button>
          </div>
          
          <div className="p-3 bg-cyber-primary/5 rounded border border-cyber-primary/20 text-[11px] text-gray-400">
            <span className="font-bold text-cyber-primary">Seeded Credentials:</span>
            <ul className="list-disc pl-4 mt-1 space-y-1">
              <li><b>Admin:</b> admin@phishguard.ai / AdminPass123!</li>
              <li><b>Analyst:</b> analyst@phishguard.ai / AnalystPass123!</li>
            </ul>
          </div>
        </form>
      </div>
    </div>
  );
}

function RegisterPage({ setUser, setCurrentPage, showToast }: AuthProps) {
  const [email, setEmail] = useState('');
  const [fullName, setFullName] = useState('');
  const [password, setPassword] = useState('');
  const [role, setRole] = useState('SOC Analyst');
  const [loading, setLoading] = useState(false);

  const hasMinLen = password.length >= 8;
  const hasUpper = /[A-Z]/.test(password);
  const hasLower = /[a-z]/.test(password);
  const hasNumber = /[0-9]/.test(password);
  const hasSpecial = /[@$!%*?&^#()\-_\=+[\]{}|;:'",.<>/]/.test(password);
  const isPasswordStrong = hasMinLen && hasUpper && hasLower && hasNumber && hasSpecial;

  const handleRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!isPasswordStrong) {
      showToast('Password does not meet strong security requirements', 'error');
      return;
    }
    setLoading(true);
    try {
      await api.auth.register(email, password, fullName, role);
      showToast('Registration successful! Please log in.', 'success');
      setCurrentPage('login');
    } catch (err: any) {
      showToast(err.message || 'Registration failed', 'error');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="flex h-screen w-screen items-center justify-center bg-cyber-dark px-4">
      <div className="w-full max-w-md rounded-2xl glass-panel p-8 space-y-6">
        <div className="text-center space-y-2">
          <div className="mx-auto h-12 w-12 rounded-xl bg-cyber-primary/20 flex items-center justify-center border border-cyber-primary/40">
            <Shield className="h-6 w-6 text-cyber-primary" />
          </div>
          <h2 className="text-2xl font-extrabold tracking-wider text-cyber-text">REGISTER PROFILE</h2>
          <p className="text-xs text-gray-500 font-semibold tracking-widest uppercase">SETUP ANALYST CLEARANCE</p>
        </div>

        <form onSubmit={handleRegister} className="space-y-4">
          <div className="space-y-1">
            <label className="text-xs font-semibold text-gray-400">Full Display Name</label>
            <input type="text" required value={fullName} onChange={(e) => setFullName(e.target.value)} placeholder="Agent John Doe" className="w-full px-4 py-2.5 rounded-lg bg-cyber-dark border border-cyber-border focus:border-cyber-primary text-sm text-cyber-text" />
          </div>

          <div className="space-y-1">
            <label className="text-xs font-semibold text-gray-400">SOC Email Address</label>
            <input type="email" required value={email} onChange={(e) => setEmail(e.target.value)} placeholder="analyst@phishguard.ai" className="w-full px-4 py-2.5 rounded-lg bg-cyber-dark border border-cyber-border focus:border-cyber-primary text-sm text-cyber-text" />
          </div>

          <div className="space-y-1">
            <label className="text-xs font-semibold text-gray-400">Security Clearance</label>
            <select value={role} onChange={(e) => setRole(e.target.value)} className="w-full px-4 py-2.5 rounded-lg bg-cyber-dark border border-cyber-border text-sm text-cyber-text">
              <option value="SOC Analyst">SOC Analyst</option>
              <option value="Team Lead">Team Lead</option>
              <option value="Administrator">Administrator</option>
            </select>
          </div>

          <div className="space-y-1">
            <label className="text-xs font-semibold text-gray-400">Create Access Password</label>
            <input type="password" required value={password} onChange={(e) => setPassword(e.target.value)} placeholder="••••••••" className="w-full px-4 py-2.5 rounded-lg bg-cyber-dark border border-cyber-border focus:border-cyber-primary text-sm text-cyber-text" />
          </div>

          <div className="p-3 bg-cyber-dark/80 rounded-lg border border-cyber-border space-y-1 text-[10px]">
            <span className="font-bold text-gray-400 block">Strong Password Protocol:</span>
            <div className="grid grid-cols-2 gap-1">
              <span className={hasMinLen ? 'text-cyber-accent' : 'text-gray-500'}>{hasMinLen ? '✓' : '•'} Min 8 Chars</span>
              <span className={hasUpper ? 'text-cyber-accent' : 'text-gray-500'}>{hasUpper ? '✓' : '•'} Uppercase (A-Z)</span>
              <span className={hasLower ? 'text-cyber-accent' : 'text-gray-500'}>{hasLower ? '✓' : '•'} Lowercase (a-z)</span>
              <span className={hasNumber ? 'text-cyber-accent' : 'text-gray-500'}>{hasNumber ? '✓' : '•'} Number (0-9)</span>
              <span className={`col-span-2 ${hasSpecial ? 'text-cyber-accent' : 'text-gray-500'}`}>{hasSpecial ? '✓' : '•'} Special Symbol (!@#$%)</span>
            </div>
          </div>

          <button 
            type="submit" 
            disabled={loading}
            className={`w-full py-2.5 font-bold rounded-lg text-sm text-white transition-all ${
              isPasswordStrong 
                ? 'bg-cyber-primary hover:bg-cyber-primary/80 shadow-lg shadow-cyber-primary/20' 
                : 'bg-cyber-primary/60 hover:bg-cyber-primary/80'
            }`}
          >
            {loading ? (
              <span className="flex items-center justify-center gap-2">
                <Loader2 className="h-4 w-4 animate-spin" />
                Registering Analyst Profile...
              </span>
            ) : (
              'Register Analyst Account'
            )}
          </button>

          <div className="text-center text-xs text-gray-500 font-semibold pt-1">
            Already have an analyst profile?{' '}
            <button type="button" onClick={() => setCurrentPage('login')} className="text-cyber-primary hover:underline font-bold">
              Back to Login Gateway
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

// --- DASHBOARD VIEW ---
interface ViewProps {
  setCurrentPage: React.Dispatch<React.SetStateAction<string>>;
  setSelectedEmailId: React.Dispatch<React.SetStateAction<number | null>>;
  setSelectedCaseId: React.Dispatch<React.SetStateAction<number | null>>;
  showToast: (msg: string, type?: 'success' | 'error' | 'info') => void;
}

function DashboardView({ setCurrentPage, setSelectedEmailId, setSelectedCaseId, showToast }: ViewProps) {
  const [data, setData] = useState<DashboardData | null>(null);
  const [evaluation, setEvaluation] = useState<any | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    async function loadDashboard() {
      try {
        const [d, evalData] = await Promise.all([
          api.dashboard.getMetrics(),
          api.dashboard.getEvaluation()
        ]);
        setData(d);
        setEvaluation(evalData);
      } catch (err: any) {
        showToast(err.message, 'error');
      } finally {
        setLoading(false);
      }
    }
    loadDashboard();
  }, []);

  if (loading || !data) {
    return <div className="flex h-64 items-center justify-center"><Loader2 className="h-8 w-8 animate-spin text-cyber-primary" /></div>;
  }

  return (
    <div className="space-y-8">
      <div>
        <h1 className="text-2xl font-extrabold tracking-wider text-white">ENTERPRISE SOC COMMAND CENTER</h1>
        <p className="text-xs text-gray-500 mt-1 font-bold">6-Stage Detection Pipeline telemetry, MITRE Heatmaps, and real-time incident queues.</p>
      </div>

      {/* Metrics Counter Grid */}
      <div className="grid grid-cols-1 md:grid-cols-6 gap-3">
        {[
          { label: 'Total Scanned', val: data.metrics.total_emails, icon: FileText, color: 'border-cyber-border' },
          { label: 'Critical Threat', val: data.metrics.critical, icon: AlertTriangle, color: 'border-cyber-danger text-cyber-danger' },
          { label: 'High Threat', val: data.metrics.high_risk, icon: AlertCircle, color: 'border-cyber-warning text-cyber-warning' },
          { label: 'Medium Risk', val: data.metrics.medium_risk, icon: Clock, color: 'border-yellow-400 text-yellow-400' },
          { label: 'Low Risk', val: data.metrics.low_risk, icon: Shield, color: 'border-blue-400 text-blue-400' },
          { label: 'Clean / Safe', val: data.metrics.safe, icon: CheckCircle, color: 'border-cyber-accent text-cyber-accent' },
        ].map((m, idx) => (
          <div key={idx} className={`glass-panel p-4 rounded-xl border flex flex-col justify-between ${m.color}`}>
            <p className="text-[9px] uppercase font-bold text-gray-500 tracking-wider">{m.label}</p>
            <h3 className="text-2xl font-extrabold mt-1">{m.val}</h3>
          </div>
        ))}
      </div>

      {/* Benchmark Precision & Recall Evaluation Panel */}
      {evaluation && (
        <div className="glass-panel p-6 rounded-2xl space-y-4 border border-cyber-primary/30">
          <div className="flex justify-between items-center">
            <div>
              <h2 className="text-xs font-bold tracking-wider uppercase text-cyber-primary">Risk Engine 2.0 Benchmark Accuracy & False Positive Evaluation</h2>
              <p className="text-[10px] text-gray-400 mt-0.5">Tested across benchmark corpus samples (Google, Microsoft, GitHub, Banks, Universities vs. Phishing Payloads).</p>
            </div>
            <span className="px-3 py-1 bg-cyber-accent/10 border border-cyber-accent/30 text-cyber-accent rounded-full text-xs font-extrabold">
              F1 Score: {evaluation.metrics.f1_score}%
            </span>
          </div>

          <div className="grid grid-cols-2 md:grid-cols-6 gap-3 text-xs">
            <div className="p-3 bg-cyber-dark/60 rounded-xl border border-cyber-border text-center">
              <span className="text-[9px] uppercase text-gray-500 font-bold">Accuracy</span>
              <p className="text-lg font-extrabold text-cyber-accent mt-0.5">{evaluation.metrics.accuracy}%</p>
            </div>
            <div className="p-3 bg-cyber-dark/60 rounded-xl border border-cyber-border text-center">
              <span className="text-[9px] uppercase text-gray-500 font-bold">Precision</span>
              <p className="text-lg font-extrabold text-cyber-accent mt-0.5">{evaluation.metrics.precision}%</p>
            </div>
            <div className="p-3 bg-cyber-dark/60 rounded-xl border border-cyber-border text-center">
              <span className="text-[9px] uppercase text-gray-500 font-bold">Recall</span>
              <p className="text-lg font-extrabold text-cyber-accent mt-0.5">{evaluation.metrics.recall}%</p>
            </div>
            <div className="p-3 bg-cyber-dark/60 rounded-xl border border-cyber-border text-center">
              <span className="text-[9px] uppercase text-gray-500 font-bold">False Positive Rate</span>
              <p className="text-lg font-extrabold text-cyber-accent mt-0.5">{evaluation.metrics.false_positive_rate}%</p>
            </div>
            <div className="p-3 bg-cyber-dark/60 rounded-xl border border-cyber-border text-center">
              <span className="text-[9px] uppercase text-gray-500 font-bold">False Negative Rate</span>
              <p className="text-lg font-extrabold text-cyber-accent mt-0.5">{evaluation.metrics.false_negative_rate}%</p>
            </div>
            <div className="p-3 bg-cyber-dark/60 rounded-xl border border-cyber-border text-center">
              <span className="text-[9px] uppercase text-gray-500 font-bold">Confusion Matrix</span>
              <p className="text-xs font-mono font-extrabold text-gray-200 mt-1">TP:{evaluation.confusion_matrix.true_positives} | TN:{evaluation.confusion_matrix.true_negatives}</p>
            </div>
          </div>
        </div>
      )}

      {/* Charts & MITRE Matrix */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 glass-panel p-6 rounded-xl space-y-4">
          <h2 className="text-xs font-bold tracking-wider uppercase text-gray-300">Daily Threat Volume & Average Risk Score</h2>
          <div className="h-60 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={data.threat_trends}>
                <CartesianGrid strokeDasharray="3 3" stroke="#374151" />
                <XAxis dataKey="date" stroke="#9CA3AF" fontSize={10} />
                <YAxis stroke="#9CA3AF" fontSize={10} />
                <Tooltip contentStyle={{ backgroundColor: '#111827', borderColor: '#374151', color: '#F3F4F6' }} />
                <Line type="monotone" dataKey="avg_score" name="Avg Risk Score" stroke="#2563EB" strokeWidth={2} dot={{ r: 4 }} />
                <Line type="monotone" dataKey="count" name="Daily Volume" stroke="#22C55E" strokeWidth={2} dot={{ r: 4 }} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* MITRE ATT&CK Matrix Heatmap */}
        <div className="glass-panel p-6 rounded-xl space-y-4">
          <h2 className="text-xs font-bold tracking-wider uppercase text-gray-300">MITRE ATT&CK Matrix Heatmap</h2>
          <div className="space-y-2.5">
            {data.mitre_attack_mapping.map((m, idx) => (
              <div key={idx} className="flex justify-between items-center p-2.5 rounded bg-gray-800/40 border border-cyber-border/40 text-xs">
                <div>
                  <span className="font-mono font-bold text-cyber-primary bg-cyber-primary/20 border border-cyber-primary/30 px-1.5 py-0.5 rounded text-[10px]">
                    {m.technique}
                  </span>
                  <p className="text-[11px] font-semibold text-gray-400 mt-0.5">{m.name}</p>
                </div>
                <span className="font-extrabold text-gray-200 bg-cyber-dark px-2.5 py-1 rounded border border-cyber-border text-[10px]">
                  {m.count} hits
                </span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Incidents & IOC tables */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="glass-panel p-6 rounded-xl space-y-4">
          <div className="flex justify-between items-center">
            <h2 className="text-xs font-bold tracking-wider uppercase text-gray-300">Active Incident Desk Queue</h2>
            <button onClick={() => setCurrentPage('cases')} className="text-xs text-cyber-primary hover:underline font-semibold flex items-center gap-1">
              <span>View Desk</span><ChevronRight className="h-4 w-4" />
            </button>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-gray-800 text-gray-400 font-bold uppercase text-[9px] tracking-wider">
                <tr>
                  <th className="p-2.5">Incident Title</th>
                  <th className="p-2.5">Severity</th>
                  <th className="p-2.5">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-cyber-border/50">
                {data.recent_investigations.map((c) => (
                  <tr key={c.id} onClick={() => { setSelectedCaseId(c.id); setCurrentPage('cases'); }} className="hover:bg-gray-800/40 cursor-pointer">
                    <td className="p-2.5 font-semibold text-gray-200">{c.title}</td>
                    <td className="p-2.5"><span className="px-2 py-0.5 rounded text-[9px] font-bold border border-cyber-danger/30 bg-cyber-danger/10 text-cyber-danger">{c.severity}</span></td>
                    <td className="p-2.5 font-bold text-cyber-primary">{c.status}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="glass-panel p-6 rounded-xl space-y-4">
          <h2 className="text-xs font-bold tracking-wider uppercase text-gray-300">Extracted Threat IOCs</h2>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-gray-800 text-gray-400 font-bold uppercase text-[9px] tracking-wider">
                <tr>
                  <th className="p-2.5">IOC Value</th>
                  <th className="p-2.5">Type</th>
                  <th className="p-2.5">Verdict</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-cyber-border/50">
                {data.latest_ioc_detections.map((ioc) => (
                  <tr key={ioc.id} className="hover:bg-gray-800/30">
                    <td className="p-2.5 font-mono text-gray-200 truncate max-w-[200px] select-all">{ioc.value}</td>
                    <td className="p-2.5"><span className="text-[9px] bg-cyber-primary/10 border border-cyber-primary/20 px-2 py-0.5 rounded text-cyber-primary font-bold">{ioc.ioc_type}</span></td>
                    <td className="p-2.5"><span className={`font-bold ${ioc.verdict === 'Malicious' ? 'text-cyber-danger' : 'text-cyber-warning'}`}>{ioc.verdict}</span></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
}

// --- GMAIL CONNECT VIEW ---
function GmailConnectView({ showToast }: { showToast: (msg: string, type?: 'success' | 'error' | 'info') => void }) {
  const [accounts, setAccounts] = useState<GmailAccount[]>([]);
  const [profile, setProfile] = useState<any | null>(null);
  const [loading, setLoading] = useState(true);
  const [syncing, setSyncing] = useState(false);

  useEffect(() => {
    async function fetchGmailAccounts() {
      try {
        const [accs, prof] = await Promise.all([
          api.gmail.getAccounts(),
          api.gmail.getProfile()
        ]);
        setAccounts(accs);
        setProfile(prof);
      } catch (err: any) {
        showToast(err.message, 'error');
      } finally {
        setLoading(false);
      }
    }
    fetchGmailAccounts();
  }, []);

  const handleConnectGmail = async () => {
    try {
      const { auth_url } = await api.gmail.getAuthUrl();
      showToast("Redirecting to Google OAuth 2.0 Consent Screen...", "info");
      window.location.href = auth_url;
    } catch (err: any) {
      showToast(err.message || "Failed to initiate OAuth flow", "error");
    }
  };

  const handleManualSync = async () => {
    setSyncing(true);
    try {
      const res = await api.gmail.triggerSync();
      showToast(`Gmail Inbox Synchronized: ${res.synced_messages} message(s) ingested & labeled`, "success");
      const prof = await api.gmail.getProfile();
      setProfile(prof);
    } catch (err: any) {
      showToast("Sync failed", "error");
    } finally {
      setSyncing(false);
    }
  };

  const handleDisconnect = async (id: number) => {
    try {
      await api.gmail.disconnectAccount(id);
      setAccounts(prev => prev.filter(a => a.id !== id));
      setProfile(null);
      showToast("Gmail account disconnected", "info");
    } catch (err: any) {
      showToast(err.message, "error");
    }
  };

  return (
    <div className="max-w-4xl mx-auto space-y-8">
      <div>
        <h1 className="text-2xl font-extrabold tracking-wider text-white">GMAIL OAUTH INBOX INTEGRATION</h1>
        <p className="text-xs text-gray-500 mt-1 font-bold">Connect your Google Workspace inboxes securely via OAuth 2.0 with automatic Gmail label assignments.</p>
      </div>

      {/* Gmail Profile Status Panel */}
      {profile && profile.connected && (
        <div className="glass-panel p-6 rounded-2xl border border-cyber-primary/40 space-y-4">
          <div className="flex justify-between items-center">
            <div className="flex items-center gap-3">
              {profile.profile_picture ? (
                <img src={profile.profile_picture} alt="Profile" className="h-12 w-12 rounded-full border border-cyber-primary" />
              ) : (
                <div className="h-12 w-12 rounded-full bg-cyber-primary/20 border border-cyber-primary flex items-center justify-center font-bold text-cyber-primary">
                  {profile.display_name ? profile.display_name[0] : 'G'}
                </div>
              )}
              <div>
                <div className="flex items-center gap-2">
                  <span className="text-[9px] uppercase font-bold text-cyber-primary tracking-wider block">Authenticated Google Account</span>
                  {profile.google_account_id && <span className="text-[9px] font-mono text-gray-400 font-semibold">(ID: {profile.google_account_id})</span>}
                </div>
                <h2 className="text-lg font-extrabold text-white">{profile.display_name || profile.email_address}</h2>
                <p className="text-xs font-mono text-gray-300 font-bold">{profile.email_address}</p>
              </div>
            </div>
            <button onClick={handleManualSync} disabled={syncing} className="px-4 py-2 bg-cyber-primary hover:bg-cyber-primary/80 text-white font-bold rounded-lg text-xs flex items-center gap-2">
              {syncing ? <Loader2 className="h-4 w-4 animate-spin" /> : <RefreshCw className="h-4 w-4" />}
              <span>{syncing ? 'Synchronizing...' : 'Sync Inbox Now'}</span>
            </button>
          </div>

          <div className="grid grid-cols-2 md:grid-cols-6 gap-3 text-xs">
            <div className="p-3 bg-cyber-dark/60 rounded-xl border border-cyber-border text-center">
              <span className="text-[9px] uppercase text-gray-500 font-bold">Last Sync</span>
              <p className="text-[11px] font-bold text-gray-200 mt-1 truncate">{profile.sync_metrics?.last_sync || 'Just now'}</p>
            </div>
            <div className="p-3 bg-cyber-dark/60 rounded-xl border border-cyber-border text-center">
              <span className="text-[9px] uppercase text-gray-500 font-bold">Sync Progress</span>
              <p className="text-sm font-extrabold text-cyber-accent mt-1">{profile.sync_metrics?.sync_progress || 100}%</p>
            </div>
            <div className="p-3 bg-cyber-dark/60 rounded-xl border border-cyber-border text-center">
              <span className="text-[9px] uppercase text-gray-500 font-bold">Emails Downloaded</span>
              <p className="text-sm font-extrabold text-white mt-1">{profile.sync_metrics?.emails_downloaded || profile.messages_total}</p>
            </div>
            <div className="p-3 bg-cyber-dark/60 rounded-xl border border-cyber-border text-center">
              <span className="text-[9px] uppercase text-gray-500 font-bold">Emails Pending</span>
              <p className="text-sm font-extrabold text-yellow-400 mt-1">{profile.sync_metrics?.emails_pending || 0}</p>
            </div>
            <div className="p-3 bg-cyber-dark/60 rounded-xl border border-cyber-border text-center">
              <span className="text-[9px] uppercase text-gray-500 font-bold">Emails Failed</span>
              <p className="text-sm font-extrabold text-cyber-danger mt-1">{profile.sync_metrics?.emails_failed || 0}</p>
            </div>
            <div className="p-3 bg-cyber-dark/60 rounded-xl border border-cyber-border text-center">
              <span className="text-[9px] uppercase text-gray-500 font-bold">Sync Status</span>
              <p className="text-[10px] font-bold text-cyber-accent mt-1 truncate">{profile.sync_metrics?.sync_status || 'Active'}</p>
            </div>
          </div>
        </div>
      )}

      <div className="glass-panel p-6 rounded-2xl flex justify-between items-center">
        <div className="flex items-center gap-4">
          <div className="h-12 w-12 rounded-xl bg-red-500/10 border border-red-500/30 flex items-center justify-center">
            <Mail className="h-6 w-6 text-red-500" />
          </div>
          <div>
            <h3 className="font-extrabold text-sm text-gray-200">Connect New Gmail Account</h3>
            <p className="text-xs text-gray-500">Google OAuth 2.0 (No password requested. Never deletes emails).</p>
          </div>
        </div>
        <button onClick={handleConnectGmail} className="px-5 py-2.5 bg-cyber-primary hover:bg-cyber-primary/80 font-bold rounded-lg text-xs text-white flex items-center gap-2">
          <Plus className="h-4 w-4" /><span>Authorize Gmail OAuth</span>
        </button>
      </div>

      {/* Connected Accounts */}
      <div className="glass-panel p-6 rounded-2xl space-y-4">
        <h2 className="text-xs font-bold uppercase tracking-wider text-gray-300">Connected Inboxes ({accounts.length})</h2>
        {loading ? (
          <div className="flex h-32 items-center justify-center"><Loader2 className="h-6 w-6 animate-spin text-cyber-primary" /></div>
        ) : accounts.length === 0 ? (
          <p className="text-xs text-gray-500">No active Gmail accounts connected.</p>
        ) : (
          <div className="space-y-3">
            {accounts.map(acc => (
              <div key={acc.id} className="flex justify-between items-center p-4 rounded-xl bg-gray-800/40 border border-cyber-border text-xs">
                <div>
                  <h4 className="font-bold text-gray-200">{acc.email_address}</h4>
                  <p className="text-[10px] text-gray-500 mt-0.5">Sync Status: Real-time Polling Active | Last Synced: {new Date(acc.last_synced_at || acc.created_at).toLocaleString()}</p>
                </div>
                <button onClick={() => handleDisconnect(acc.id)} className="px-3 py-1.5 border border-cyber-danger/40 text-cyber-danger hover:bg-cyber-danger/10 rounded font-bold text-[10px]">
                  Disconnect
                </button>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Label Management Map */}
      <div className="glass-panel p-6 rounded-2xl space-y-4">
        <h2 className="text-xs font-bold uppercase tracking-wider text-gray-300">Automated Gmail Label Map Rules</h2>
        <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs">
          {[
            { level: 'Safe (0-20)', label: 'PhishGuard/Safe', color: 'border-cyber-accent text-cyber-accent' },
            { level: 'Low / Medium (21-60)', label: 'PhishGuard/Needs Review', color: 'border-yellow-400 text-yellow-400' },
            { level: 'High Risk (61-80)', label: 'PhishGuard/High Risk', color: 'border-cyber-warning text-cyber-warning' },
            { level: 'Critical (81-100)', label: 'PhishGuard/Quarantined', color: 'border-cyber-danger text-cyber-danger' },
          ].map((item, i) => (
            <div key={i} className={`p-3 rounded-lg border bg-cyber-dark/40 ${item.color}`}>
              <span className="text-[9px] uppercase font-bold block">{item.level}</span>
              <span className="font-mono font-extrabold text-gray-200 mt-1 block">{item.label}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

// --- UPLOAD VIEW ---
function UploadView({ setCurrentPage, setSelectedEmailId, showToast }: UploadProps) {
  const [uploading, setUploading] = useState(false);
  const [progress, setProgress] = useState(0);

  const processFile = async (file: File) => {
    setUploading(true);
    setProgress(30);
    try {
      const result = await api.upload.uploadFile(file);
      setProgress(100);
      showToast('Specimen ingested and analyzed through 6-Stage Pipeline', 'success');
      setTimeout(() => {
        setSelectedEmailId(result.id);
        setCurrentPage('analysis-detail');
      }, 500);
    } catch (err: any) {
      showToast(err.message || 'Upload failed', 'error');
      setUploading(false);
    }
  };

  return (
    <div className="max-w-2xl mx-auto space-y-6">
      <div>
        <h1 className="text-2xl font-extrabold tracking-wider text-white">THREAT INTAKE PORTAL</h1>
        <p className="text-xs text-gray-500 mt-1 font-bold">Upload email specimens (.eml, .msg, PDF, image) for 6-Stage Pipeline Forensic Inspection.</p>
      </div>

      {uploading ? (
        <div className="glass-panel p-10 rounded-2xl flex flex-col items-center justify-center space-y-4">
          <Loader2 className="h-10 w-10 animate-spin text-cyber-primary" />
          <p className="text-xs font-mono uppercase text-gray-400">Executing 6-Stage Pipeline & Scoring Engine...</p>
        </div>
      ) : (
        <div 
          className="border-2 border-dashed border-cyber-border hover:border-cyber-primary/70 rounded-2xl p-12 text-center cursor-pointer min-h-[260px] flex flex-col items-center justify-center gap-3 bg-cyber-card/30"
          onClick={() => document.getElementById('file-input')?.click()}
        >
          <input type="file" id="file-input" className="hidden" onChange={(e) => e.target.files?.[0] && processFile(e.target.files[0])} accept=".eml,.msg,.txt,.pdf,.png,.jpg" />
          <Upload className="h-10 w-10 text-cyber-primary" />
          <h3 className="font-extrabold text-sm text-gray-200">Drag & Drop Threat Payload</h3>
          <p className="text-xs text-gray-500">Supports standard .eml, .msg, PDF, or screenshots</p>
        </div>
      )}
    </div>
  );
}

// --- ANALYSIS DETAIL VIEW ---
function AnalysisDetailView({ emailId, setCurrentPage, setSelectedCaseId, showToast }: DetailProps) {
  const [email, setEmail] = useState<EmailAnalysis | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    async function loadDetail() {
      try {
        const d = await api.upload.getAnalysis(emailId);
        setEmail(d);
      } catch (err: any) {
        showToast(err.message, 'error');
      } finally {
        setLoading(false);
      }
    }
    loadDetail();
  }, [emailId]);

  if (loading || !email) {
    return <div className="flex h-64 items-center justify-center"><Loader2 className="h-8 w-8 animate-spin text-cyber-primary" /></div>;
  }

  const mitreList = email.mitre_techniques ? JSON.parse(email.mitre_techniques) : [];

  return (
    <div className="space-y-6">
      <div className="flex justify-between items-start">
        <div>
          <h1 className="text-xl font-extrabold tracking-wider text-white">DEEP-DIVE FORENSIC INVESTIGATION</h1>
          <p className="text-xs text-gray-500 mt-1 font-bold">Specimen ID: #{email.id} | Scanned: {new Date(email.created_at).toLocaleString()}</p>
        </div>
        <div className="flex items-center gap-2">
          <button onClick={() => api.reports.downloadReport(email.id, 'pdf', `report_${email.id}.pdf`)} className="px-3 py-1.5 border border-cyber-border rounded text-xs text-gray-300 font-bold hover:bg-gray-800">
            Export PDF
          </button>
          <button onClick={() => api.reports.downloadReport(email.id, 'csv', `iocs_${email.id}.csv`)} className="px-3 py-1.5 border border-cyber-border rounded text-xs text-gray-300 font-bold hover:bg-gray-800">
            Export CSV
          </button>
        </div>
      </div>

      {/* Risk Gauge & Explainable AI */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="glass-panel p-6 rounded-2xl text-center space-y-3 flex flex-col justify-center items-center">
          <h2 className="text-xs uppercase font-extrabold text-gray-400">Evidence Score & Classification</h2>
          <div className="text-5xl font-extrabold text-white">{email.score ?? email.risk_score}<span className="text-sm text-gray-500">/100</span></div>
          <div className="flex items-center gap-2">
            <span className={`px-3 py-1 rounded-full text-xs font-extrabold border ${
              (email.classification ?? email.risk_classification) === 'Critical' ? 'bg-cyber-danger/10 border-cyber-danger/30 text-cyber-danger' : 'bg-cyber-warning/10 border-cyber-warning/30 text-cyber-warning'
            }`}>
              {(email.classification ?? email.risk_classification ?? 'Safe').toUpperCase()}
            </span>
            <span className="px-2.5 py-1 rounded-full text-xs font-mono font-bold bg-cyber-primary/10 border border-cyber-primary/30 text-cyber-primary">
              Confidence: {email.confidence}%
            </span>
          </div>
        </div>

        <div className="lg:col-span-2 glass-panel p-6 rounded-2xl space-y-3">
          <h2 className="text-xs uppercase font-extrabold text-gray-400">Explainable AI Brief (Evidence-Based XAI)</h2>
          <p className="text-xs text-gray-200 font-medium leading-relaxed bg-cyber-primary/5 border border-cyber-primary/20 p-3 rounded-lg">
            {email.summary}
          </p>
          <p className="text-xs text-gray-400 leading-relaxed">{email.reasoning}</p>
        </div>
      </div>

      {/* Evidence Correlation Panel */}
      {email.correlation_summary && (
        <div className="glass-panel p-4 rounded-xl border border-cyber-primary/40 bg-cyber-primary/5 flex items-center gap-3 text-xs">
          <Shield className="h-5 w-5 text-cyber-primary shrink-0" />
          <div>
            <span className="font-extrabold uppercase text-cyber-primary tracking-wider text-[10px] block">Evidence Correlation Analysis</span>
            <p className="text-gray-200 font-medium">{email.correlation_summary}</p>
          </div>
        </div>
      )}

      {/* Trust Factors Table */}
      {((email.trust_factors && email.trust_factors.length > 0) || (email.evidences && email.evidences.filter(e => e.category === 'Trust' || e.weight < 0).length > 0)) && (
        <div className="glass-panel p-6 rounded-2xl space-y-4 border border-cyber-accent/30">
          <div className="flex justify-between items-center">
            <h2 className="text-xs font-extrabold uppercase tracking-wider text-cyber-accent">Trust Factors (Positive Signals)</h2>
            <span className="text-[10px] font-bold text-gray-400">Reduces Risk Score</span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-gray-800 text-gray-400 font-bold uppercase text-[9px] tracking-wider">
                <tr>
                  <th className="p-3">Stage</th>
                  <th className="p-3">Rule ID</th>
                  <th className="p-3">Score Delta</th>
                  <th className="p-3">Confidence</th>
                  <th className="p-3">Evidence Description</th>
                  <th className="p-3">Reason</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-cyber-border/50 text-xs">
                {(email.trust_factors || (email.evidences || []).filter(e => e.category === 'Trust' || e.weight < 0)).map((ev, i) => (
                  <tr key={i} className="hover:bg-gray-800/35">
                    <td className="p-3 font-semibold text-cyber-accent">{ev.stage}</td>
                    <td className="p-3 font-mono font-bold text-gray-200">{ev.rule_id || ev.rule_code}</td>
                    <td className="p-3 font-extrabold text-cyber-accent">{ev.weight}</td>
                    <td className="p-3 font-mono text-gray-300">{ev.confidence || 95}%</td>
                    <td className="p-3 text-gray-200">{ev.evidence || ev.description}</td>
                    <td className="p-3 text-gray-400">{ev.reason || 'Verified trust factor'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Risk Factors Table */}
      <div className="glass-panel p-6 rounded-2xl space-y-4 border border-cyber-danger/30">
        <div className="flex justify-between items-center">
          <h2 className="text-xs font-extrabold uppercase tracking-wider text-cyber-danger">Risk Factors (Malicious Signals)</h2>
          <span className="text-[10px] font-bold text-gray-400">Increases Risk Score</span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-gray-800 text-gray-400 font-bold uppercase text-[9px] tracking-wider">
              <tr>
                <th className="p-3">Stage</th>
                <th className="p-3">Rule ID</th>
                <th className="p-3">Score Delta</th>
                <th className="p-3">Confidence</th>
                <th className="p-3">Evidence Description</th>
                <th className="p-3">Reason</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-cyber-border/50 text-xs">
              {(email.risk_factors || (email.evidences || []).filter(e => (e.category === 'Risk' || e.weight > 0))).map((ev, i) => (
                <tr key={i} className="hover:bg-gray-800/35">
                  <td className="p-3 font-semibold text-cyber-danger">{ev.stage}</td>
                  <td className="p-3 font-mono font-bold text-gray-200">{ev.rule_id || ev.rule_code}</td>
                  <td className="p-3 font-extrabold text-cyber-danger">+{ev.weight}</td>
                  <td className="p-3 font-mono text-gray-300">{ev.confidence || 95}%</td>
                  <td className="p-3 text-gray-200">{ev.evidence || ev.description}</td>
                  <td className="p-3 text-gray-400">{ev.reason || 'Malicious threat indicator'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* MITRE ATT&CK Matrix Cards */}
      <div className="glass-panel p-6 rounded-2xl space-y-4">
        <h2 className="text-xs font-extrabold uppercase tracking-wider text-gray-300">Mapped MITRE ATT&CK Techniques</h2>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {mitreList.map((m: any, i: number) => (
            <div key={i} className="p-4 rounded-xl bg-cyber-dark/40 border border-cyber-border space-y-1 text-xs">
              <div className="flex justify-between items-center">
                <span className="font-mono font-extrabold text-cyber-primary">{m.technique_id}</span>
                <span className="font-bold text-gray-300">{m.technique_name}</span>
              </div>
              <p className="text-[11px] text-gray-400">{m.evidence}</p>
              <p className="text-[10px] text-cyber-accent font-semibold mt-2">Recommended Playbook: {m.playbook}</p>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

// --- CASES & SEARCH VIEWS ---
function CasesView({ selectedCaseId, setSelectedCaseId, setSelectedEmailId, setCurrentPage, showToast }: any) {
  const [cases, setCases] = useState<Case[]>([]);
  useEffect(() => {
    async function loadCases() {
      try {
        const c = await api.cases.getCases();
        setCases(c);
      } catch (err: any) { showToast(err.message, 'error'); }
    }
    loadCases();
  }, []);

  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-extrabold tracking-wider text-white">INCIDENT MANAGEMENT DESK</h1>
      <div className="glass-panel p-6 rounded-2xl space-y-3">
        {cases.map(c => (
          <div key={c.id} onClick={() => { setSelectedEmailId(c.email_id); setCurrentPage('analysis-detail'); }} className="p-4 rounded-xl bg-gray-800/40 border border-cyber-border cursor-pointer hover:border-cyber-primary flex justify-between items-center text-xs">
            <div>
              <h4 className="font-extrabold text-gray-200">{c.title}</h4>
              <p className="text-[10px] text-gray-500 mt-1">{c.description}</p>
            </div>
            <span className="px-3 py-1 bg-cyber-danger/10 border border-cyber-danger/30 text-cyber-danger rounded font-bold">{c.severity}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

function SearchView({ query, setQuery, results, setResults, loading, setLoading, setSelectedEmailId, setCurrentPage, showToast }: any) {
  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-extrabold tracking-wider text-white">GLOBAL IOC & THREAT EXPLORER</h1>
      <div className="glass-panel p-6 rounded-2xl text-xs text-gray-400">Search sender domains, attachment hashes, URLs, and active tickets.</div>
    </div>
  );
}

interface UploadProps { setCurrentPage: any; setSelectedEmailId: any; showToast: any; }
interface DetailProps { emailId: number; setCurrentPage: any; setSelectedCaseId: any; showToast: any; }
