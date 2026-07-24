const BASE_URL = '/api/v1';

export interface User {
  id: number;
  email: string;
  full_name: string | null;
  role: string;
  is_active: boolean;
  is_verified: boolean;
}

export interface GmailAccount {
  id: number;
  user_id: number;
  email_address: string;
  is_active: boolean;
  last_synced_at: string | null;
  auto_label_enabled: boolean;
  created_at: string;
}

export interface DetectionEvidence {
  id?: number;
  stage: string;
  rule_id?: string;
  rule_code?: string;
  category: 'Trust' | 'Risk' | 'Neutral';
  weight: number;
  confidence: number;
  evidence?: string;
  description?: string;
  reason?: string | null;
  raw_data?: string | null;
}

export interface Attachment {
  id: number;
  filename: string;
  file_size: number;
  file_type: string;
  sha256: string;
  entropy: number;
  contains_macros: boolean;
  mime_mismatch: boolean;
  is_encrypted_archive: boolean;
  double_extension: boolean;
  malware_likelihood: string;
}

export interface HeaderAnalysis {
  id: number;
  spf: string;
  dkim: string;
  dmarc: string;
  arc_status: string;
  auth_results: string;
  return_path_mismatch: boolean;
  received_chain: string;
  originating_ip: string;
  header_anomalies: string;
}

export interface URLAnalysis {
  id: number;
  url: string;
  domain: string;
  domain_age_days: number;
  is_https: boolean;
  whois_info: string;
  suspicious_keywords: boolean;
  typosquatting_detected: boolean;
  homoglyph_detected: boolean;
  google_safe_browsing: string;
  virustotal_verdict: string;
  verdict: string;
  redirect_chain: string;
  is_shortened: boolean;
}

export interface IOC {
  id: number;
  email_id: number;
  ioc_type: string;
  value: string;
  verdict: string;
  description: string | null;
}

export interface EmailAnalysis {
  id: number;
  subject: string;
  sender: string;
  sender_email: string;
  reply_to: string;
  return_path: string;
  date: string;
  message_id: string;
  body: string;
  body_html: string | null;
  client: string;
  encoding: string;
  risk_score?: number;
  score?: number;
  risk_classification?: string;
  classification?: string;
  confidence: number;
  correlation_summary?: string | null;
  summary: string;
  reasoning: string;
  recommendations: string;
  mitre_techniques: string | null;
  created_at: string;
  trust_factors?: DetectionEvidence[];
  risk_factors?: DetectionEvidence[];
  evidence?: DetectionEvidence[];
  evidences?: DetectionEvidence[];
  attachments: Attachment[];
  headers: HeaderAnalysis | null;
  url_analyses: URLAnalysis[];
  iocs: IOC[];
}

export interface CaseNote {
  id: number;
  note_text: string;
  created_at: string;
  author: User;
}

export interface Case {
  id: number;
  email_id: number;
  title: string;
  description: string;
  status: string;
  severity: string;
  created_at: string;
  updated_at: string;
  email: EmailAnalysis;
  assignee: User | null;
  creator: User;
  notes: CaseNote[];
}

export interface DashboardData {
  metrics: {
    total_emails: number;
    critical: number;
    high_risk: number;
    medium_risk: number;
    low_risk: number;
    safe: number;
  };
  recent_investigations: Case[];
  latest_ioc_detections: IOC[];
  mitre_attack_mapping: { technique: string; name: string; count: number }[];
  threat_trends: { date: string; avg_score: number; count: number }[];
  top_senders: { domain: string; count: number }[];
  top_brands: { brand: string; count: number }[];
  activity_feed: { id: number; user: string; action: string; target: string; timestamp: string }[];
}

function parseErrorMessage(errorData: any, fallback: string): string {
  if (typeof errorData?.detail === 'string') return errorData.detail;
  if (Array.isArray(errorData?.detail)) {
    return errorData.detail.map((e: any) => e.msg || JSON.stringify(e)).join('; ');
  }
  if (errorData?.message) return errorData.message;
  return fallback;
}

async function request(endpoint: string, options: RequestInit = {}): Promise<any> {
  const token = localStorage.getItem('token');
  const headers = new Headers(options.headers || {});
  
  if (token && !headers.has('Authorization')) {
    headers.set('Authorization', `Bearer ${token}`);
  }
  
  const response = await fetch(`${BASE_URL}${endpoint}`, {
    ...options,
    headers,
  });
  
  if (response.status === 401) {
    localStorage.removeItem('token');
    throw new Error('Session expired. Please log in again.');
  }
  
  if (!response.ok) {
    const errorData = await response.json().catch(() => ({}));
    throw new Error(parseErrorMessage(errorData, 'Network request error'));
  }
  
  return response.json();
}

export const api = {
  auth: {
    login: async (email: string, password: str): Promise<{ access_token: string; user: User }> => {
      const response = await fetch(`${BASE_URL}/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, password }),
      });
      if (!response.ok) {
        const errorData = await response.json().catch(() => ({}));
        throw new Error(parseErrorMessage(errorData, 'Authentication failed'));
      }
      const data = await response.json();
      localStorage.setItem('token', data.access_token);
      return data;
    },
    register: async (email: string, password: str, full_name: string, role: string): Promise<User> => {
      const response = await fetch(`${BASE_URL}/auth/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, password, full_name, role }),
      });
      if (!response.ok) {
        const errorData = await response.json().catch(() => ({}));
        throw new Error(parseErrorMessage(errorData, 'Registration failed'));
      }
      return response.json();
    },
    me: async (): Promise<User> => {
      return request('/auth/me');
    },
    logout: () => {
      localStorage.removeItem('token');
    }
  },
  
  gmail: {
    getAuthUrl: async (): Promise<{ auth_url: string }> => {
      return request('/gmail/auth-url');
    },
    getAccounts: async (): Promise<GmailAccount[]> => {
      return request('/gmail/accounts');
    },
    disconnectAccount: async (accountId: number): Promise<void> => {
      return request(`/gmail/accounts/${accountId}`, { method: 'DELETE' });
    },
    getProfile: async (): Promise<any> => {
      return request('/gmail/profile');
    },
    getMessages: async (): Promise<any[]> => {
      return request('/gmail/messages');
    },
    getMessageDetail: async (id: string): Promise<any> => {
      return request(`/gmail/messages/${id}`);
    },
    triggerSync: async (): Promise<any> => {
      return request('/gmail/sync', { method: 'POST' });
    },
    getHistory: async (): Promise<any> => {
      return request('/gmail/history');
    },
    getLabels: async (): Promise<any[]> => {
      return request('/gmail/labels');
    }
  },
  
  dashboard: {
    getMetrics: async (): Promise<DashboardData> => {
      return request('/dashboard');
    },
    getEvaluation: async (): Promise<any> => {
      return request('/dashboard/evaluation');
    }
  },
  
  upload: {
    uploadFile: async (file: File): Promise<EmailAnalysis> => {
      const formData = new FormData();
      formData.append('file', file);
      
      const token = localStorage.getItem('token');
      const headers = new Headers();
      if (token) headers.set('Authorization', `Bearer ${token}`);
      
      const response = await fetch(`${BASE_URL}/upload`, {
        method: 'POST',
        headers,
        body: formData,
      });
      
      if (!response.ok) {
        const errorData = await response.json().catch(() => ({}));
        throw new Error(parseErrorMessage(errorData, 'Upload failed'));
      }
      return response.json();
    },
    getAnalysis: async (id: number): Promise<EmailAnalysis> => {
      return request(`/analysis/${id}`);
    }
  },
  
  cases: {
    getCases: async (statusFilter?: string, severityFilter?: string): Promise<Case[]> => {
      let query = '';
      const params = [];
      if (statusFilter) params.push(`status_filter=${statusFilter}`);
      if (severityFilter) params.push(`severity_filter=${severityFilter}`);
      if (params.length > 0) query = `?${params.join('&')}`;
      return request(`/cases${query}`);
    },
    createCase: async (emailId: number, title: string, description: string, severity: string, assigneeId?: number): Promise<Case> => {
      return request('/cases', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email_id: emailId, title, description, severity, assignee_id: assigneeId })
      });
    },
    updateCase: async (id: number, updates: { status?: string; severity?: string; assignee_id?: number }): Promise<Case> => {
      return request(`/cases/${id}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(updates)
      });
    },
    addNote: async (caseId: number, noteText: string): Promise<CaseNote> => {
      return request(`/cases/${caseId}/notes`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ note_text: noteText })
      });
    }
  },
  
  search: {
    globalSearch: async (q: string): Promise<{ query: string; results: { emails: any[]; cases: any[]; iocs: any[] } }> => {
      return request(`/search?q=${encodeURIComponent(q)}`);
    }
  },
  
  reports: {
    downloadReport: async (emailId: number, format: 'pdf' | 'json' | 'csv', filename: string): Promise<void> => {
      const token = localStorage.getItem('token');
      const response = await fetch(`${BASE_URL}/reports/${emailId}?format=${format}`, {
        headers: token ? { 'Authorization': `Bearer ${token}` } : {},
      });
      if (!response.ok) throw new Error('Failed to download report');
      
      const blob = await response.blob();
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      window.URL.revokeObjectURL(url);
    }
  }
};
