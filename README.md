
<img width="531" height="197" alt="image" src="https://github.com/user-attachments/assets/0d9b864c-929c-4ee0-b0cc-7f1e40e55a6d" />

# PhishGuard AI - Enterprise SOC Triage Platform

PhishGuard AI is a modern, full-stack phishing email triage and threat analysis platform. It provides Security Operations Center (SOC) analysts with a centralized interface to upload suspicious emails, parse headers and attachments, perform AI-powered threat analysis, map detected patterns to the MITRE ATT&CK matrix, generate case tickets, and export detailed forensic reports.

---

## Technical Architecture

* **Frontend**: React (v18) + TypeScript + Vite + Tailwind CSS + Recharts + Lucide Icons
* **Backend**: Python FastAPI (v0.100+)
* **Database**: PostgreSQL (Docker environment) / SQLite (Local fallback file `phishguard.db`)
* **Authentication**: JSON Web Token (JWT) with password hashing via bcrypt
* **AI Analysis**: OpenAI GPT-4o API (Service layer has an automated heuristic simulation fallback if no API key is specified)

---

## Getting Started

### Method 1: Using Docker Compose (Recommended)
This method spins up a PostgreSQL database, the Python backend container, and the React development server container.

1. Install [Docker](https://www.docker.com/) and Docker Compose.
2. Navigate to the project root directory.
3. Configure environment variables in `.env` (optional, for OpenAI capability):
   ```env
   OPENAI_API_KEY=your_openai_api_key_here
   ```
4. Build and start the orchestration stack:
   ```bash
   docker-compose up --build
   ```
5. Access the platforms:
   * **SOC UI**: `http://localhost:5173`
   * **Backend API Docs (Swagger)**: `http://localhost:8000/docs`

---

### Method 2: Local Installation (Manual)

#### 1. Setup Backend
1. Navigate to `backend/`
2. Create and activate a virtual environment:
   ```bash
   python -m venv venv
   # On Windows:
   venv\Scripts\activate
   # On Linux/macOS:
   source venv/bin/activate
   ```
3. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
4. Run the FastAPI development server:
   ```bash
   uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
   ```

#### 2. Setup Frontend
1. Open a new terminal and navigate to `frontend/`
2. Install npm modules:
   ```bash
   npm install
   ```
3. Start the React/Vite server:
   ```bash
   npm run dev
   ```
4. Open your browser to `http://localhost:5173`

---

## Seed Credentials
On startup, the system automatically initializes the database tables and seeds it with three SOC roles for evaluation:

| Profile Name | Corporate Email | Password | Cleared Security Role |
|---|---|---|---|
| **Sarah Connor** | `admin@phishguard.ai` | `adminpassword` | **Administrator** |
| **John Doe** | `analyst@phishguard.ai` | `analystpassword` | **SOC Analyst** |
| **Alex Mercer** | `lead@phishguard.ai` | `leadpassword` | **Team Lead** |

---

## Key Features
<img width="1902" height="1005" alt="Screenshot 2026-07-24 101642" src="https://github.com/user-attachments/assets/e82ca641-b73e-47ad-9269-d0bc4e5d5574" />
<img width="1882" height="1017" alt="Screenshot 2026-07-24 101721" src="https://github.com/user-attachments/assets/363aae4d-a398-4c3c-ad42-76fdf993826d" />




1. **Envelope Header Parsing**: Extracts SPF, DKIM, DMARC auth results, originating sending IP, message IDs, received chain jumps, and flag mismatches in Return-Path.
2. **URL Safety Analyzer**: Inspects links for HTTPS protocols, domain registration age, typosquatting checks (impersonating domains like `micros0ft`), WHOIS, Google Safe Browsing reputation verdicts, and redirect chains.
3. **Malware Payload Parser**: Computes file entropy, flags double extensions (e.g. `invoice.pdf.exe`), flags Office macro-enabled types (.docm, .xlsm), and evaluates malware likelihood.
4. **MITRE ATT&CK Mapping**: Auto-correlates indicators to specific adversarial techniques (e.g. `T1566.001` Spearphishing Attachment, `T1204` User Execution).
5. **IOC Extraction**: Aggregates all domains, hashes, and sending IPs into a copyable index with CSV export capabilities.
6. **Case Desk Triage**: Allows analysts to log ticket notes, assign triage severity levels, select assignees, and review ticket logs on a timeline.
7. **Forensic Reports**: Supports PDF, JSON, and IOC-CSV downloads.

---

## API Documentation
The API router exports standard OpenAPI endpoints:
* `POST /api/v1/auth/register` - Create user
* `POST /api/v1/auth/login` - Authenticate & get JWT token
* `GET /api/v1/auth/me` - Get profile details
* `POST /api/v1/upload` - Drag-and-drop file upload & parse (EML/MSG/Text/PDF/Image)
* `POST /api/v1/analyze` - Paste text email input
* `GET /api/v1/analysis/{id}` - Fetch detailed triage specs
* `GET /api/v1/dashboard` - Get widgets metrics & weekly trend graphs
* `GET /api/v1/cases` - Get active incident tickets list
* `POST /api/v1/cases` - Generate new incident case
* `PUT /api/v1/cases/{id}` - Update severity/assignee/status
* `POST /api/v1/cases/{id}/notes` - Append case notes
* `GET /api/v1/reports/{id}` - Generate report stream (PDF, JSON, CSV)
* `GET /api/v1/search` - Global query search
