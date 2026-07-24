import os
import re
import logging

logger = logging.getLogger("phishguard.startup_validator")

# Define target keywords to flag
AUDIT_KEYWORDS = [
    r"authenticated_user@gmail\.com",
    r"Authenticated Analyst",
    r"demo@gmail\.com",
    r"test@gmail\.com",
    r"ya29\.live_token",
    r"live_refresh",
    r"mockData",
    r"mockApi",
    r"sampleData",
    r"mock_email",
    r"mock_incident",
    r"mock_case",
    r"dummy_data",
    r"placeholder_account",
    r"seeded_statistics"
]

EXCLUDE_DIRS = {
    "venv",
    "node_modules",
    ".git",
    "__pycache__",
    ".pytest_cache",
    "dist",
    "build"
}

EXCLUDE_FILES = {
    "startup_validator.py",
    "walkthrough.md",
    "implementation_plan.md",
    "task.md",
    "mock_data_audit_report.md"
}

class StartupValidator:
    @staticmethod
    def run_audit() -> dict:
        """Scan codebase files for potential mock telemetry, credentials, or placeholders."""
        logger.info("[STARTUP-AUDIT] Running security audit for mock data & hardcoded test credentials...")
        
        # Determine project root directory (two levels up from backend/app/services)
        base_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
        
        findings = []
        files_scanned = 0
        
        for root, dirs, files in os.walk(base_dir):
            # Prune directory tree
            dirs[:] = [d for d in dirs if d not in EXCLUDE_DIRS]
            
            for file in files:
                if file in EXCLUDE_FILES:
                    continue
                    
                # Only check code, configuration, and JSON files
                if not file.endswith((".py", ".ts", ".tsx", ".js", ".jsx", ".json", ".html", ".css", ".env")):
                    continue
                    
                file_path = os.path.join(root, file)
                files_scanned += 1
                
                try:
                    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                        
                    for pattern in AUDIT_KEYWORDS:
                        matches = list(re.finditer(pattern, content, re.IGNORECASE))
                        if matches:
                            rel_path = os.path.relpath(file_path, base_dir)
                            for match in matches:
                                line_no = content.count("\n", 0, match.start()) + 1
                                line_content = content.split("\n")[line_no - 1].strip()
                                findings.append({
                                    "file": rel_path,
                                    "line": line_no,
                                    "pattern": pattern,
                                    "matched_text": match.group(0),
                                    "snippet": line_content[:120]
                                })
                except Exception as ex:
                    logger.debug(f"Failed to scan file {file_path}: {str(ex)}")
                    
        # Log findings
        if findings:
            logger.warning(f"[STARTUP-AUDIT] Found {len(findings)} potential mock/placeholder entries in {files_scanned} scanned files:")
            for find in findings:
                logger.warning(f"  - {find['file']}:{find['line']} | Matched: '{find['matched_text']}' | Snippet: {find['snippet']}")
        else:
            logger.info(f"[STARTUP-AUDIT] Clean pass! Checked {files_scanned} files. No mock/placeholder accounts or credentials detected.")
            
        return {
            "files_scanned": files_scanned,
            "findings_count": len(findings),
            "findings": findings
        }
