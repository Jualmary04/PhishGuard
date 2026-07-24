from typing import Dict, Any, List

EXECUTABLE_EXTENSIONS = ['exe', 'dll', 'bat', 'cmd', 'ps1', 'scr', 'vbs', 'pif', 'msi', 'iso', 'img', 'lnk', 'hta', 'js', 'jar']
MACRO_EXTENSIONS = ['docm', 'xlsm', 'pptm', 'dotm', 'xltm']

class Stage4AttachmentAnalyzer:
    @staticmethod
    def analyze(parsed_data: Dict[str, Any]) -> List[Dict[str, Any]]:
        evidences = []
        attachments = parsed_data.get("attachments", [])
        
        for att in attachments:
            filename = att.get("filename", "")
            ext = filename.split(".")[-1].lower() if "." in filename else ""
            file_type = att.get("file_type", "").lower()
            entropy = att.get("entropy", 0.0)
            has_macro = ext in MACRO_EXTENSIONS or att.get("contains_macros", False)
            is_exe = ext in EXECUTABLE_EXTENSIONS
            is_encrypted = ext in ['zip', 'rar', '7z'] and att.get("is_encrypted_archive", False)
            
            # 1. Executable / ISO / LNK File Detection
            if is_exe:
                evidences.append({
                    "stage": "Stage 4: Attachment",
                    "rule_code": "ATTACH_EXECUTABLE_LNK_ISO",
                    "category": "Risk",
                    "weight": 40,
                    "confidence": 98,
                    "description": f"Attachment '{filename}' is an executable, script, or container payload (.{ext})",
                    "reason": "Executable files in emails represent high risk payload delivery",
                    "raw_data": f"Filename: {filename} | Ext: {ext}"
                })
                
            # 2. Macro-Enabled Document
            if has_macro:
                evidences.append({
                    "stage": "Stage 4: Attachment",
                    "rule_code": "ATTACH_VBA_MACRO",
                    "category": "Risk",
                    "weight": 40,
                    "confidence": 95,
                    "description": f"Office document '{filename}' contains active VBA macro scripts",
                    "reason": "Macros are commonly used to execute downloader payloads",
                    "raw_data": f"Filename: {filename} | Ext: {ext}"
                })

            # 3. Double Extension Trick e.g. invoice.pdf.exe
            parts = filename.split(".")
            if len(parts) > 2 and parts[-1].lower() in EXECUTABLE_EXTENSIONS:
                evidences.append({
                    "stage": "Stage 4: Attachment",
                    "rule_code": "ATTACH_DOUBLE_EXTENSION",
                    "category": "Risk",
                    "weight": 30,
                    "confidence": 95,
                    "description": f"Attachment '{filename}' uses a deceptive double-extension trick",
                    "reason": "Disguises executable content behind fake document extensions",
                    "raw_data": f"Filename: {filename}"
                })

            # 4. MIME Type vs Extension Mismatch
            if is_exe and "pdf" in file_type:
                evidences.append({
                    "stage": "Stage 4: Attachment",
                    "rule_code": "ATTACH_MIME_MISMATCH",
                    "category": "Risk",
                    "weight": 25,
                    "confidence": 90,
                    "description": f"Attachment '{filename}' exhibits a MIME type mismatch (Declared: {file_type})",
                    "reason": "Declared MIME type hides actual binary format",
                    "raw_data": f"Filename: {filename} | Declared MIME: {file_type}"
                })

            # 5. Encrypted / Password-Protected Archive
            if is_encrypted:
                evidences.append({
                    "stage": "Stage 4: Attachment",
                    "rule_code": "ATTACH_ENCRYPTED_ARCHIVE",
                    "category": "Risk",
                    "weight": 25,
                    "confidence": 90,
                    "description": f"Archive attachment '{filename}' is encrypted/password-protected",
                    "reason": "Password protection prevents gateway security scanning",
                    "raw_data": f"Filename: {filename}"
                })

            # 6. High Shannon Entropy (> 7.2) Fix:
            # PDFs and compressed documents naturally have high entropy. High entropy alone is Informational (weight 0).
            if entropy > 7.2:
                if is_exe or has_macro or is_encrypted or (len(parts) > 2 and parts[-1].lower() in EXECUTABLE_EXTENSIONS):
                    evidences.append({
                        "stage": "Stage 4: Attachment",
                        "rule_code": "ATTACH_HIGH_ENTROPY_RISK",
                        "category": "Risk",
                        "weight": 20,
                        "confidence": 90,
                        "description": f"Attachment '{filename}' possesses high Shannon entropy ({entropy}) combined with payload indicators",
                        "reason": "High entropy combined with executable or macro payload indicates packing/encryption",
                        "raw_data": f"Filename: {filename} | Entropy: {entropy}"
                    })
                else:
                    evidences.append({
                        "stage": "Stage 4: Attachment",
                        "rule_code": "ATTACH_ENTROPY_INFORMATIONAL",
                        "category": "Neutral",
                        "weight": 0,
                        "confidence": 95,
                        "description": f"Attachment '{filename}' exhibits normal high entropy ({entropy}) due to standard PDF/font compression",
                        "reason": "High entropy in clean PDF/document formats without code execution is expected (No Score Applied)",
                        "raw_data": f"Filename: {filename} | Entropy: {entropy}"
                    })

        return evidences
