import re
import email
from email import policy
from email.parser import BytesParser
import hashlib
from typing import Dict, Any, List, Tuple
import ipaddress

# Regex patterns
URL_REGEX = re.compile(r'https?://[^\s<>"]+|www\.[^\s<>"]+')
EMAIL_REGEX = re.compile(r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+')
IP_REGEX = re.compile(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b')

def calculate_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def calculate_entropy(data: bytes) -> float:
    import math
    if not data:
        return 0.0
    entropy = 0
    length = len(data)
    # Count occurrences of each byte
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    # Calculate Shannon entropy
    for count in counts:
        if count > 0:
            p = count / length
            entropy -= p * math.log2(p)
    return entropy

class EmailParserService:
    @staticmethod
    def parse_eml_bytes(content: bytes) -> Dict[str, Any]:
        """Parse raw eml bytes and return structural components."""
        msg = BytesParser(policy=policy.default).parsebytes(content)
        return EmailParserService.parse_message(msg)

    @staticmethod
    def parse_raw_text(text: str) -> Dict[str, Any]:
        """Parse raw text string as an email."""
        msg = email.message_from_string(text, policy=policy.default)
        return EmailParserService.parse_message(msg)

    @staticmethod
    def parse_message(msg: Any) -> Dict[str, Any]:
        result = {}
        
        # Core metadata
        result['subject'] = msg.get('subject', 'No Subject')
        
        # Sender extraction
        from_header = msg.get('from', '')
        result['sender'] = str(from_header)
        sender_email = ""
        email_match = EMAIL_REGEX.search(from_header)
        if email_match:
            sender_email = email_match.group(0)
        result['sender_email'] = sender_email
        
        result['reply_to'] = msg.get('reply-to', '')
        result['return_path'] = msg.get('return-path', '')
        result['date'] = msg.get('date', '')
        result['message_id'] = msg.get('message-id', '')
        
        # Extract body
        body_text = ""
        body_html = ""
        
        if msg.is_multipart():
            for part in msg.walk():
                content_type = part.get_content_type()
                content_disposition = str(part.get_content_disposition())
                
                if "attachment" not in content_disposition:
                    if content_type == "text/plain":
                        try:
                            body_text += part.get_payload(decode=True).decode(part.get_content_charset() or 'utf-8', errors='ignore')
                        except Exception:
                            pass
                    elif content_type == "text/html":
                        try:
                            body_html += part.get_payload(decode=True).decode(part.get_content_charset() or 'utf-8', errors='ignore')
                        except Exception:
                            pass
        else:
            content_type = msg.get_content_type()
            try:
                payload = msg.get_payload(decode=True).decode(msg.get_content_charset() or 'utf-8', errors='ignore')
                if content_type == "text/html":
                    body_html = payload
                else:
                    body_text = payload
            except Exception:
                pass

        result['body'] = body_text or body_html or "[Empty Email Body]"
        result['encoding'] = msg.get_content_charset() or 'utf-8'
        
        # Client identification
        result['client'] = msg.get('user-agent', msg.get('x-mailer', 'Unknown Email Client'))
        
        # Header Parsing
        headers_dict = {}
        for k, v in msg.items():
            headers_dict[k.lower()] = str(v)
            
        result['headers'] = headers_dict
        
        # Extract received chain
        received_headers = msg.get_all('received', [])
        result['received_chain'] = [str(r) for r in received_headers]
        
        # Determine originating IP (usually the last/oldest hop in received list)
        originating_ip = None
        for r_hdr in reversed(received_headers):
            ips = IP_REGEX.findall(str(r_hdr))
            for ip in ips:
                try:
                    ip_obj = ipaddress.ip_address(ip)
                    # Exclude loopback, private IPs if possible, but keep first external IP
                    if not ip_obj.is_private and not ip_obj.is_loopback:
                        originating_ip = ip
                        break
                except ValueError:
                    continue
            if originating_ip:
                break
        
        if not originating_ip and received_headers:
            # Fallback: get any IP from first received header
            ips = IP_REGEX.findall(str(received_headers[-1]))
            if ips:
                originating_ip = ips[0]
                
        result['originating_ip'] = originating_ip or 'Unknown IP'
        
        # Extract Auth Results (SPF, DKIM, DMARC)
        auth_results = msg.get('authentication-results', '')
        result['auth_results_raw'] = auth_results
        
        spf = 'None'
        dkim = 'None'
        dmarc = 'None'
        
        # Parse SPF from Received-SPF header if available
        received_spf = msg.get('received-spf', '')
        if received_spf:
            if 'pass' in received_spf.lower(): spf = 'Pass'
            elif 'fail' in received_spf.lower(): spf = 'Fail'
            elif 'softfail' in received_spf.lower(): spf = 'Softfail'
            
        # Fallback to parse Authentication-Results
        if auth_results:
            ar_lower = auth_results.lower()
            if 'spf=' in ar_lower:
                if 'spf=pass' in ar_lower: spf = 'Pass'
                elif 'spf=fail' in ar_lower: spf = 'Fail'
                elif 'spf=softfail' in ar_lower: spf = 'Softfail'
            if 'dkim=' in ar_lower:
                if 'dkim=pass' in ar_lower: dkim = 'Pass'
                elif 'dkim=fail' in ar_lower: dkim = 'Fail'
            if 'dmarc=' in ar_lower:
                if 'dmarc=pass' in ar_lower: dmarc = 'Pass'
                elif 'dmarc=fail' in ar_lower: dmarc = 'Fail'
                
        result['spf'] = spf
        result['dkim'] = dkim
        result['dmarc'] = dmarc
        
        # Return path mismatch check
        result['return_path_mismatch'] = False
        if result['return_path'] and result['sender_email']:
            clean_rp = EMAIL_REGEX.search(result['return_path'])
            if clean_rp:
                rp_email = clean_rp.group(0).lower()
                if rp_email != result['sender_email'].lower():
                    result['return_path_mismatch'] = True

        # Extract URLs
        search_content = f"{body_text} {body_html}"
        urls = list(set(URL_REGEX.findall(search_content)))
        result['urls'] = [u.rstrip(').,;\"\'') for u in urls]
        
        # Extract Domains
        domains = []
        for url in result['urls']:
            domain_match = re.search(r'https?://([^/:\s]+)', url)
            if domain_match:
                domains.append(domain_match.group(1))
        result['domains'] = list(set(domains))
        
        # Extract IPs from body
        ips = list(set(IP_REGEX.findall(search_content)))
        result['ips'] = ips
        
        # Extract attachments
        attachments = []
        if msg.is_multipart():
            for part in msg.walk():
                if part.get_content_disposition() == 'attachment':
                    filename = part.get_filename() or 'Unnamed_Attachment'
                    file_data = part.get_payload(decode=True) or b''
                    
                    # Calculate entropy and metadata
                    sha256 = calculate_sha256(file_data)
                    size = len(file_data)
                    content_type = part.get_content_type()
                    entropy = calculate_entropy(file_data)
                    
                    # Check for macro extensions or executable structures
                    contains_macros = False
                    is_executable = False
                    
                    # Common executable extensions
                    ext = filename.split('.')[-1].lower() if '.' in filename else ''
                    if ext in ['exe', 'dll', 'bat', 'cmd', 'vbs', 'ps1', 'scr', 'pif', 'msi']:
                        is_executable = True
                    
                    # Office files containing macros
                    if ext in ['docm', 'xlsm', 'pptm', 'dotm', 'xltm']:
                        contains_macros = True
                    
                    # Double extension checks e.g., invoice.pdf.exe
                    double_ext = False
                    parts = filename.split('.')
                    if len(parts) > 2 and parts[-1].lower() in ['exe', 'scr', 'zip', 'cab', 'bat', 'js']:
                        double_ext = True
                        
                    # Calculate basic malware likelihood
                    likelihood = "Low"
                    if is_executable:
                        likelihood = "Critical"
                    elif contains_macros or double_ext:
                        likelihood = "High"
                    elif entropy > 7.0 and ext in ['zip', 'rar', '7z']:
                        likelihood = "Medium"
                        
                    attachments.append({
                        'filename': filename,
                        'file_size': size,
                        'file_type': content_type,
                        'sha256': sha256,
                        'entropy': round(entropy, 2),
                        'contains_macros': contains_macros,
                        'double_extension': double_ext,
                        'malware_likelihood': likelihood,
                        'data': file_data
                    })
                    
        result['attachments'] = attachments
        return result
