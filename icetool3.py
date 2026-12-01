import argparse
from datetime import datetime
import hashlib
import ipaddress
import json
import os
import re
import socket
import ssl
import stat
import sys
import time
import urllib.request
import urllib.error

# ANSI Color Codes for Terminal Output
GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
RESET = "\033[0m"

def print_banner():
    """Displays the Icytool3 ASCII art dashboard banner."""
    banner = f"""{CYAN}
 ██╗ ██████╗██╗   ██╗████████╗ ██████╗  ██████╗  ██╗     ██████╗ ██████╗ 
 ██║██╔════╝╚██╗ ██╔╝╚══██╔══╝██╔═══██╗██╔═══██╗███║    ██╔════╝ ╚════██╗
 ██║██║      ╚████╔╝    ██║   ██║   ██║██║   ██║╚██║    ██║  ███╗ █████╔╝
 ██║██║       ╚██╔╝     ██║   ██║   ██║██║   ██║ ██║    ██║   ██║██╔═══╝ 
 ██║╚██████╗   ██║      ██║   ╚██████╔╝╚██████╔╝ ██║    ╚██████╔╝███████╗
 ╚═╝ ╚═════╝   ╚═╝      ╚═╝    ╚═════╝  ╚═════╝  ╚═╝     ╚═════╝ ╚══════╝
{RESET}"""
    print(banner)
    print(f"{CYAN}=================================================={RESET}")
    print(f"{CYAN}   DEFENSIVE SECURITY UTILITY & AUDIT DASHBOARD   {RESET}")
    print(f"{CYAN}=================================================={RESET}")

def check_password_strength(password):
    """Evaluates password complexity based on length and character variety."""
    score = 0
    feedback = []

    if len(password) >= 10:
        score += 1
    else:
        feedback.append("Password should be at least 10 characters long.")

    if re.search(r"[A-Z]", password) and re.search(r"[a-z]", password):
        score += 1
    else:
        feedback.append("Include both uppercase and lowercase letters.")

    if re.search(r"\d", password):
        score += 1
    else:
        feedback.append("Include at least one number.")

    if re.search(r"[!@#$%^&*(),.?\":{}|<>]", password):
        score += 1
    else:
        feedback.append("Include at least one special character.")

    result = {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "tool": "Password Strength Check",
        "score": f"{score}/4",
        "suggestions": feedback if feedback else ["Strong password!"]
    }
    
    print(f"\n--- Password Strength Score: {score}/4 ---")
    if feedback:
        print(f"{YELLOW}Suggestions:{RESET}")
        for tip in feedback:
            print(f" - {tip}")
    else:
        print(f"{GREEN}Strong password!{RESET}")
        
    return result

def generate_file_hash(filepath):
    """Generates a SHA-256 hash to verify file integrity."""
    sha256_hash = hashlib.sha256()
    try:
        with open(filepath, "rb") as f:
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)
        file_hash = sha256_hash.hexdigest()
        print(f"\n{GREEN}SHA-256 Hash for {filepath}:{RESET}\n{file_hash}")
        return {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "tool": "File Hash", 
            "filepath": filepath, 
            "sha256": file_hash, 
            "status": "success"
        }
    except FileNotFoundError:
        print(f"\n{RED}Error: The file '{filepath}' was not found.{RESET}")
        return {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "tool": "File Hash", 
            "filepath": filepath, 
            "status": "file_not_found"
        }

def hash_text(text):
    """Generates a SHA-256 hash for a given text string."""
    hash_result = hashlib.sha256(text.encode('utf-8')).hexdigest()
    print(f"\n{GREEN}SHA-256 Hash of text:{RESET}\n{hash_result}")
    return {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "tool": "Text Hash", 
        "sha256": hash_result
    }

def check_file_permissions(filepath):
    """Checks and displays basic file permissions and accessibility."""
    try:
        file_stat = os.stat(filepath)
        mode = file_stat.st_mode
        perms = {
            "octal_mode": oct(mode & 0o777),
            "owner_read": bool(mode & stat.S_IRUSR),
            "owner_write": bool(mode & stat.S_IWUSR),
            "owner_execute": bool(mode & stat.S_IXUSR)
        }
        print(f"\n{GREEN}--- File Permissions for {filepath} ---{RESET}")
        print(f"Octal Mode: {perms['octal_mode']}")
        print(f" - Owner Read: {perms['owner_read']}")
        print(f" - Owner Write: {perms['owner_write']}")
        print(f" - Owner Execute: {perms['owner_execute']}")
        return {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "tool": "File Permissions", 
            "filepath": filepath, 
            "permissions": perms, 
            "status": "success"
        }
    except FileNotFoundError:
        print(f"\n{RED}Error: The file '{filepath}' was not found.{RESET}")
        return {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "tool": "File Permissions", 
            "filepath": filepath, 
            "status": "file_not_found"
        }

def validate_ip_and_port(ip_input, port_input):
    """Validates IP address format and port number range."""
    if not ip_input:
        ip_input = input("Enter IP address to validate (IPv4 or IPv6): ").strip()
    if not port_input:
        port_input = input("Enter port number to validate (1-65535): ").strip()

    ip_status = "invalid"
    ip_version = None
    try:
        parsed_ip = ipaddress.ip_address(ip_input)
        ip_status = "valid"
        ip_version = parsed_ip.version
        print(f"{GREEN}[Valid] '{parsed_ip}' is a valid {ip_version} address.{RESET}")
    except ValueError:
        print(f"{RED}[Invalid] '{ip_input}' is not a valid IP address.{RESET}")

    port_status = "invalid"
    try:
        port_num = int(port_input)
        if 1 <= port_num <= 65535:
            port_status = "valid"
            print(f"{GREEN}[Valid] Port {port_num} is within the valid network port range.{RESET}")
        else:
            print(f"{RED}[Invalid] Port {port_num} is out of range (must be 1-65535).{RESET}")
    except ValueError:
        print(f"{RED}[Invalid] '{port_input}' is not an integer.{RESET}")

    return {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "tool": "IP and Port Validation",
        "ip_input": ip_input,
        "ip_status": ip_status,
        "ip_version": ip_version,
        "port_input": port_input,
        "port_status": port_status
    }

def calculate_subnet(cidr_input):
    """Calculates network details from a CIDR notation range."""
    if not cidr_input:
        cidr_input = input("Enter network CIDR (e.g., 192.168.1.0/24): ").strip()
    
    try:
        net = ipaddress.ip_network(cidr_input, strict=False)
        details = {
            "network_address": str(net.network_address),
            "netmask": str(net.netmask),
            "broadcast_address": str(net.broadcast_address),
            "total_hosts": net.num_addresses,
            "hosts_range": f"{list(net.hosts())[0]} - {list(net.hosts())[-1]}" if net.num_addresses > 2 else "N/A"
        }
        
        print(f"\n{CYAN}--- Subnet Details for {net} ---{RESET}")
        print(f"Network Address: {details['network_address']}")
        print(f"Netmask:         {details['netmask']}")
        print(f"Broadcast:       {details['broadcast_address']}")
        print(f"Total Hosts:     {details['total_hosts']}")
        if details['total_hosts'] > 2:
            print(f"Usable Range:    {details['hosts_range']}")
            
        return {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "tool": "CIDR Subnet Calculator",
            "cidr": str(net),
            "details": details,
            "status": "success"
        }
    except ValueError as e:
        print(f"{RED}[Error] Invalid CIDR format: {e}{RESET}")
        return {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "tool": "CIDR Subnet Calculator",
            "cidr": cidr_input,
            "status": "error"
        }

def analyze_log_file(filepath):
    """Searches a log file for common failed login attempt keywords."""
    if not filepath:
        filepath = input("Enter log file path to analyze: ").strip()
        
    keywords = ["failed", "failure", "invalid", "unauthorized", "bad password"]
    
    try:
        matches = []
        with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
            for line_num, line in enumerate(f, 1):
                lower_line = line.lower()
                if any(kw in lower_line for kw in keywords):
                    matches.append({"line": line_num, "content": line.strip()})
        
        print(f"\n{CYAN}--- Log Analysis Results for {filepath} ---{RESET}")
        if matches:
            print(f"{YELLOW}Found {len(matches)} potential security event(s):{RESET}")
            for item in matches[:15]:
                print(f"Line {item['line']}: {item['content']}")
            if len(matches) > 15:
                print(f"... and {len(matches) - 15} more matches.")
        else:
            print(f"{GREEN}No suspicious failed login patterns found.{RESET}")
        
        return {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "tool": "Log Analysis", 
            "filepath": filepath, 
            "total_matches": len(matches), 
            "matches": matches, 
            "status": "success"
        }
    except FileNotFoundError:
        print(f"\n{RED}Error: The file '{filepath}' was not found.{RESET}")
        return {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "tool": "Log Analysis", 
            "filepath": filepath, 
            "status": "file_not_found"
        }

def check_web_headers(url_input):
    """Audits website HTTP response headers for defensive security configurations."""
    if not url_input:
        url_input = input("Enter website URL (e.g., https://example.com): ").strip()
    
    if not url_input.startswith("http://") and not url_input.startswith("https://"):
        url_input = "https://" + url_input
        
    print(f"\n{CYAN}--- Auditing Web Security Headers for {url_input} ---{RESET}")
    
    security_headers = [
        "Strict-Transport-Security",
        "Content-Security-Policy",
        "X-Frame-Options",
        "X-Content-Type-Options",
        "X-XSS-Protection"
    ]
    
    found_headers = {}
    missing_headers = []
    
    try:
        req = urllib.request.Request(url_input, headers={'User-Agent': 'Mozilla/5.0'})
        with urllib.request.urlopen(req, timeout=5) as response:
            headers = response.headers
            for header in security_headers:
                if header in headers:
                    found_headers[header] = headers[header]
                    print(f"{GREEN}[OK] {header}: Present{RESET}")
                else:
                    missing_headers.append(header)
                    print(f"{RED}[!] Missing Header: {header}{RESET}")
                    
        return {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "tool": "Web Security Header Audit",
            "url": url_input,
            "found_headers": found_headers,
            "missing_headers": missing_headers,
            "status": "success"
        }
    except Exception as e:
        print(f"{RED}[Error] Could not connect to {url_input}: {e}{RESET}")
        return {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "tool": "Web Security Header Audit",
            "url": url_input,
            "status": "connection_failed",
            "error": str(e)
        }

def check_ssl_expiration(hostname_input):
    """Checks SSL/TLS certificate expiration date for a given domain."""
    if not hostname_input:
        hostname_input = input("Enter domain or hostname (e.g., github.com): ").strip()
    
    hostname = hostname_input.replace("https://", "").replace("http://", "").split("/")[0]
    
    print(f"\n{CYAN}--- Checking SSL/TLS Certificate for {hostname} ---{RESET}")
    
    context = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                
                not_after = cert.get('notAfter')
                expiry_date = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                days_remaining = (expiry_date - datetime.utcnow()).days
                
                print(f"Expires On: {expiry_date.strftime('%Y-%m-%d %H:%M:%S')} UTC")
                if days_remaining > 30:
                    print(f"{GREEN}[Valid] Certificate is valid for {days_remaining} more days.{RESET}")
                elif 0 < days_remaining <= 30:
                    print(f"{YELLOW}[Warning] Certificate expires soon! Only {days_remaining} days remaining.{RESET}")
                else:
                    print(f"{RED}[Expired] Certificate expired {abs(days_remaining)} days ago!{RESET}")
                    
                return {
                    "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "tool": "SSL Certificate Expiration Check",
                    "hostname": hostname,
                    "expires_at": expiry_date.strftime('%Y-%m-%d %H:%M:%S'),
                    "days_remaining": days_remaining,
                    "status": "success"
                }
    except Exception as e:
        print(f"{RED}[Error] Could not retrieve SSL certificate for {hostname}: {e}{RESET}")
        return {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "tool": "SSL Certificate Expiration Check",
            "hostname": hostname,
            "status": "error",
            "error": str(e)
        }

def batch_scan_domains(list_filepath=None):
    """Reads a list of domains from a text file and runs SSL and header checks on each."""
    if not list_filepath:
        list_filepath = input("Enter path to domains text file (e.g., domains.txt): ").strip()
        
    try:
        with open(list_filepath, "r", encoding="utf-8") as f:
            domains = [line.strip() for line in f if line.strip() and not line.strip().startswith("#")]
    except FileNotFoundError:
        print(f"{RED}[Error] The file '{list_filepath}' was not found.{RESET}")
        return []

    print(f"\n{CYAN}--- Starting Batch Scan on {len(domains)} domain(s) ---{RESET}")
    batch_results = []
    
    for domain in domains:
        print(f"\nScanning: {domain}")
        header_res = check_web_headers(domain)
        ssl_res = check_ssl_expiration(domain)
        
        batch_results.append({
            "domain": domain,
            "header_audit": header_res,
            "ssl_audit": ssl_res
        })
        
    return batch_results

def audit_system_hardening():
    """Performs a quick local check on critical system configuration files."""
    print(f"\n{CYAN}--- Running System Hardening Audit ---{RESET}")
    findings = []
    
    critical_paths = ["/etc/passwd", "/etc/shadow", "/etc/ssh/sshd_config"]
    for path in critical_paths:
        if os.path.exists(path):
            try:
                file_stat = os.stat(path)
                mode = file_stat.st_mode
                is_world_writable = bool(mode & stat.S_IWOTH)
                
                if is_world_writable:
                    print(f"{RED}[!] Risk Found: '{path}' is world-writable!{RESET}")
                    findings.append({"target": path, "issue": "World-writable permissions"})
                else:
                    print(f"{GREEN}[OK] '{path}' permissions are secure.{RESET}")
            except Exception as e:
                print(f"{YELLOW}[!] Could not check permissions for {path}: {e}{RESET}")
        else:
            print(f"{YELLOW}[i] Note: '{path}' not found on this system.{RESET}")

    return {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "tool": "System Hardening Audit",
        "findings_count": len(findings),
        "findings": findings,
        "status": "completed"
    }

def export_to_json(session_history):
    """Automatically generates a timestamped filename and exports session findings."""
    if not session_history:
        print(f"\n{YELLOW}No utility results to export yet!{RESET}")
        return
    
    file_timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"security_report_{file_timestamp}.json"
    
    try:
        with open(filename, "w", encoding="utf-8") as f:
            json.dump(session_history, f, indent=4)
        print(f"\n{GREEN}[Success] Report automatically saved to '{filename}'{RESET}")
    except Exception as e:
        print(f"\n{RED}[Error] Could not write report file: {e}{RESET}")

def cleanup_old_reports(days_input=None):
    """Deletes JSON security reports older than a specified number of days."""
    if days_input is None:
        val = input("Enter maximum age in days to keep reports (e.g., 30): ").strip()
        try:
            days = int(val)
        except ValueError:
            print(f"{RED}[Error] Please enter a valid integer for days.{RESET}")
            return
    else:
        days = int(days_input)

    now = time.time()
    cutoff_time = now - (days * 86400)
    deleted_count = 0

    print(f"\n{CYAN}--- Cleaning up reports older than {days} day(s) ---{RESET}")
    for filename in os.listdir("."):
        if filename.startswith("security_report_") and filename.endswith(".json"):
            file_path = os.path.join(".", filename)
            file_mtime = os.path.getmtime(file_path)
            
            if file_mtime < cutoff_time:
                try:
                    os.remove(file_path)
                    print(f"{GREEN}[Deleted] {filename}{RESET}")
                    deleted_count += 1
                except Exception as e:
                    print(f"{RED}[Error] Could not delete {filename}: {e}{RESET}")
                    
    if deleted_count == 0:
        print(f"No reports found older than {days} day(s).")
    else:
        print(f"{GREEN}Successfully cleaned up {deleted_count} old report(s).{RESET}")

def main():
    # Print the Icytool3 banner first thing upon startup
    print_banner()

    parser = argparse.ArgumentParser(description="Icytool3 - Defensive Security Utility & Hardening Script")
    parser.add_argument("--password", type=str, help="Check strength of a given password string")
    parser.add_argument("--file-hash", type=str, help="Generate SHA-256 hash for a file path")
    parser.add_argument("--hash-text", type=str, help="Generate SHA-256 hash for a text string")
    parser.add_argument("--permissions", type=str, help="Inspect file permissions for a file path")
    parser.add_argument("--ip", type=str, help="IP address to validate")
    parser.add_argument("--port", type=str, help="Port number to validate (use with --ip)")
    parser.add_argument("--cidr", type=str, help="CIDR network range to calculate (e.g., 192.168.1.0/24)")
    parser.add_argument("--analyze-log", type=str, help="Analyze log file path for failed login attempts")
    parser.add_argument("--web-headers", type=str, help="Audit website HTTP security headers for a given URL")
    parser.add_argument("--ssl-check", type=str, help="Check SSL/TLS certificate expiration for a domain")
    parser.add_argument("--batch-scan", type=str, help="Path to text file containing a list of domains to scan")
    parser.add_argument("--audit", action="store_true", help="Run system hardening audit")
    parser.add_argument("--cleanup", type=int, help="Delete security reports older than X days")
    
    args = parser.parse_args()
    
    if any(vars(args).values()):
        session_history = []
        if args.password:
            session_history.append(check_password_strength(args.password))
        if args.file_hash:
            session_history.append(generate_file_hash(args.file_hash))
        if args.hash_text:
            session_history.append(hash_text(args.hash_text))
        if args.permissions:
            session_history.append(check_file_permissions(args.permissions))
        if args.ip or args.port:
            session_history.append(validate_ip_and_port(args.ip, args.port))
        if args.cidr:
            session_history.append(calculate_subnet(args.cidr))
        if args.analyze_log:
            session_history.append(analyze_log_file(args.analyze_log))
        if args.web_headers:
            session_history.append(check_web_headers(args.web_headers))
        if args.ssl_check:
            session_history.append(check_ssl_expiration(args.ssl_check))
        if args.batch_scan:
            results = batch_scan_domains(args.batch_scan)
            session_history.extend(results)
        if args.audit:
            session_history.append(audit_system_hardening())
        if args.cleanup is not None:
            cleanup_old_reports(args.cleanup)
            return
            
        if session_history:
            export_to_json(session_history)
        return

    session_history = []
    while True:
        print("\n=== Icytool3 Main Menu ===")
        print("1. Check Password Strength")
        print("2. Generate File Integrity Hash (SHA-256)")
        print("3. Hash Text String")
        print("4. Check File Permissions")
        print("5. Validate IP Address & Port")
        print("6. Calculate CIDR Subnet Range")
        print("7. Analyze Log File for Failed Logins")
        print("8. Audit Web Security Headers")
        print("9. Check SSL/TLS Certificate Expiration")
        print("10. Batch Scan Domains from Text File")
        print("11. Run System Hardening Audit")
        print(f"12. Export Session Findings to JSON ({len(session_history)} recorded)")
        print("13. Cleanup Old Reports")
        print("14. Exit")
        
        choice = input("\nSelect defense tool (1-14): ").strip()
        
        if choice == "1":
            pwd = input("Enter password to test: ")
            session_history.append(check_password_strength(pwd))
        elif choice == "2":
            path = input("Enter file path: ")
            session_history.append(generate_file_hash(path))
        elif choice == "3":
            txt = input("Enter text to hash: ")
            session_history.append(hash_text(txt))
        elif choice == "4":
            path = input("Enter file path to inspect: ")
            session_history.append(check_file_permissions(path))
        elif choice == "5":
            session_history.append(validate_ip_and_port(None, None))
        elif choice == "6":
            session_history.append(calculate_subnet(None))
        elif choice == "7":
            session_history.append(analyze_log_file(None))
        elif choice == "8":
            session_history.append(check_web_headers(None))
        elif choice == "9":
            session_history.append(check_ssl_expiration(None))
        elif choice == "10":
            results = batch_scan_domains(None)
            session_history.extend(results)
        elif choice == "11":
            session_history.append(audit_system_hardening())
        elif choice == "12":
            export_to_json(session_history)
        elif choice == "13":
            cleanup_old_reports(None)
        elif choice == "14":
            print(f"\n{GREEN}Exiting Icytool3. Stay secure!{RESET}")
            break
        else:
            print(f"{RED}Invalid selection. Please choose a number between 1 and 14.{RESET}")

if __name__ == "__main__":
    main()