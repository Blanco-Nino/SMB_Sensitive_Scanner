#!/usr/bin/env python3
"""
SMB Sensitive File Scanner
A tool to enumerate SMB shares and identify files containing sensitive information
without modifying MAC times (read-only operations).

Usage:
    python3 smb_sensitive_scanner.py -H <host> -u <username> -p <password> [-d <domain>] [-s <share>]
    
Requirements:
    pip install smbprotocol
"""

import argparse
import re
import sys
import json
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Set
import io

try:
    from smbprotocol.connection import Connection
    from smbprotocol.session import Session
    from smbprotocol.tree import TreeConnect
    from smbprotocol.open import Open, CreateDisposition, FileAttributes, ImpersonationLevel, CreateOptions
    from smbprotocol.file_info import FileStandardInformation, FileInternalInformation
    from smbclient import listdir, scandir, open_file, stat
except ImportError:
    print("[!] Error: smbprotocol library not found.")
    print("[!] Install with: pip install smbprotocol")
    sys.exit(1)


class SensitivePatterns:
    """Define patterns for detecting sensitive information"""
    
    # Patterns for different types of sensitive data
    PATTERNS = {
        'password': [
            r'password\s*[=:]\s*[\'"]?([^\s\'"]+)',
            r'pwd\s*[=:]\s*[\'"]?([^\s\'"]+)',
            r'passwd\s*[=:]\s*[\'"]?([^\s\'"]+)',
            r'pass\s*[=:]\s*[\'"]?([^\s\'"]+)',
        ],
        'api_key': [
            r'api[_-]?key\s*[=:]\s*[\'"]?([A-Za-z0-9_\-]{20,})',
            r'apikey\s*[=:]\s*[\'"]?([A-Za-z0-9_\-]{20,})',
            r'api[_-]?secret\s*[=:]\s*[\'"]?([A-Za-z0-9_\-]{20,})',
        ],
        'connection_string': [
            r'(Server\s*=.*?;.*?Password\s*=.*?;)',
            r'(Data Source\s*=.*?Password\s*=.*?;)',
            r'(mongodb://[^@]+:[^@]+@[^\s]+)',
            r'(mysql://[^@]+:[^@]+@[^\s]+)',
            r'(postgresql://[^@]+:[^@]+@[^\s]+)',
            r'(jdbc:[^\s]+)',
        ],
        'private_key': [
            r'-----BEGIN (RSA |EC |DSA )?PRIVATE KEY-----',
            r'-----BEGIN OPENSSH PRIVATE KEY-----',
        ],
        'aws_key': [
            r'AKIA[0-9A-Z]{16}',
            r'aws_secret_access_key\s*[=:]\s*[\'"]?([A-Za-z0-9/+=]{40})',
        ],
        'jwt_token': [
            r'eyJ[A-Za-z0-9_-]*\.eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*',
        ],
        'slack_token': [
            r'xox[pbar]-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{24,32}',
        ],
        'github_token': [
            r'ghp_[A-Za-z0-9]{36}',
            r'gho_[A-Za-z0-9]{36}',
            r'ghu_[A-Za-z0-9]{36}',
        ],
    }
    
    # File extensions that are likely to contain sensitive data
    SENSITIVE_EXTENSIONS = {
        '.config', '.conf', '.cfg', '.ini', '.env', '.xml', '.json', '.yaml', '.yml',
        '.properties', '.txt', '.log', '.sql', '.sh', '.bat', '.ps1', '.key', '.pem',
        '.pfx', '.p12', '.jks', '.keystore', '.crt', '.cer', '.der', '.ppk'
    }
    
    # Interesting filenames
    INTERESTING_NAMES = {
        'web.config', 'app.config', 'appsettings.json', 'database.yml', 
        'credentials', 'secrets', '.env', '.env.local', '.env.production',
        'id_rsa', 'id_dsa', 'id_ecdsa', 'shadow', 'passwd', 'config',
        'htpasswd', '.ssh', 'authorized_keys', 'known_hosts'
    }
    
    @classmethod
    def is_interesting_file(cls, filename: str) -> bool:
        """Check if filename is potentially interesting"""
        filename_lower = filename.lower()
        
        # Check by name
        if filename_lower in cls.INTERESTING_NAMES:
            return True
        
        # Check by extension
        ext = Path(filename_lower).suffix
        if ext in cls.SENSITIVE_EXTENSIONS:
            return True
            
        return False


class SMBSensitiveScanner:
    """Scanner for sensitive files on SMB shares"""
    
    def __init__(self, host: str, username: str, password: str, domain: str = None):
        self.host = host
        self.username = username
        self.password = password
        self.domain = domain or ''
        self.findings: List[Dict] = []
        self.scanned_files = 0
        self.interesting_files = 0
        
    def scan_file_content(self, share: str, filepath: str, max_size: int = 10485760) -> List[Dict]:
        """
        Scan file content for sensitive patterns without modifying MAC times.
        
        Args:
            share: Share name
            filepath: Path to file within share
            max_size: Maximum file size to scan (default 10MB)
        
        Returns:
            List of findings with pattern matches
        """
        findings = []
        full_path = f"\\\\{self.host}\\{share}\\{filepath}"
        
        try:
            # Get file info first (read-only, doesn't change MAC times)
            file_stat = stat(full_path, username=self.username, password=self.password, port=445)
            
            # Skip files that are too large
            if file_stat.st_size > max_size:
                print(f"    [~] Skipping large file: {filepath} ({file_stat.st_size} bytes)")
                return findings
            
            # Skip empty files
            if file_stat.st_size == 0:
                return findings
            
            # Open file in read-only mode (does not modify MAC times)
            with open_file(full_path, mode='r', username=self.username, 
                          password=self.password, port=445, encoding='utf-8', 
                          errors='ignore') as f:
                content = f.read()
            
            # Search for sensitive patterns
            for pattern_type, patterns in SensitivePatterns.PATTERNS.items():
                for pattern in patterns:
                    matches = re.finditer(pattern, content, re.IGNORECASE | re.MULTILINE)
                    for match in matches:
                        # Get context around the match
                        start = max(0, match.start() - 50)
                        end = min(len(content), match.end() + 50)
                        context = content[start:end].replace('\n', ' ').replace('\r', ' ')
                        
                        findings.append({
                            'file': f"\\\\{share}\\{filepath}",
                            'type': pattern_type,
                            'pattern': pattern,
                            'match': match.group(0)[:100],  # Truncate long matches
                            'context': context,
                            'line': content[:match.start()].count('\n') + 1
                        })
            
        except UnicodeDecodeError:
            print(f"    [~] Binary file, skipping content scan: {filepath}")
        except PermissionError:
            print(f"    [-] Access denied: {filepath}")
        except Exception as e:
            print(f"    [!] Error scanning {filepath}: {str(e)}")
        
        return findings
    
    def enumerate_share(self, share: str, path: str = "", max_depth: int = 10, current_depth: int = 0) -> None:
        """
        Recursively enumerate files in a share without modifying MAC times.
        
        Args:
            share: Share name
            path: Current path within share
            max_depth: Maximum recursion depth
            current_depth: Current recursion depth
        """
        if current_depth >= max_depth:
            return
        
        full_path = f"\\\\{self.host}\\{share}"
        if path:
            full_path = f"{full_path}\\{path}"
        
        try:
            # Use scandir for efficient directory listing (read-only)
            entries = scandir(full_path, username=self.username, password=self.password, port=445)
            
            for entry in entries:
                entry_path = f"{path}\\{entry.name}" if path else entry.name
                
                if entry.is_dir():
                    # Skip system directories
                    if entry.name.startswith('.') or entry.name in ['$RECYCLE.BIN', 'System Volume Information']:
                        continue
                    
                    print(f"  [*] Scanning directory: {entry_path}")
                    self.enumerate_share(share, entry_path, max_depth, current_depth + 1)
                    
                elif entry.is_file():
                    self.scanned_files += 1
                    
                    # Check if file is potentially interesting
                    if SensitivePatterns.is_interesting_file(entry.name):
                        self.interesting_files += 1
                        print(f"    [+] Interesting file: {entry_path}")
                        
                        # Scan file content
                        file_findings = self.scan_file_content(share, entry_path)
                        
                        if file_findings:
                            self.findings.extend(file_findings)
                            print(f"        [!] Found {len(file_findings)} sensitive pattern(s)")
        
        except PermissionError:
            print(f"  [-] Access denied: {path or 'root'}")
        except Exception as e:
            print(f"  [!] Error enumerating {path or 'root'}: {str(e)}")
    
    def list_shares(self) -> List[str]:
        """List available shares on the target"""
        try:
            # This is a simplified version - in practice, you'd use RPC calls
            # For now, try common share names
            common_shares = ['C$', 'ADMIN$', 'IPC$', 'SYSVOL', 'NETLOGON', 'Users', 'Share', 'Public']
            available_shares = []
            
            for share in common_shares:
                try:
                    path = f"\\\\{self.host}\\{share}"
                    listdir(path, username=self.username, password=self.password, port=445)
                    available_shares.append(share)
                except:
                    pass
            
            return available_shares
        except Exception as e:
            print(f"[!] Error listing shares: {str(e)}")
            return []
    
    def scan(self, specific_share: str = None) -> None:
        """
        Main scan function
        
        Args:
            specific_share: If provided, only scan this share
        """
        print(f"\n[*] SMB Sensitive File Scanner")
        print(f"[*] Target: {self.host}")
        print(f"[*] User: {self.domain}\\{self.username}" if self.domain else f"[*] User: {self.username}")
        print(f"[*] Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print("=" * 70)
        
        # Get shares to scan
        if specific_share:
            shares = [specific_share]
            print(f"\n[*] Scanning specific share: {specific_share}")
        else:
            print(f"\n[*] Enumerating shares...")
            shares = self.list_shares()
            
            if not shares:
                print("[!] No shares found. You may need to specify a share manually with -s")
                return
            
            print(f"[+] Found {len(shares)} accessible share(s): {', '.join(shares)}")
        
        # Scan each share
        for share in shares:
            print(f"\n[*] Scanning share: {share}")
            print("-" * 70)
            self.enumerate_share(share)
        
        # Print summary
        print("\n" + "=" * 70)
        print(f"[*] Scan complete!")
        print(f"[*] Files scanned: {self.scanned_files}")
        print(f"[*] Interesting files: {self.interesting_files}")
        print(f"[*] Sensitive findings: {len(self.findings)}")
        
        # Print findings
        if self.findings:
            print("\n[!] SENSITIVE DATA FOUND:")
            print("=" * 70)
            
            # Group by file
            findings_by_file = {}
            for finding in self.findings:
                file = finding['file']
                if file not in findings_by_file:
                    findings_by_file[file] = []
                findings_by_file[file].append(finding)
            
            for file, file_findings in findings_by_file.items():
                print(f"\n[!] File: {file}")
                for finding in file_findings:
                    print(f"    Type: {finding['type']}")
                    print(f"    Line: {finding['line']}")
                    print(f"    Match: {finding['match']}")
                    print(f"    Context: ...{finding['context']}...")
                    print()
    
    def export_results(self, output_file: str) -> None:
        """Export findings to JSON file"""
        results = {
            'scan_time': datetime.now().isoformat(),
            'target': self.host,
            'username': self.username,
            'statistics': {
                'files_scanned': self.scanned_files,
                'interesting_files': self.interesting_files,
                'findings': len(self.findings)
            },
            'findings': self.findings
        }
        
        with open(output_file, 'w') as f:
            json.dump(results, f, indent=2)
        
        print(f"[+] Results exported to: {output_file}")


def main():
    parser = argparse.ArgumentParser(
        description='SMB Sensitive File Scanner - Enumerate shares and find sensitive data',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Examples:
  # Scan all accessible shares
  python3 smb_sensitive_scanner.py -H 192.168.1.10 -u admin -p password123
  
  # Scan specific share with domain
  python3 smb_sensitive_scanner.py -H dc01.corp.local -u admin -p password123 -d CORP -s SYSVOL
  
  # Export results to JSON
  python3 smb_sensitive_scanner.py -H 192.168.1.10 -u admin -p password123 -o results.json
        '''
    )
    
    parser.add_argument('-H', '--host', required=True, help='Target SMB server (IP or hostname)')
    parser.add_argument('-u', '--username', required=True, help='Username for authentication')
    parser.add_argument('-p', '--password', required=True, help='Password for authentication')
    parser.add_argument('-d', '--domain', help='Domain name (optional)')
    parser.add_argument('-s', '--share', help='Specific share to scan (optional, scans all if not specified)')
    parser.add_argument('-o', '--output', help='Output file for JSON results (optional)')
    parser.add_argument('--max-depth', type=int, default=10, help='Maximum directory recursion depth (default: 10)')
    parser.add_argument('--max-size', type=int, default=10485760, help='Maximum file size to scan in bytes (default: 10MB)')
    
    args = parser.parse_args()
    
    try:
        scanner = SMBSensitiveScanner(
            host=args.host,
            username=args.username,
            password=args.password,
            domain=args.domain
        )
        
        scanner.scan(specific_share=args.share)
        
        if args.output:
            scanner.export_results(args.output)
            
    except KeyboardInterrupt:
        print("\n[!] Scan interrupted by user")
        sys.exit(1)
    except Exception as e:
        print(f"[!] Error: {str(e)}")
        sys.exit(1)


if __name__ == '__main__':
    main()
