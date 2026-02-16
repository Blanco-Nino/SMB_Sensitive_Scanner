# SMB Sensitive File Scanner

A Python tool for enumerating SMB shares and identifying files containing sensitive information (passwords, API keys, connection strings, etc.) **without modifying MAC times**.

## Features

- ✅ **Read-only operations** - Does not modify file access times (MAC times remain unchanged)
- 🔍 **Pattern matching** - Detects passwords, API keys, connection strings, private keys, tokens
- 📁 **Recursive enumeration** - Scans entire share structures
- 🎯 **Smart filtering** - Focuses on interesting file types and names
- 📊 **JSON export** - Export findings for further analysis
- 🔒 **Authenticated access** - Supports domain and local authentication

## Installation

```bash
pip install smbprotocol
```

## Usage

### Basic scan (all accessible shares)
```bash
python3 smb_sensitive_scanner.py -H 192.168.1.10 -u admin -p password123
```

### Scan specific share
```bash
python3 smb_sensitive_scanner.py -H 192.168.1.10 -u admin -p password123 -s C$
```

### Domain authentication
```bash
python3 smb_sensitive_scanner.py -H dc01.corp.local -u admin -p password123 -d CORP
```

### Export results to JSON
```bash
python3 smb_sensitive_scanner.py -H 192.168.1.10 -u admin -p password123 -o results.json
```

### Advanced options
```bash
python3 smb_sensitive_scanner.py -H 192.168.1.10 -u admin -p password123 \
  --max-depth 15 \
  --max-size 20971520  # 20MB file size limit
```

## Command Line Arguments

| Argument | Required | Description |
|----------|----------|-------------|
| `-H, --host` | Yes | Target SMB server (IP or hostname) |
| `-u, --username` | Yes | Username for authentication |
| `-p, --password` | Yes | Password for authentication |
| `-d, --domain` | No | Domain name for domain authentication |
| `-s, --share` | No | Specific share to scan (scans all accessible if not specified) |
| `-o, --output` | No | Output file for JSON results |
| `--max-depth` | No | Maximum directory recursion depth (default: 10) |
| `--max-size` | No | Maximum file size to scan in bytes (default: 10MB) |

## What It Detects

### Sensitive Patterns

- **Passwords**: password=, pwd=, passwd=, pass=
- **API Keys**: api_key=, apikey=, api_secret=
- **Connection Strings**: SQL Server, MySQL, PostgreSQL, MongoDB, JDBC
- **Private Keys**: RSA, EC, DSA, OpenSSH private keys
- **AWS Credentials**: Access keys, secret keys
- **JWT Tokens**: JSON Web Tokens
- **Slack Tokens**: Bot, user, and app tokens
- **GitHub Tokens**: Personal access tokens

### Interesting File Types

- Configuration files: `.config`, `.conf`, `.cfg`, `.ini`, `.env`, `.xml`, `.json`, `.yaml`
- Scripts: `.sh`, `.bat`, `.ps1`
- Credentials: `.key`, `.pem`, `.pfx`, `.p12`, `.jks`, `.keystore`
- Certificates: `.crt`, `.cer`, `.der`
- Logs: `.log`, `.txt`

### Interesting File Names

- `web.config`, `app.config`, `appsettings.json`
- `database.yml`, `credentials`, `secrets`
- `.env`, `.env.local`, `.env.production`
- `id_rsa`, `id_dsa`, `authorized_keys`
- `shadow`, `passwd`, `htpasswd`

## How It Preserves MAC Times

The tool uses **read-only operations** that do not modify file metadata:

1. **`stat()`** - Gets file information without opening the file
2. **`open_file(mode='r')`** - Opens files in read-only mode
3. **`scandir()`** - Lists directory contents without modification
4. **No write operations** - Never writes to files or creates new files on the share

This is different from mounting, which can trigger access time updates depending on mount options.

## Output Format

### Console Output
```
[*] SMB Sensitive File Scanner
[*] Target: 192.168.1.10
[*] User: admin
======================================================================

[*] Enumerating shares...
[+] Found 3 accessible share(s): C$, Users, Share

[*] Scanning share: Users
----------------------------------------------------------------------
  [*] Scanning directory: Administrator
    [+] Interesting file: Desktop\.env
        [!] Found 2 sensitive pattern(s)
    [+] Interesting file: Documents\config.json
        [!] Found 1 sensitive pattern(s)

======================================================================
[*] Scan complete!
[*] Files scanned: 145
[*] Interesting files: 8
[*] Sensitive findings: 12

[!] SENSITIVE DATA FOUND:
======================================================================

[!] File: \\Users\Administrator\Desktop\.env
    Type: password
    Line: 3
    Match: DB_PASSWORD=SuperSecret123!
    Context: ...DB_HOST=localhost
DB_PASSWORD=SuperSecret123!
DB_PORT=3306...
```

### JSON Output
```json
{
  "scan_time": "2024-02-12T14:30:00",
  "target": "192.168.1.10",
  "username": "admin",
  "statistics": {
    "files_scanned": 145,
    "interesting_files": 8,
    "findings": 12
  },
  "findings": [
    {
      "file": "\\\\Users\\Administrator\\Desktop\\.env",
      "type": "password",
      "pattern": "password\\s*[=:]\\s*['\"]?([^\\s'\"]+)",
      "match": "DB_PASSWORD=SuperSecret123!",
      "context": "...DB_HOST=localhost\nDB_PASSWORD=SuperSecret123!\nDB_PORT=3306...",
      "line": 3
    }
  ]
}
```

## Security Considerations

### Legal and Ethical Use
- ⚠️ **Only scan systems you own or have explicit permission to test**
- This tool is for authorized security assessments and penetration testing
- Unauthorized access to computer systems is illegal

### Operational Security
- More stealthy than `smbmap` for some operations
- Less forensic evidence than mounting shares
- Still generates SMB traffic and authentication logs
- Use responsibly and within scope of engagement

### Limitations
- Cannot scan files larger than configured max size (default 10MB)
- Binary files are skipped for content scanning
- Requires valid credentials
- Some patterns may generate false positives
- Complex encoding might bypass detection

## Comparison to Other Tools

| Feature | This Tool | smbmap | mount + grep |
|---------|-----------|--------|--------------|
| MAC time preservation | ✅ Yes | ✅ Yes | ⚠️ Depends on mount options |
| Recursive scanning | ✅ Yes | ✅ Yes | ✅ Yes |
| Pattern matching | ✅ Built-in | ❌ Manual | ✅ With grep |
| JSON export | ✅ Yes | ⚠️ Limited | ❌ Manual |
| Customizable patterns | ✅ Easy | ❌ No | ✅ Complex |
| No mount required | ✅ Yes | ✅ Yes | ❌ Requires mount |

## Customization

### Adding Custom Patterns

Edit the `SensitivePatterns` class in the script:

```python
class SensitivePatterns:
    PATTERNS = {
        'custom_secret': [
            r'my_secret_key\s*[=:]\s*[\'"]?([^\s\'"]+)',
        ],
        # ... other patterns
    }
```

### Adding File Extensions

```python
SENSITIVE_EXTENSIONS = {
    '.config', '.conf', '.myext',  # Add your extension
    # ... other extensions
}
```

### Adding Interesting Filenames

```python
INTERESTING_NAMES = {
    'web.config', 'myapp.ini',  # Add your filename
    # ... other names
}
```

## Troubleshooting

### "smbprotocol library not found"
```bash
pip install smbprotocol
```

### "Access denied" errors
- Verify credentials are correct
- Check if account has sufficient permissions
- Try specifying domain with `-d` flag
- Some shares require administrative access

### "Connection failed"
- Ensure SMB ports (445, 139) are accessible
- Check if target has SMB enabled
- Verify hostname/IP is correct
- Check firewall rules

### Too many false positives
- Adjust regex patterns in `SensitivePatterns.PATTERNS`
- Increase minimum match length
- Add more context to pattern matching

## Performance Tips

1. **Limit recursion depth** with `--max-depth` for faster scans
2. **Reduce max file size** with `--max-size` to skip large files
3. **Scan specific shares** with `-s` instead of all shares
4. **Run in parallel** by launching multiple instances for different shares

## Example Workflow

```bash
# 1. Discover accessible shares
python3 smb_sensitive_scanner.py -H 192.168.1.10 -u admin -p pass123

# 2. Deep scan on interesting share
python3 smb_sensitive_scanner.py -H 192.168.1.10 -u admin -p pass123 \
  -s Users --max-depth 20 -o findings.json

# 3. Review findings
cat findings.json | jq '.findings[] | select(.type=="password")'

# 4. Extract specific files (using smbclient)
smbclient //192.168.1.10/Users -U admin -c 'get Administrator/Desktop/.env'
```

## License

This tool is provided for educational and authorized security testing purposes only.

## Contributing

Feel free to submit issues, fork, and create pull requests. Areas for improvement:
- Additional pattern detection
- Better false positive filtering
- Multi-threaded scanning
- More output formats
- Integration with other security tools
