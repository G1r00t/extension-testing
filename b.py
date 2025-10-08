#!/usr/bin/env python3
"""
SAST Tool using Semgrep for VS Code Extension
This script uses Semgrep to scan for security vulnerabilities
"""

import os
import sys
import json
import subprocess
import tempfile
import shutil
from typing import List, Dict, Any, Optional
from pathlib import Path

class SemgrepSASTScanner:
    def __init__(self):
        self.semgrep_binary = self._find_semgrep()
        if not self.semgrep_binary:
            raise Exception("Semgrep not found. Please install semgrep: pip install semgrep")
    
    def _find_semgrep(self) -> Optional[str]:
        """Find semgrep binary in PATH"""
        try:
            result = subprocess.run(['which', 'semgrep'], capture_output=True, text=True)
            if result.returncode == 0:
                return result.stdout.strip()
        except:
            pass
        
        # Try common locations
        common_paths = [
            '/usr/local/bin/semgrep',
            '/usr/bin/semgrep',
            os.path.expanduser('~/.local/bin/semgrep')
        ]
        
        for path in common_paths:
            if os.path.isfile(path) and os.access(path, os.X_OK):
                return path
        
        return None
    
    def _get_semgrep_rules(self) -> List[str]:
        """Get Semgrep rulesets to use"""
        return [
            'p/security-audit',  # General security rules
            'p/owasp-top-ten',   # OWASP Top 10 vulnerabilities
            'p/secrets',         # Secret detection
            'p/sql-injection',   # SQL injection detection
            'p/xss',            # XSS detection
        ]
    
    def _map_severity(self, semgrep_severity: str) -> str:
        """Map Semgrep severity to our severity levels"""
        severity_map = {
            'ERROR': 'High',
            'WARNING': 'Medium',
            'INFO': 'Low'
        }
        return severity_map.get(semgrep_severity.upper(), 'Medium')
    
    def _get_vulnerability_category(self, rule_id: str, message: str) -> str:
        """Categorize vulnerability based on rule ID and message"""
        rule_lower = rule_id.lower()
        message_lower = message.lower()
        
        if 'sql' in rule_lower or 'injection' in rule_lower:
            return 'SQL Injection'
        elif 'xss' in rule_lower or 'cross-site' in message_lower:
            return 'Cross-Site Scripting (XSS)'
        elif 'secret' in rule_lower or 'password' in rule_lower or 'key' in rule_lower:
            return 'Hard-coded Secrets'
        elif 'auth' in rule_lower or 'authentication' in rule_lower:
            return 'Authentication Issue'
        elif 'crypto' in rule_lower or 'hash' in rule_lower:
            return 'Cryptographic Issue'
        elif 'command' in rule_lower or 'exec' in rule_lower:
            return 'Command Injection'
        elif 'path' in rule_lower or 'traversal' in rule_lower:
            return 'Path Traversal'
        elif 'deserialization' in rule_lower:
            return 'Insecure Deserialization'
        else:
            return 'Security Vulnerability'
    
    def _get_recommendation(self, category: str, rule_id: str) -> str:
        """Get security recommendation based on vulnerability category"""
        recommendations = {
            'SQL Injection': 'Use parameterized queries or prepared statements. Avoid string concatenation for SQL queries.',
            'Cross-Site Scripting (XSS)': 'Sanitize and validate all user input. Use proper encoding when outputting data.',
            'Hard-coded Secrets': 'Move secrets to environment variables or secure configuration management.',
            'Authentication Issue': 'Implement proper authentication mechanisms and session management.',
            'Cryptographic Issue': 'Use strong, up-to-date cryptographic algorithms and proper key management.',
            'Command Injection': 'Validate and sanitize all user input before executing system commands.',
            'Path Traversal': 'Validate file paths and restrict access to authorized directories only.',
            'Insecure Deserialization': 'Avoid deserializing untrusted data or use safe serialization formats.'
        }
        return recommendations.get(category, 'Review the code for security best practices and fix the identified issue.')
    
    def scan_directory(self, directory_path: str) -> Dict[str, Any]:
        """Scan directory using Semgrep"""
        try:
            # Prepare Semgrep command
            cmd = [
                self.semgrep_binary,
                '--config=auto',  # Use auto-config which includes many security rules
                '--json',
                '--no-git-ignore',
                '--skip-unknown-extensions',
                directory_path
            ]
            
            # Add specific rulesets
            for ruleset in self._get_semgrep_rules():
                cmd.extend(['--config', ruleset])
            
            print(f"Running Semgrep command: {' '.join(cmd)}", file=sys.stderr)
            
            # Run Semgrep
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=300  # 5 minute timeout
            )
            
            if result.returncode not in [0, 1]:  # Semgrep returns 1 when findings are found
                raise Exception(f"Semgrep failed with return code {result.returncode}: {result.stderr}")
            
            # Parse Semgrep output
            if result.stdout:
                semgrep_output = json.loads(result.stdout)
            else:
                semgrep_output = {'results': []}
            
            return self._process_semgrep_results(semgrep_output, directory_path)
            
        except subprocess.TimeoutExpired:
            raise Exception("Semgrep scan timed out after 5 minutes")
        except json.JSONDecodeError as e:
            raise Exception(f"Failed to parse Semgrep output: {e}")
        except Exception as e:
            raise Exception(f"Semgrep scan failed: {e}")
    
    def _process_semgrep_results(self, semgrep_output: Dict, base_path: str) -> Dict[str, Any]:
        """Process Semgrep results into our format"""
        vulnerabilities = []
        
        for finding in semgrep_output.get('results', []):
            try:
                # Extract file path relative to base directory
                file_path = finding.get('path', '')
                if file_path.startswith(base_path):
                    file_path = os.path.relpath(file_path, base_path)
                
                # Get vulnerability details
                rule_id = finding.get('check_id', 'unknown')
                message = finding.get('message', 'Security vulnerability detected')
                severity = self._map_severity(finding.get('extra', {}).get('severity', 'WARNING'))
                
                # Get line information
                start_line = finding.get('start', {}).get('line', 1)
                end_line = finding.get('end', {}).get('line', start_line)
                
                # Extract vulnerable code
                lines = finding.get('extra', {}).get('lines', '')
                if not lines:
                    # Try to get it from the finding
                    lines = finding.get('path', '')
                
                # Categorize vulnerability
                category = self._get_vulnerability_category(rule_id, message)
                
                vulnerability = {
                    'title': category,
                    'severity': severity,
                    'file': os.path.basename(file_path),
                    'file_path': file_path,
                    'line': start_line,
                    'end_line': end_line if end_line != start_line else None,
                    'description': message,
                    'rule_id': rule_id,
                    'code': lines.strip() if lines else '',
                    'recommendation': self._get_recommendation(category, rule_id)
                }
                
                vulnerabilities.append(vulnerability)
                
            except Exception as e:
                print(f"Error processing finding: {e}", file=sys.stderr)
                continue
        
        # Create summary
        summary = {
            'critical': len([v for v in vulnerabilities if v['severity'] == 'Critical']),
            'high': len([v for v in vulnerabilities if v['severity'] == 'High']),
            'medium': len([v for v in vulnerabilities if v['severity'] == 'Medium']),
            'low': len([v for v in vulnerabilities if v['severity'] == 'Low'])
        }
        
        # Count files analyzed
        analyzed_files = set()
        for vuln in vulnerabilities:
            analyzed_files.add(vuln['file_path'])
        
        # Also count files that were scanned but had no issues
        try:
            for root, dirs, files in os.walk(base_path):
                for file in files:
                    if any(file.endswith(ext) for ext in ['.py', '.js', '.ts', '.java', '.cpp', '.c', '.cs', '.php', '.rb', '.go', '.rs', '.jsx', '.tsx']):
                        rel_path = os.path.relpath(os.path.join(root, file), base_path)
                        analyzed_files.add(rel_path)
        except:
            pass
        
        result = {
            'timestamp': str(subprocess.run(['date'], capture_output=True, text=True).stdout.strip()),
            'files_analyzed': len(analyzed_files),
            'total_vulnerabilities': len(vulnerabilities),
            'vulnerabilities': vulnerabilities,
            'summary': summary,
            'semgrep_version': self._get_semgrep_version()
        }
        
        return result
    
    def _get_semgrep_version(self) -> str:
        """Get Semgrep version"""
        try:
            result = subprocess.run([self.semgrep_binary, '--version'], capture_output=True, text=True)
            return result.stdout.strip()
        except:
            return 'unknown'

def main():
    """Main entry point"""
    if len(sys.argv) != 2:
        print("Usage: python sast_tool.py <directory_path>", file=sys.stderr)
        sys.exit(1)
    
    directory_path = sys.argv[1]
    
    if not os.path.isdir(directory_path):
        print(f"Error: Directory '{directory_path}' does not exist.", file=sys.stderr)
        sys.exit(1)
    
    try:
        # Initialize scanner
        scanner = SemgrepSASTScanner()
        
        # Scan the directory
        results = scanner.scan_directory(directory_path)
        
        # Output results as JSON to stdout
        print(json.dumps(results, indent=2))
        
    except Exception as e:
        print(f"SAST scan error: {e}", file=sys.stderr)
        error_result = {
            'error': str(e),
            'files_analyzed': 0,
            'total_vulnerabilities': 0,
            'vulnerabilities': [],
            'summary': {'critical': 0, 'high': 0, 'medium': 0, 'low': 0}
        }
        print(json.dumps(error_result, indent=2))
        sys.exit(1)

if __name__ == '__main__':
    main()