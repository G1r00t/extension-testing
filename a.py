#!/usr/bin/env python3
"""
QINA Security Terminal Tool
A code monitoring and vulnerability scanning terminal application
"""

import os
import sys
import json
import time
import shutil
import requests
import threading
import subprocess
from datetime import datetime
from pathlib import Path
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from colorama import Fore, Back, Style, init
import tempfile

# Initialize colorama for cross-platform colored output
init(autoreset=True)

class Colors:
    """Color constants for terminal output"""
    GREEN = Fore.GREEN
    RED = Fore.RED
    YELLOW = Fore.YELLOW
    BLUE = Fore.BLUE
    CYAN = Fore.CYAN
    MAGENTA = Fore.MAGENTA
    WHITE = Fore.WHITE
    BOLD = Style.BRIGHT
    RESET = Style.RESET_ALL

class FileWatcher(FileSystemEventHandler):
    """Handles file system events for code monitoring"""
    
    def __init__(self, qina_app):
        self.qina_app = qina_app
        self.last_scan_time = 0
        
    def on_modified(self, event):
        if event.is_directory:
            return
            
        # Filter for code files
        code_extensions = {'.py', '.js', '.ts', '.java', '.cpp', '.c', '.h', '.cs', '.php', '.rb', '.go', '.rs'}
        file_path = Path(event.src_path)
        
        if file_path.suffix.lower() in code_extensions:
            self.qina_app.add_changed_file(file_path)
            
    def on_created(self, event):
        if not event.is_directory:
            self.on_modified(event)

class QinaApp:
    """Main QINA Security Terminal Application"""
    
    def __init__(self):
        self.tmp_dir = Path("/tmp/qina_security_scan")
        self.changed_files = set()
        self.last_scan_results = None
        self.observer = None
        self.monitoring_active = False
        self.api_endpoint = "http://localhost:8080/api/blahblah"  # Placeholder API
        self.branch_scan_api = "https://qa.clouddefenseai.com/api/ide/scan/branch"
        self.api_key = "1c1a0e51-c058-4f82-90d9-a418d7e00e60"
        self.team_id = "624799680"
        self.git_repo_info = self.detect_git_repo()
        self.setup_tmp_directory()
        
    def detect_git_repo(self):
        """Detect if current directory is a git repository and get branch info"""
        try:
            # Check if .git directory exists
            if not Path('.git').exists():
                return None
                
            # Get current branch
            result = subprocess.run(['git', 'branch', '--show-current'], 
                                  capture_output=True, text=True, check=True)
            current_branch = result.stdout.strip()
            
            # Get remote origin URL
            try:
                result = subprocess.run(['git', 'remote', 'get-url', 'origin'], 
                                      capture_output=True, text=True, check=True)
                remote_url = result.stdout.strip()
            except subprocess.CalledProcessError:
                remote_url = None
                
            return {
                'is_git_repo': True,
                'current_branch': current_branch,
                'remote_url': remote_url
            }
        except (subprocess.CalledProcessError, FileNotFoundError):
            return None
            
    def get_git_diff(self):
        """Get git diff of changes since last push"""
        if not self.git_repo_info:
            return None
            
        try:
            # Get diff since last push (or last commit if no push)
            result = subprocess.run(['git', 'diff', 'HEAD~1', 'HEAD'], 
                                  capture_output=True, text=True, check=True)
            return result.stdout
        except subprocess.CalledProcessError:
            try:
                # Fallback to diff of working directory
                result = subprocess.run(['git', 'diff'], 
                                      capture_output=True, text=True, check=True)
                return result.stdout
            except subprocess.CalledProcessError:
                return None
                
    def scan_branch(self, branch_name=None):
        """Scan a specific branch using CloudDefense AI API"""
        if not self.git_repo_info:
            print(f"{Colors.RED}✗ No git repository detected. Please run this command in a git repository.")
            return None
            
        if not branch_name:
            branch_name = input(f"{Colors.CYAN}Enter branch name to scan: ").strip()
            if not branch_name:
                print(f"{Colors.RED}✗ Branch name is required.")
                return None
                
        try:
            print(f"{Colors.CYAN}🔄 Scanning branch '{branch_name}'...")
            
            # Prepare payload
            payload = [{
                "url": self.git_repo_info['remote_url'],
                "type": "GITHUB",
                "branchName": branch_name
            }]
            
            headers = {
                'X-API-Key': self.api_key,
                'TEAM_ID': self.team_id,
                'Content-Type': 'application/json'
            }
            
            # Make API request
            response = requests.post(
                self.branch_scan_api, 
                json=payload, 
                headers=headers, 
                timeout=60
            )
            
            if response.status_code == 200:
                result = response.json()
                print(f"{Colors.GREEN}✅ Branch scan completed for '{branch_name}'!")
                self.last_scan_results = result
                return result
            else:
                print(f"{Colors.RED}✗ Branch scan failed: {response.status_code} - {response.text}")
                return None
                
        except requests.exceptions.RequestException as e:
            print(f"{Colors.RED}✗ API request failed: {e}")
            return None
        except Exception as e:
            print(f"{Colors.RED}✗ Branch scan error: {e}")
            return None
            
    def send_git_diff_to_api(self):
        """Send git diff to API for analysis"""
        if not self.git_repo_info:
            print(f"{Colors.RED}✗ No git repository detected. Please run this command in a git repository.")
            return None
            
        git_diff = self.get_git_diff()
        if not git_diff:
            print(f"{Colors.YELLOW}⚠ No changes detected in git repository.")
            return None
            
        try:
            print(f"{Colors.CYAN}🔄 Analyzing git diff changes...")
            
            # Prepare files data from git diff
            files_data = []
            current_file = None
            current_content = []
            
            for line in git_diff.split('\n'):
                if line.startswith('diff --git'):
                    # Save previous file if exists
                    if current_file and current_content:
                        files_data.append({
                            'name': current_file,
                            'content': '\n'.join(current_content),
                            'path': current_file,
                            'type': 'git_diff'
                        })
                    
                    # Extract filename from diff header
                    parts = line.split()
                    if len(parts) >= 4:
                        current_file = parts[3].replace('b/', '')
                        current_content = []
                elif line.startswith('+') and not line.startswith('+++'):
                    current_content.append(line[1:])  # Remove the + prefix
                elif line.startswith(' ') and current_file:
                    current_content.append(line[1:])  # Remove the space prefix
            
            # Add the last file
            if current_file and current_content:
                files_data.append({
                    'name': current_file,
                    'content': '\n'.join(current_content),
                    'path': current_file,
                    'type': 'git_diff'
                })
            
            if not files_data:
                print(f"{Colors.YELLOW}⚠ No file changes found in git diff.")
                return None
            
            payload = {
                'files': files_data,
                'timestamp': datetime.now().isoformat(),
                'scan_type': 'git_diff',
                'git_info': self.git_repo_info
            }
            
            # Mock response for demonstration (replace with actual API call)
            mock_response = self.generate_mock_response()
            self.last_scan_results = mock_response
            
            print(f"{Colors.GREEN}✅ Git diff analysis completed!")
            self.display_scan_summary()
            
            return mock_response
            
        except Exception as e:
            print(f"{Colors.RED}✗ Git diff analysis error: {e}")
            return None
        
    def setup_tmp_directory(self):
        """Create temporary directory for changed files"""
        try:
            if self.tmp_dir.exists():
                shutil.rmtree(self.tmp_dir)
            self.tmp_dir.mkdir(parents=True, exist_ok=True)
            print(f"{Colors.GREEN}✓ Temporary directory created: {self.tmp_dir}")
        except Exception as e:
            print(f"{Colors.RED}✗ Error creating tmp directory: {e}")
            
    def add_changed_file(self, file_path):
        """Add a changed file to the monitoring list"""
        if file_path.exists() and file_path.is_file():
            self.changed_files.add(file_path)
            # Copy file to tmp directory
            try:
                dest_path = self.tmp_dir / file_path.name
                shutil.copy2(file_path, dest_path)
                print(f"{Colors.CYAN}📁 File monitored: {file_path.name}")
            except Exception as e:
                print(f"{Colors.RED}✗ Error copying file {file_path}: {e}")
                
    def start_monitoring(self, path="."):
        """Start monitoring the specified path for file changes"""
        try:
            if self.observer:
                self.stop_monitoring()
                
            self.observer = Observer()
            event_handler = FileWatcher(self)
            self.observer.schedule(event_handler, path, recursive=True)
            self.observer.start()
            self.monitoring_active = True
            print(f"{Colors.GREEN}🔍 Code monitoring started for: {os.path.abspath(path)}")
        except Exception as e:
            print(f"{Colors.RED}✗ Error starting file monitoring: {e}")
            
    def stop_monitoring(self):
        """Stop file monitoring"""
        if self.observer and self.observer.is_alive():
            self.observer.stop()
            self.observer.join()
            self.monitoring_active = False
            print(f"{Colors.YELLOW}⏹ Code monitoring stopped")
            
    def send_to_api(self):
        """Send the tmp directory contents to the API for scanning"""
        if not self.changed_files:
            print(f"{Colors.YELLOW}⚠ No changed files to scan")
            return None
            
        try:
            print(f"{Colors.CYAN}🔄 Scanning {len(self.changed_files)} changed files...")
            
            # Prepare files for API
            files_data = []
            for file_path in self.tmp_dir.iterdir():
                if file_path.is_file():
                    with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                        files_data.append({
                            'name': file_path.name,
                            'content': f.read(),
                            'path': str(file_path)
                        })
            
            payload = {
                'files': files_data,
                'timestamp': datetime.now().isoformat(),
                'scan_type': 'delta'
            }
            
            # Simulate API call (replace with actual API call)
            # response = requests.post(self.api_endpoint, json=payload, timeout=30)
            
            # Mock response for demonstration
            mock_response = self.generate_mock_response()
            self.last_scan_results = mock_response
            
            print(f"{Colors.GREEN}✅ Security scan completed!")
            self.display_scan_summary()
            
            # Clear changed files after successful scan
            self.changed_files.clear()
            
            return mock_response
            
        except requests.exceptions.RequestException as e:
            print(f"{Colors.RED}✗ API request failed: {e}")
            return None
        except Exception as e:
            print(f"{Colors.RED}✗ Scan error: {e}")
            return None
            
    def generate_mock_response(self):
        """Generate mock vulnerability response for demonstration"""
        return {
            'scan_id': 'scan_' + str(int(time.time())),
            'timestamp': datetime.now().isoformat(),
            'total_vulnerabilities': 24,
            'vulnerabilities': [
                {
                    'id': 'VULN_001',
                    'title': 'SQL Injection vulnerability',
                    'severity': 'critical',
                    'classification': 'critical',
                    'file': 'database.py',
                    'line': 45,
                    'description': 'Unsanitized user input in SQL query'
                },
                {
                    'id': 'VULN_002',
                    'title': 'Cross-Site Scripting (XSS)',
                    'severity': 'high',
                    'classification': 'high',
                    'file': 'templates.js',
                    'line': 123,
                    'description': 'Unescaped user data in HTML output'
                },
                {
                    'id': 'VULN_003',
                    'title': 'Hardcoded credentials',
                    'severity': 'critical',
                    'classification': 'must fix',
                    'file': 'config.py',
                    'line': 12,
                    'description': 'Hardcoded API key found in source code'
                },
                {
                    'id': 'VULN_004',
                    'title': 'Weak password policy',
                    'severity': 'medium',
                    'classification': 'good to fix',
                    'file': 'auth.py',
                    'line': 78,
                    'description': 'Password complexity requirements too weak'
                },
                {
                    'id': 'VULN_005',
                    'title': 'Unused import statement',
                    'severity': 'low',
                    'classification': 'false positive',
                    'file': 'utils.py',
                    'line': 5,
                    'description': 'Import statement not used in code'
                }
            ]
        }
        
    def display_scan_summary(self):
        """Display scan results summary"""
        if not self.last_scan_results:
            return
            
        vulns = self.last_scan_results['vulnerabilities']
        
        # Count vulnerabilities by severity
        counts = {
            'critical': len([v for v in vulns if v['severity'] == 'critical']),
            'high': len([v for v in vulns if v['severity'] == 'high']),
            'medium': len([v for v in vulns if v['severity'] == 'medium']),
            'low': len([v for v in vulns if v['severity'] == 'low'])
        }
        
        total = sum(counts.values())
        print(f"{Colors.GREEN}Found {total} vulnerabilities • {Colors.RED}{counts['critical']} critical {Colors.YELLOW}• {counts['high']} high {Colors.BLUE}• {counts['medium']} medium {Colors.WHITE}• {counts['low']} low")
        
    def filter_vulnerabilities(self, filter_type):
        """Filter vulnerabilities based on type"""
        if not self.last_scan_results:
            print(f"{Colors.RED}✗ No scan results available. Run 'qina' first to perform a scan.")
            return
            
        vulns = self.last_scan_results['vulnerabilities']
        
        if filter_type in ['critical', 'high', 'medium', 'low']:
            filtered = [v for v in vulns if v['severity'] == filter_type]
        elif filter_type in ['must fix', 'good to fix', 'false positive']:
            filtered = [v for v in vulns if v['classification'] == filter_type]
        else:
            filtered = vulns
            
        self.display_vulnerabilities(filtered, filter_type.upper())
        
    def display_vulnerabilities(self, vulnerabilities, filter_name):
        """Display filtered vulnerabilities"""
        if not vulnerabilities:
            print(f"{Colors.YELLOW}No {filter_name.lower()} vulnerabilities found.")
            return
            
        print(f"\n{Colors.BOLD}{Colors.CYAN}=== {filter_name} VULNERABILITIES ({len(vulnerabilities)}) ==={Colors.RESET}")
        
        for vuln in vulnerabilities:
            severity_color = {
                'critical': Colors.RED,
                'high': Colors.YELLOW,
                'medium': Colors.BLUE,
                'low': Colors.WHITE
            }.get(vuln['severity'], Colors.WHITE)
            
            print(f"\n{severity_color}🔍 {vuln['id']}: {vuln['title']}")
            print(f"   📁 File: {vuln['file']}:{vuln['line']}")
            print(f"   📝 {vuln['description']}")
            print(f"   🏷️  Classification: {vuln['classification']}")
            
    def display_header(self):
        """Display the application header"""
        # Clear screen for better presentation
        os.system('clear' if os.name == 'posix' else 'cls')
        
        # Get terminal width for dynamic box sizing
        try:
            terminal_width = os.get_terminal_size().columns
        except:
            terminal_width = 120
            
        # Create box borders
        top_border = "┌" + "─" * (terminal_width - 2) + "┐"
        bottom_border = "└" + "─" * (terminal_width - 2) + "┘"
        side_border = "│"
        
        def create_boxed_line(content, color=""):
            # Calculate padding to center content or align left
            content_length = len(content.encode('unicode_escape').decode('unicode_escape'))
            # Remove ANSI color codes for length calculation
            import re
            clean_content = re.sub(r'\x1b\[[0-9;]*m', '', content)
            clean_length = len(clean_content)
            
            padding_total = terminal_width - 4 - clean_length  # -4 for borders and spaces
            padding_left = 1
            padding_right = max(1, padding_total - padding_left)
            
            return f"{side_border} {content}{' ' * padding_right} {side_border}"
        
        # Top header with tabs in a box
        header = f"""
{Colors.WHITE}{top_border}
{create_boxed_line(f"{Colors.GREEN}🛡️  QINA Security Editor    {Colors.CYAN}📊 Security Analysis ✕")}
{create_boxed_line("")}
{create_boxed_line(f"{Colors.GREEN}📟 QINA Security Terminal")}
{Colors.WHITE}{bottom_border}

{Colors.GREEN}✓ Temporary directory created: {self.tmp_dir}

{Colors.GREEN}★ Welcome to QINA Security Editor!

{Colors.WHITE}/help for help, /status for your current security scan setup

{Colors.WHITE}cwd: {os.getcwd()}
        """
        
        # Add git repository information
        if self.git_repo_info:
            git_info = f"""
{Colors.CYAN}📁 Git Repository: {self.git_repo_info['current_branch']}
{Colors.WHITE}   Remote: {self.git_repo_info['remote_url'] or 'No remote configured'}
            """
            print(git_info)
        else:
            print(f"{Colors.YELLOW}⚠ No git repository detected")
            
        print(header)
        
    def display_help(self):
        """Display help information"""
        help_text = f"""
{Colors.CYAN}QINA Security Terminal Commands:
{Colors.WHITE}
  qina                  - Trigger security scan on changed files
  git diff              - Analyze git diff changes since last push
  scan branch           - Scan a specific branch using CloudDefense AI
  critical             - Show critical vulnerabilities
  high                 - Show high priority vulnerabilities  
  medium               - Show medium priority vulnerabilities
  low                  - Show low priority vulnerabilities
  must fix             - Show must fix vulnerabilities
  good to fix          - Show good to fix vulnerabilities
  false positive       - Show false positive vulnerabilities
  /status              - Show current monitoring status
  /start [path]        - Start monitoring path (default: current dir)
  /stop                - Stop file monitoring
  /clear               - Clear scan results
  /help                - Show this help
  /exit                - Exit QINA terminal
        """
        print(help_text)
        
    def display_status(self):
        """Display current status"""
        git_status = ""
        if self.git_repo_info:
            git_status = f"  Git Repository: {self.git_repo_info['current_branch']} ({self.git_repo_info['remote_url'] or 'No remote'})"
        else:
            git_status = "  Git Repository: Not detected"
            
        status = f"""
{Colors.CYAN}Current Status:
{Colors.WHITE}  Monitoring: {'🟢 Active' if self.monitoring_active else '🔴 Inactive'}
  Changed Files: {len(self.changed_files)}
  Last Scan: {'Available' if self.last_scan_results else 'None'}
  Temp Directory: {self.tmp_dir}
{git_status}
        """
        print(status)
        
    def run(self):
        """Main application loop"""
        self.display_header()
        
        # Auto-start monitoring current directory
        self.start_monitoring()
        
        # Show usage warning and auto-update message
        print(f"{Colors.YELLOW}⚠ Approaching QINA usage limit - /scan to use best available scan model")
        print(f"{Colors.RED}🔄 Auto-update failed Try qina security-update npm -g @qina-security-ai/qina-security-editor")
        
        try:
            while True:
                try:
                    command = input(f"\n{Colors.GREEN}> ").strip().lower()
                    
                    if command == 'qina':
                        result = self.send_to_api()
                    elif command == 'git diff':
                        result = self.send_git_diff_to_api()
                    elif command == 'scan branch':
                        result = self.scan_branch()
                    elif command in ['critical', 'high', 'medium', 'low', 'must fix', 'good to fix', 'false positive']:
                        self.filter_vulnerabilities(command)
                    elif command == '/help':
                        self.display_help()
                    elif command == '/status':
                        self.display_status()
                    elif command.startswith('/start'):
                        path = command.split(' ', 1)[1] if len(command.split()) > 1 else '.'
                        self.start_monitoring(path)
                    elif command == '/stop':
                        self.stop_monitoring()
                    elif command == '/clear':
                        self.last_scan_results = None
                        print(f"{Colors.GREEN}✓ Scan results cleared")
                    elif command == '/exit':
                        break
                    elif command == '':
                        continue
                    else:
                        print(f"{Colors.RED}Unknown command: {command}. Type '/help' for available commands.")
                        
                except KeyboardInterrupt:
                    print(f"\n{Colors.YELLOW}Use '/exit' to quit.")
                except EOFError:
                    break
                    
        finally:
            self.stop_monitoring()
            print(f"\n{Colors.GREEN}👋 QINA Security Terminal closed.")

def main():
    """Entry point"""
    try:
        app = QinaApp()
        app.run()
    except KeyboardInterrupt:
        print(f"\n{Colors.YELLOW}Interrupted by user.")
    except Exception as e:
        print(f"{Colors.RED}Fatal error: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()