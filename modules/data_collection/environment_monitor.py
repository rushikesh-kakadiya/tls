# modules/data_collection/environment_monitor.py
import json
import logging
from datetime import datetime
from config.database import get_db_manager
import socket
import subprocess
import platform
import time
import random
import requests
from urllib.parse import urlparse
import re


logger = logging.getLogger(__name__)

class EnvironmentMonitor:
    """Tracks changes in the target environment"""
    
    def __init__(self):
        self.db = get_db_manager()
        self.previous_scans = {}
    
    def scan_technology_stack(self, target):
        """
        Network scanning with improved error handling and security checks
        """
        try:
            logger.info(f"Starting environment scan for {target}")
            start_time = time.time()
            
            scan_data = {
                'target': target,
                'timestamp': datetime.now().isoformat(),
                'web_server': 'Unknown',
                'frameworks': [],
                'libraries': {},
                'services': [],
                'programming_languages': [],
                'scan_successful': False
            }
            
            # Parse and validate target URL
            parsed_url = urlparse(target if '://' in target else f'http://{target}')
            hostname = parsed_url.hostname or parsed_url.path.split('/')[0]
            
            # DNS Resolution with improved error handling
            logger.info(f"Resolving DNS for {hostname}...")
            try:
                ip_address = socket.gethostbyname(hostname)
                scan_data['ip_address'] = ip_address
                scan_data['hostname'] = hostname
                logger.info(f" Resolved {hostname}  {ip_address}")
                scan_data['dns_resolved'] = True
            except socket.gaierror as e:
                logger.warning(f" DNS resolution failed for {target}: {e}")
                scan_data['dns_resolved'] = False
                scan_data['error'] = f"DNS resolution failed: {str(e)}"
                # Return early if DNS fails - don't use synthetic data
                return scan_data
            
            # Port Scanning with connection tracking
            logger.info("Scanning common ports...")
            common_ports = {
                21: 'FTP', 
                22: 'SSH', 
                25: 'SMTP',
                80: 'HTTP', 
                443: 'HTTPS',
                3000: 'Node.js Dev',
                3306: 'MySQL', 
                5432: 'PostgreSQL', 
                8080: 'HTTP-ALT',
                8443: 'HTTPS-ALT'
            }
            
            open_ports = []
            for port, service in common_ports.items():
                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(1)
                    result = sock.connect_ex((ip_address, port))
                    if result == 0:
                        open_ports.append(port)
                        scan_data['services'].append(service)
                        logger.info(f"   Port {port} ({service}) is OPEN")
                    sock.close()
                except Exception as e:
                    logger.debug(f"  Error scanning port {port}: {e}")
            
            scan_data['open_ports'] = open_ports
            scan_data['port_scan_complete'] = True
            
            # HTTP Header Analysis with better detection
            logger.info("Analyzing HTTP headers...")
            
            response = None
            try:
                # Try HTTPS first if port 443 is open, else HTTP
                protocol = 'https' if 443 in open_ports else 'http'
                url = f"{protocol}://{hostname}"
                
                response = requests.get(
                    url, 
                    timeout=5, 
                    verify=False,
                    allow_redirects=True,
                    headers={'User-Agent': 'TechStackScanner/1.0'}
                )
                
                headers = response.headers
                
                # Detect web server
                if 'Server' in headers:
                    scan_data['web_server'] = headers['Server']
                    logger.info(f"   Server: {headers['Server']}")
                
                # Detect frameworks and technologies
                tech_headers = {
                    'X-Powered-By': 'frameworks',
                    'X-AspNet-Version': 'frameworks',
                    'X-Framework': 'frameworks'
                }
                
                for header, category in tech_headers.items():
                    if header in headers:
                        scan_data[category].append(headers[header])
                        logger.info(f"   {header}: {headers[header]}")
                
                # Detect from content
                content = response.text.lower()
                
                # Framework detection patterns
                if 'react' in content:
                    scan_data['frameworks'].append('React')
                if 'vue' in content:
                    scan_data['frameworks'].append('Vue.js')
                if 'angular' in content:
                    scan_data['frameworks'].append('Angular')
                if 'django' in content or 'csrfmiddlewaretoken' in content:
                    scan_data['programming_languages'].append('Python (Django)')
                if 'php' in response.url or '.php' in content:
                    scan_data['programming_languages'].append('PHP')
                
                # Security headers check
                security_headers = ['X-Frame-Options', 'X-XSS-Protection', 
                                'Strict-Transport-Security', 'Content-Security-Policy']
                scan_data['security_headers'] = {
                    h: headers.get(h, 'Not Set') for h in security_headers
                }
                
                scan_data['http_analysis_complete'] = True
                scan_data['scan_successful'] = True
                
            except requests.exceptions.SSLError:
                logger.warning("   SSL certificate verification failed")
                scan_data['ssl_error'] = True
            except requests.exceptions.Timeout:
                logger.warning("   HTTP request timed out")
                scan_data['timeout'] = True
            except requests.exceptions.ConnectionError:
                logger.warning("   Could not connect to HTTP service")
                scan_data['connection_error'] = True
            except Exception as e:
                logger.warning(f"   HTTP analysis failed: {str(e)}")
                scan_data['http_error'] = str(e)
            
            # Library version detection (if HTTP was successful and response available)
            if scan_data.get('http_analysis_complete') and response is not None:
                logger.info("Detecting library versions...")
                scan_data['libraries'] = self._detect_libraries(response)
            
            elapsed = time.time() - start_time
            logger.info(f" Environment scan completed in {elapsed:.2f}s")
            scan_data['scan_duration'] = round(elapsed, 2)
            
            self.store_environment_snapshot(scan_data)
            return scan_data
            
        except Exception as e:
            logger.error(f" Critical error during scan: {str(e)}", exc_info=True)
            return {
                'target': target,
                'error': str(e),
                'scan_successful': False,
                'timestamp': datetime.now().isoformat()
            }

    def _detect_libraries(self, response):
        """
        Detect common libraries from HTML/JavaScript content
        """
        libraries = {}
        content = response.text

        # jQuery detection
        if 'jquery' in content.lower():
            jquery_match = re.search(r'jquery[/-](\d+\.\d+\.\d+)', content.lower())
            if jquery_match:
                libraries['jquery'] = jquery_match.group(1)
        
        # Bootstrap detection
        if 'bootstrap' in content.lower():
            bootstrap_match = re.search(r'bootstrap[/-](\d+\.\d+\.\d+)', content.lower())
            if bootstrap_match:
                libraries['bootstrap'] = bootstrap_match.group(1)
        
        return libraries
    
    def detect_changes(self, target):
        """
        Detects changes between current and previous environment scans
        
        Returns:
            {
                'new_services': list,
                'removed_services': list,
                'version_updates': dict,
                'config_changes': list,
                'drift_detected': bool,
                'change_magnitude': float
            }
        """
        try:
            current_scan = self.scan_technology_stack(target)
            
            if target not in self.previous_scans:
                logger.info(f"First scan for {target}, no changes to detect")
                self.previous_scans[target] = current_scan
                return {
                    'new_services': current_scan.get('services', []),
                    'removed_services': [],
                    'version_updates': {},
                    'config_changes': [],
                    'drift_detected': False,
                    'change_magnitude': 0.0
                }
            
            previous_scan = self.previous_scans[target]
            changes = {
                'new_services': [],
                'removed_services': [],
                'version_updates': {},
                'config_changes': [],
                'drift_detected': False,
                'change_magnitude': 0.0
            }
            
            # Detect service changes
            previous_services = set(previous_scan.get('services', []))
            current_services = set(current_scan.get('services', []))
            
            changes['new_services'] = list(current_services - previous_services)
            changes['removed_services'] = list(previous_services - current_services)
            
            # Detect version changes
            previous_libs = previous_scan.get('libraries', {})
            current_libs = current_scan.get('libraries', {})
            
            for lib, version in current_libs.items():
                if lib in previous_libs and previous_libs[lib] != version:
                    changes['version_updates'][lib] = {
                        'old': previous_libs[lib],
                        'new': version
                    }
            
            # Calculate drift magnitude
            total_changes = len(changes['new_services']) + len(changes['removed_services']) + \
                          len(changes['version_updates'])
            total_items = len(current_services) + len(current_libs)
            
            if total_items > 0:
                changes['change_magnitude'] = total_changes / total_items
            
            changes['drift_detected'] = changes['change_magnitude'] > 0.1 or len(changes['removed_services']) > 0
            
            # Update previous scan
            self.previous_scans[target] = current_scan
            
            logger.info(f"Detected {total_changes} changes in {target}")
            return changes
            
        except Exception as e:
            logger.error(f"Error detecting environment changes: {str(e)}")
            raise
    
    def store_environment_snapshot(self, scan_data):
        """Store environment snapshot in database"""
        try:
            query = """
                INSERT INTO environment_snapshots 
                (target, timestamp, technology_stack, services, configuration)
                VALUES (%s, %s, %s, %s, %s)
            """
            
            params = (
                scan_data.get('target'),
                scan_data.get('timestamp'),
                json.dumps({
                    'web_server': scan_data.get('web_server'),
                    'frameworks': scan_data.get('frameworks'),
                    'libraries': scan_data.get('libraries'),
                    'cms': scan_data.get('cms')
                }),
                json.dumps(scan_data.get('services', [])),
                json.dumps({
                    'programming_languages': scan_data.get('programming_languages', [])
                })
            )
            
            self.db.execute_query(query, params)
            logger.debug(f"Stored environment snapshot for {scan_data.get('target')}")
        except Exception as e:
            logger.error(f"Error storing environment snapshot: {str(e)}")
            raise
    
    def get_environment_history(self, target, limit=10):
        """Get environment scanning history"""
        query = """
            SELECT * FROM environment_snapshots 
            WHERE target = %s
            ORDER BY timestamp DESC
            LIMIT %s
        """
        results = self.db.fetch_query(query, (target, limit))
        return results
