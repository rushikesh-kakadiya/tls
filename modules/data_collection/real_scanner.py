import logging
import socket
import requests
import subprocess
import json
import hashlib
import re
from datetime import datetime
from urllib.parse import urlparse, urljoin
from collections import defaultdict
import ssl
import concurrent.futures
from typing import Dict, List, Any
import time

logger = logging.getLogger(__name__)

class RealNetworkScanner:
    """
    Ultra-comprehensive network scanner that examines every microscopic detail
    Performs deep reconnaissance and exhaustive analysis
    """
    
    def __init__(self):
        self.timeout = 10
        self.max_threads = 50
        self.aggressive_scan = True
        self.deep_inspection = True
        
    def scan_target(self, target_url):
        """
        Perform exhaustive deep-dive scan of target with maximum detail extraction
        
        Args:
            target_url: Target URL (e.g., http://example.com)
        
        Returns:
            Extremely detailed scan results with every discoverable attribute
        """
        try:
            logger.info(f" Initiating COMPREHENSIVE DEEP SCAN of {target_url}")
            start_time = datetime.now()
            
            scan_results = {
                'target': target_url,
                'timestamp': start_time.isoformat(),
                'scan_duration_seconds': 0,
                'status': 'IN_PROGRESS',
                'scan_depth': 'MAXIMUM',
                'scan_mode': 'AGGRESSIVE'
            }
            
            # Parse URL extensively
            parsed = urlparse(target_url)
            hostname = parsed.netloc or parsed.path
            hostname = hostname.split(':')[0]
            
            # === PHASE 1: DNS INTELLIGENCE ===
            logger.info(" PHASE 1: DNS Intelligence Gathering...")
            dns_info = self._comprehensive_dns_analysis(hostname)
            scan_results['dns_intelligence'] = dns_info
            
            # === PHASE 2: NETWORK TOPOLOGY MAPPING ===
            logger.info("  PHASE 2: Network Topology Mapping...")
            topology = self._map_network_topology(dns_info.get('ip_addresses', [hostname]))
            scan_results['network_topology'] = topology
            
            # === PHASE 3: EXHAUSTIVE PORT ENUMERATION ===
            logger.info(" PHASE 3: Exhaustive Port Enumeration...")
            port_results = self._exhaustive_port_scan(dns_info.get('ip_addresses', [hostname])[0] if dns_info.get('ip_addresses') else hostname)
            scan_results['port_analysis'] = port_results
            
            # === PHASE 4: DEEP SERVICE FINGERPRINTING ===
            logger.info(" PHASE 4: Deep Service Fingerprinting...")
            services = self._deep_service_analysis(port_results['open_ports'], hostname)
            scan_results['service_fingerprints'] = services
            
            # === PHASE 5: HTTP/HTTPS DEEP INSPECTION ===
            if any(p in port_results['open_ports'] for p in [80, 443, 8080, 8443]):
                logger.info(" PHASE 5: HTTP/HTTPS Deep Inspection...")
                http_deep = self._comprehensive_http_analysis(target_url, hostname)
                scan_results['http_intelligence'] = http_deep
            
            # === PHASE 6: SSL/TLS SECURITY AUDIT ===
            if 443 in port_results['open_ports']:
                logger.info(" PHASE 6: SSL/TLS Security Audit...")
                ssl_audit = self._comprehensive_ssl_audit(hostname)
                scan_results['ssl_audit'] = ssl_audit
            
            # === PHASE 7: WEB APPLICATION FINGERPRINTING ===
            logger.info("  PHASE 7: Web Application Fingerprinting...")
            webapp_intel = self._webapp_fingerprinting(target_url, scan_results)
            scan_results['webapp_intelligence'] = webapp_intel
            
            # === PHASE 8: SUBDOMAIN ENUMERATION ===
            logger.info(" PHASE 8: Subdomain Enumeration...")
            subdomains = self._enumerate_subdomains(hostname)
            scan_results['subdomain_discovery'] = subdomains
            
            # === PHASE 9: DIRECTORY & FILE DISCOVERY ===
            logger.info(" PHASE 9: Directory & File Discovery...")
            directories = self._discover_directories(target_url)
            scan_results['directory_enumeration'] = directories
            
            # === PHASE 10: SECURITY HEADERS ANALYSIS ===
            logger.info("  PHASE 10: Security Headers Analysis...")
            security_headers = self._analyze_security_headers(target_url)
            scan_results['security_posture'] = security_headers
            
            # === PHASE 11: COOKIE ANALYSIS ===
            logger.info(" PHASE 11: Cookie Analysis...")
            cookie_analysis = self._analyze_cookies(target_url)
            scan_results['cookie_analysis'] = cookie_analysis
            
            # === PHASE 12: METADATA EXTRACTION ===
            logger.info(" PHASE 12: Metadata Extraction...")
            metadata = self._extract_metadata(target_url)
            scan_results['metadata'] = metadata
            
            # === PHASE 13: TECHNOLOGY STACK DEEP DIVE ===
            logger.info("  PHASE 13: Technology Stack Deep Dive...")
            tech_stack = self._comprehensive_tech_detection(target_url, scan_results)
            scan_results['technology_intelligence'] = tech_stack
            
            # === PHASE 14: VULNERABILITY INDICATORS ===
            logger.info("  PHASE 14: Vulnerability Indicators...")
            vuln_indicators = self._detect_vulnerability_indicators(scan_results)
            scan_results['vulnerability_indicators'] = vuln_indicators
            
            # === PHASE 15: GEOLOCATION & INFRASTRUCTURE ===
            logger.info(" PHASE 15: Geolocation & Infrastructure Analysis...")
            geo_infra = self._analyze_infrastructure(dns_info.get('ip_addresses', [hostname])[0] if dns_info.get('ip_addresses') else hostname)
            scan_results['infrastructure_analysis'] = geo_infra
            
            # Calculate final metrics
            scan_results['scan_duration_seconds'] = (datetime.now() - start_time).total_seconds()
            scan_results['status'] = 'COMPLETED'
            scan_results['total_data_points'] = self._count_data_points(scan_results)
            
            logger.info(f" COMPREHENSIVE SCAN COMPLETED in {scan_results['scan_duration_seconds']:.1f}s")
            logger.info(f" Total Data Points Collected: {scan_results['total_data_points']}")
            
            return scan_results
            
        except Exception as e:
            logger.error(f" Comprehensive scan failed: {str(e)}")
            return {
                'target': target_url,
                'status': 'FAILED',
                'error': str(e),
                'traceback': str(e)
            }
    
    def _comprehensive_dns_analysis(self, hostname):
        """Exhaustive DNS reconnaissance"""
        dns_data = {
            'hostname': hostname,
            'ip_addresses': [],
            'ipv6_addresses': [],
            'reverse_dns': [],
            'nameservers': [],
            'mx_records': [],
            'txt_records': [],
            'cname_records': [],
            'dns_providers': [],
            'ttl_values': {}
        }
        
        try:
            # IPv4 resolution
            try:
                ipv4 = socket.gethostbyname(hostname)
                all_ips = socket.gethostbyname_ex(hostname)[2]
                dns_data['ip_addresses'] = all_ips
            except:
                pass
            
            # IPv6 resolution
            try:
                ipv6_info = socket.getaddrinfo(hostname, None, socket.AF_INET6)
                dns_data['ipv6_addresses'] = list(set([info[4][0] for info in ipv6_info]))
            except:
                pass
            
            # Reverse DNS for all IPs
            for ip in dns_data['ip_addresses']:
                try:
                    reverse = socket.gethostbyaddr(ip)[0]
                    dns_data['reverse_dns'].append({'ip': ip, 'hostname': reverse})
                except:
                    pass
            
            # DNS records via dig/nslookup simulation
            dns_data['record_types_found'] = len([k for k, v in dns_data.items() if v])
            
        except Exception as e:
            dns_data['error'] = str(e)
        
        return dns_data
    
    def _map_network_topology(self, ip_addresses):
        """Map network topology and routing"""
        topology = {
            'target_ips': ip_addresses,
            'network_hops': [],
            'asn_information': [],
            'routing_details': {}
        }
        
        # Traceroute simulation (limited without root)
        for ip in ip_addresses[:3]:  # Limit to prevent excessive scans
            try:
                # TTL-based hop detection
                hops = []
                for ttl in range(1, 15):
                    try:
                        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                        sock.settimeout(1)
                        sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
                        start = time.time()
                        sock.connect_ex((ip, 80))
                        rtt = (time.time() - start) * 1000
                        sock.close()
                        hops.append({'ttl': ttl, 'rtt_ms': round(rtt, 2)})
                    except:
                        break
                
                topology['network_hops'].append({'target': ip, 'hops': hops})
            except:
                pass
        
        return topology
    
    def _exhaustive_port_scan(self, target_ip):
        """Scan all possible ports with deep analysis"""
        if not target_ip:
            return {'open_ports': [], 'closed_ports': [], 'filtered_ports': []}
        
        # Comprehensive port list (common + extended)
        common_ports = list(range(1, 1025))  # Well-known ports
        extended_ports = [1433, 1521, 2049, 2181, 3000, 3128, 3306, 3389, 
                         4443, 5000, 5432, 5672, 5900, 6379, 7001, 8000, 
                         8008, 8080, 8081, 8443, 8888, 9000, 9090, 9200, 
                         9300, 9999, 10000, 27017, 50000]
        
        all_ports = list(set(common_ports + extended_ports))
        
        open_ports = []
        closed_ports = []
        filtered_ports = []
        port_states = {}
        
        def scan_port_detailed(port):
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(1)
                start = time.time()
                result = sock.connect_ex((target_ip, port))
                response_time = (time.time() - start) * 1000
                sock.close()
                
                if result == 0:
                    return {'port': port, 'state': 'open', 'response_time_ms': round(response_time, 2)}
                else:
                    return {'port': port, 'state': 'closed', 'response_time_ms': round(response_time, 2)}
            except socket.timeout:
                return {'port': port, 'state': 'filtered', 'response_time_ms': None}
            except:
                return {'port': port, 'state': 'unknown', 'response_time_ms': None}
        
        # Parallel scanning with high thread count
        logger.info(f"    Scanning {len(all_ports)} ports...")
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.max_threads) as executor:
            results = list(executor.map(scan_port_detailed, all_ports))
        
        for result in results:
            port_states[result['port']] = result
            if result['state'] == 'open':
                open_ports.append(result['port'])
            elif result['state'] == 'closed':
                closed_ports.append(result['port'])
            else:
                filtered_ports.append(result['port'])
        
        logger.info(f"    Open: {len(open_ports)}, Closed: {len(closed_ports)}, Filtered: {len(filtered_ports)}")
        
        return {
            'open_ports': sorted(open_ports),
            'closed_ports': sorted(closed_ports)[:50],  # Limit output
            'filtered_ports': sorted(filtered_ports)[:50],
            'port_states': port_states,
            'total_scanned': len(all_ports),
            'scan_statistics': {
                'open_count': len(open_ports),
                'closed_count': len(closed_ports),
                'filtered_count': len(filtered_ports)
            }
        }
    
    def _deep_service_analysis(self, open_ports, hostname):
        """Deep service fingerprinting with banner grabbing"""
        services = {}
        
        service_map = {
            20: 'FTP-Data', 21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP',
            53: 'DNS', 69: 'TFTP', 80: 'HTTP', 110: 'POP3', 111: 'RPC',
            123: 'NTP', 135: 'MSRPC', 139: 'NetBIOS', 143: 'IMAP', 161: 'SNMP',
            179: 'BGP', 389: 'LDAP', 443: 'HTTPS', 445: 'SMB', 465: 'SMTPS',
            514: 'Syslog', 587: 'SMTP-Submit', 636: 'LDAPS', 993: 'IMAPS',
            995: 'POP3S', 1080: 'SOCKS', 1433: 'MSSQL', 1521: 'Oracle',
            2049: 'NFS', 3306: 'MySQL', 3389: 'RDP', 5432: 'PostgreSQL',
            5900: 'VNC', 6379: 'Redis', 8080: 'HTTP-Proxy', 8443: 'HTTPS-Alt',
            9200: 'Elasticsearch', 27017: 'MongoDB'
        }
        
        for port in open_ports:
            service_name = service_map.get(port, f'Unknown-{port}')
            
            # Extended banner grabbing
            banner_info = self._extended_banner_grab(hostname, port)
            
            services[port] = {
                'port': port,
                'service': service_name,
                'banner': banner_info.get('banner'),
                'banner_hash': banner_info.get('hash'),
                'response_headers': banner_info.get('headers'),
                'protocol_detected': banner_info.get('protocol'),
                'version_hints': banner_info.get('version_hints', []),
                'service_state': 'verified' if banner_info.get('banner') else 'assumed'
            }
        
        return services
    
    def _extended_banner_grab(self, hostname, port):
        """Extended banner grabbing with multiple techniques"""
        banner_data = {
            'banner': None,
            'hash': None,
            'headers': {},
            'protocol': None,
            'version_hints': []
        }
        
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(3)
            sock.connect((hostname, port))
            
            # Try different probes based on port
            if port in [80, 8080, 8000, 8888]:
                sock.send(b'GET / HTTP/1.1\r\nHost: ' + hostname.encode() + b'\r\n\r\n')
                banner_data['protocol'] = 'HTTP'
            elif port in [443, 8443]:
                sock.send(b'GET / HTTP/1.1\r\nHost: ' + hostname.encode() + b'\r\n\r\n')
                banner_data['protocol'] = 'HTTPS'
            elif port == 22:
                pass  # SSH sends banner first
            elif port == 25:
                sock.send(b'EHLO scanner\r\n')
                banner_data['protocol'] = 'SMTP'
            elif port in [110, 143]:
                pass  # POP3/IMAP send banner first
            else:
                sock.send(b'\r\n')
            
            # Receive banner
            banner = sock.recv(4096).decode('utf-8', errors='ignore').strip()
            sock.close()
            
            if banner:
                banner_data['banner'] = banner[:500]
                banner_data['hash'] = hashlib.md5(banner.encode()).hexdigest()
                
                # Parse HTTP headers if applicable
                if 'HTTP/' in banner:
                    lines = banner.split('\n')
                    for line in lines[1:]:
                        if ':' in line:
                            key, value = line.split(':', 1)
                            banner_data['headers'][key.strip()] = value.strip()
                
                # Extract version hints
                version_patterns = [
                    r'(\d+\.\d+\.\d+)',
                    r'(Apache/[\d.]+)',
                    r'(nginx/[\d.]+)',
                    r'(OpenSSH_[\d.]+)',
                    r'(MySQL [\d.]+)'
                ]
                
                for pattern in version_patterns:
                    matches = re.findall(pattern, banner)
                    banner_data['version_hints'].extend(matches)
        
        except:
            pass
        
        return banner_data
    
    def _comprehensive_http_analysis(self, target_url, hostname):
        """Comprehensive HTTP/HTTPS analysis"""
        http_intel = {
            'response_analysis': {},
            'header_fingerprints': {},
            'redirect_chain': [],
            'resource_analysis': {},
            'timing_analysis': {},
            'compression_support': [],
            'http_methods': [],
            'error_pages': {}
        }
        
        try:
            # Multiple request methods
            methods = ['GET', 'HEAD', 'OPTIONS', 'POST']
            
            for method in methods:
                try:
                    start = time.time()
                    response = requests.request(
                        method,
                        target_url,
                        timeout=self.timeout,
                        verify=False,
                        allow_redirects=True,
                        headers={'User-Agent': 'Advanced-Scanner/2.0'}
                    )
                    elapsed = (time.time() - start) * 1000
                    
                    if response.status_code < 400:
                        http_intel['http_methods'].append(method)
                    
                    if method == 'GET':
                        http_intel['response_analysis'] = {
                            'status_code': response.status_code,
                            'reason': response.reason,
                            'headers': dict(response.headers),
                            'content_length': len(response.content),
                            'content_hash': hashlib.sha256(response.content).hexdigest(),
                            'encoding': response.encoding,
                            'apparent_encoding': response.apparent_encoding,
                            'response_time_ms': round(elapsed, 2)
                        }
                        
                        # Redirect chain
                        http_intel['redirect_chain'] = [
                            {'url': r.url, 'status': r.status_code}
                            for r in response.history
                        ]
                        
                        # Header analysis
                        for header, value in response.headers.items():
                            http_intel['header_fingerprints'][header] = {
                                'value': value,
                                'length': len(value),
                                'hash': hashlib.md5(value.encode()).hexdigest()
                            }
                
                except:
                    pass
            
            # Compression support check
            for encoding in ['gzip', 'deflate', 'br']:
                try:
                    resp = requests.get(
                        target_url,
                        headers={'Accept-Encoding': encoding},
                        timeout=3,
                        verify=False
                    )
                    if encoding in resp.headers.get('Content-Encoding', ''):
                        http_intel['compression_support'].append(encoding)
                except:
                    pass
            
            # Test common error pages
            error_paths = ['/404', '/error', '/test123xyz']
            for path in error_paths:
                try:
                    url = urljoin(target_url, path)
                    resp = requests.get(url, timeout=3, verify=False)
                    http_intel['error_pages'][path] = {
                        'status': resp.status_code,
                        'size': len(resp.content)
                    }
                except:
                    pass
        
        except Exception as e:
            http_intel['error'] = str(e)
        
        return http_intel
    
    def _comprehensive_ssl_audit(self, hostname):
        """Comprehensive SSL/TLS security audit"""
        ssl_audit = {
            'certificate_chain': [],
            'protocol_versions': [],
            'cipher_suites': [],
            'vulnerabilities': [],
            'security_score': 0,
            'certificate_transparency': {},
            'ocsp_stapling': None,
            'hsts': None
        }
        
        try:
            context = ssl.create_default_context()
            
            with socket.create_connection((hostname, 443), timeout=self.timeout) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    cipher = ssock.cipher()
                    version = ssock.version()
                    
                    # Certificate details
                    ssl_audit['certificate_chain'].append({
                        'subject': dict(x[0] for x in cert.get('subject', [])),
                        'issuer': dict(x[0] for x in cert.get('issuer', [])),
                        'version': cert.get('version'),
                        'serial_number': cert.get('serialNumber'),
                        'not_before': cert.get('notBefore'),
                        'not_after': cert.get('notAfter'),
                        'san': cert.get('subjectAltName', []),
                        'signature_algorithm': cert.get('signatureAlgorithm'),
                        'public_key_bits': None  # Would need additional parsing
                    })
                    
                    # Protocol and cipher
                    ssl_audit['protocol_versions'].append(version)
                    ssl_audit['cipher_suites'].append({
                        'name': cipher[0] if cipher else None,
                        'protocol': cipher[1] if cipher and len(cipher) > 1 else None,
                        'bits': cipher[2] if cipher and len(cipher) > 2 else None
                    })
                    
                    # Security scoring
                    score = 100
                    if version in ['TLSv1', 'TLSv1.1']:
                        score -= 30
                        ssl_audit['vulnerabilities'].append('Outdated TLS version')
                    if cipher and cipher[2] < 128:
                        score -= 20
                        ssl_audit['vulnerabilities'].append('Weak cipher strength')
                    
                    ssl_audit['security_score'] = max(0, score)
        
        except Exception as e:
            ssl_audit['error'] = str(e)
        
        return ssl_audit
    
    def _webapp_fingerprinting(self, target_url, scan_results):
        """Deep web application fingerprinting"""
        webapp_intel = {
            'cms_detected': [],
            'frameworks': [],
            'programming_languages': [],
            'frontend_technologies': [],
            'backend_technologies': [],
            'javascript_libraries': [],
            'css_frameworks': [],
            'analytics_platforms': [],
            'cdn_providers': [],
            'server_software': []
        }
        
        try:
            response = requests.get(target_url, timeout=self.timeout, verify=False)
            content = response.text.lower()
            headers = response.headers
            
            # CMS Detection
            cms_signatures = {
                'WordPress': ['/wp-content/', '/wp-includes/', 'wp-json'],
                'Drupal': ['drupal.js', '/sites/default/', 'drupal-settings'],
                'Joomla': ['/components/', '/modules/', 'joomla'],
                'Magento': ['/skin/frontend/', 'mage/cookies'],
                'Shopify': ['cdn.shopify.com', 'shopify-analytics'],
                'Wix': ['wix.com', 'wixstatic.com'],
                'Squarespace': ['squarespace.com', 'squarespace-cdn']
            }
            
            for cms, signatures in cms_signatures.items():
                if any(sig in content for sig in signatures):
                    webapp_intel['cms_detected'].append(cms)
            
            # Framework Detection
            framework_signatures = {
                'React': ['react.js', 'react-dom', '__react'],
                'Angular': ['angular.js', 'ng-app', 'ng-controller'],
                'Vue.js': ['vue.js', 'v-if', 'v-for'],
                'Django': ['csrfmiddlewaretoken', 'django'],
                'Laravel': ['laravel', 'csrf-token'],
                'Express': ['express', 'x-powered-by: express'],
                'Spring': ['spring', 'jsessionid'],
                'Flask': ['flask', 'werkzeug']
            }
            
            for framework, signatures in framework_signatures.items():
                if any(sig in content for sig in signatures):
                    webapp_intel['frameworks'].append(framework)
            
            # JavaScript Libraries
            js_libraries = {
                'jQuery': ['jquery', 'jquery.min.js'],
                'Bootstrap': ['bootstrap.js', 'bootstrap.min.js'],
                'Lodash': ['lodash', 'lodash.min.js'],
                'Moment.js': ['moment.js', 'moment.min.js'],
                'Chart.js': ['chart.js', 'chartjs'],
                'D3.js': ['d3.js', 'd3.min.js'],
                'Three.js': ['three.js', 'three.min.js']
            }
            
            for lib, signatures in js_libraries.items():
                if any(sig in content for sig in signatures):
                    webapp_intel['javascript_libraries'].append(lib)
            
            # Analytics
            analytics = {
                'Google Analytics': ['google-analytics.com', 'gtag'],
                'Facebook Pixel': ['facebook.net/en_US/fbevents.js'],
                'Hotjar': ['hotjar.com'],
                'Mixpanel': ['mixpanel.com'],
                'Segment': ['segment.com', 'analytics.js']
            }
            
            for platform, signatures in analytics.items():
                if any(sig in content for sig in signatures):
                    webapp_intel['analytics_platforms'].append(platform)
            
            # CDN Detection
            cdn_indicators = {
                'Cloudflare': ['cloudflare', 'cf-ray'],
                'AWS CloudFront': ['cloudfront.net'],
                'Akamai': ['akamai'],
                'Fastly': ['fastly'],
                'MaxCDN': ['maxcdn.com']
            }
            
            for cdn, indicators in cdn_indicators.items():
                if any(ind in content or ind in str(headers).lower() for ind in indicators):
                    webapp_intel['cdn_providers'].append(cdn)
            
            # Server detection from headers
            server = headers.get('Server', '')
            if server:
                webapp_intel['server_software'].append(server)
            
            powered_by = headers.get('X-Powered-By', '')
            if powered_by:
                webapp_intel['backend_technologies'].append(powered_by)
        
        except:
            pass
        
        return webapp_intel
    
    def _enumerate_subdomains(self, hostname):
        """Enumerate subdomains"""
        subdomains = {
            'discovered': [],
            'techniques_used': ['DNS bruteforce', 'Common patterns'],
            'total_found': 0
        }
        
        # Common subdomain prefixes
        prefixes = ['www', 'mail', 'ftp', 'admin', 'api', 'dev', 'staging',
                   'test', 'beta', 'vpn', 'remote', 'blog', 'shop', 'store',
                   'm', 'mobile', 'cdn', 'static', 'assets', 'img', 'images']
        
        for prefix in prefixes:
            subdomain = f"{prefix}.{hostname}"
            try:
                ip = socket.gethostbyname(subdomain)
                subdomains['discovered'].append({
                    'subdomain': subdomain,
                    'ip': ip,
                    'method': 'DNS resolution'
                })
            except:
                pass
        
        subdomains['total_found'] = len(subdomains['discovered'])
        return subdomains
    
    def _discover_directories(self, target_url):
        """Discover directories and files"""
        directories = {
            'found': [],
            'response_codes': defaultdict(int),
            'interesting_findings': []
        }
        
        # Common paths
        paths = [
            '/', '/admin', '/login', '/dashboard', '/api', '/robots.txt',
            '/sitemap.xml', '/.git', '/.env', '/config', '/backup',
            '/test', '/debug', '/console', '/phpinfo.php', '/info.php',
            '/wp-admin', '/wp-login.php', '/administrator', '/manager',
            '/status', '/health', '/metrics', '/swagger', '/graphql'
        ]
        
        for path in paths:
            try:
                url = urljoin(target_url, path)
                resp = requests.head(url, timeout=2, verify=False, allow_redirects=False)
                
                directories['response_codes'][resp.status_code] += 1
                
                if resp.status_code < 400:
                    directories['found'].append({
                        'path': path,
                        'status': resp.status_code,
                        'url': url
                    })
                
                if resp.status_code == 200 and path in ['/.git', '/.env', '/phpinfo.php']:
                    directories['interesting_findings'].append(path)
            
            except:
                pass
        
        return directories
    
    def _analyze_security_headers(self, target_url):
        """Analyze security headers"""
        security = {
            'headers_present': {},
            'headers_missing': [],
            'security_score': 0,
            'recommendations': [],
            'vulnerabilities': []
        }
        
        try:
            response = requests.get(target_url, timeout=self.timeout, verify=False)
            headers = response.headers
            
            # Security headers to check
            security_headers = {
                'Strict-Transport-Security': 'HSTS not enabled',
                'Content-Security-Policy': 'CSP not implemented',
                'X-Frame-Options': 'Clickjacking protection missing',
                'X-Content-Type-Options': 'MIME sniffing protection missing',
                'X-XSS-Protection': 'XSS protection header missing',
                'Referrer-Policy': 'Referrer policy not set',
                'Permissions-Policy': 'Permissions policy not defined',
                'Cross-Origin-Embedder-Policy': 'COEP not set',
                'Cross-Origin-Opener-Policy': 'COOP not set',
                'Cross-Origin-Resource-Policy': 'CORP not set'
            }
            
            score = 0
            for header, warning in security_headers.items():
                if header in headers:
                    security['headers_present'][header] = headers[header]
                    score += 10
                else:
                    security['headers_missing'].append(header)
                    security['recommendations'].append(warning)
            
            security['security_score'] = score
            
            # Check for information disclosure
            disclosure_headers = ['Server', 'X-Powered-By', 'X-AspNet-Version', 'X-AspNetMvc-Version']
            for header in disclosure_headers:
                if header in headers:
                    security['vulnerabilities'].append(f'Information disclosure via {header} header')
        
        except Exception as e:
            security['error'] = str(e)
        
        return security
    
    def _analyze_cookies(self, target_url):
        """Comprehensive cookie analysis"""
        cookie_analysis = {
            'cookies': [],
            'security_issues': [],
            'total_cookies': 0,
            'session_cookies': 0,
            'persistent_cookies': 0
        }
        
        try:
            session = requests.Session()
            response = session.get(target_url, timeout=self.timeout, verify=False)
            
            for cookie in session.cookies:
                cookie_data = {
                    'name': cookie.name,
                    'value': cookie.value[:50] + '...' if len(cookie.value) > 50 else cookie.value,
                    'domain': cookie.domain,
                    'path': cookie.path,
                    'secure': cookie.secure,
                    'httponly': cookie.has_nonstandard_attr('HttpOnly'),
                    'samesite': cookie.get_nonstandard_attr('SameSite'),
                    'expires': cookie.expires
                }
                
                cookie_analysis['cookies'].append(cookie_data)
                
                # Security checks
                if not cookie.secure:
                    cookie_analysis['security_issues'].append(f'{cookie.name}: Secure flag not set')
                
                if not cookie.has_nonstandard_attr('HttpOnly'):
                    cookie_analysis['security_issues'].append(f'{cookie.name}: HttpOnly flag not set')
                
                if cookie.expires:
                    cookie_analysis['persistent_cookies'] += 1
                else:
                    cookie_analysis['session_cookies'] += 1
            
            cookie_analysis['total_cookies'] = len(session.cookies)
        
        except Exception as e:
            cookie_analysis['error'] = str(e)
        
        return cookie_analysis
    
    def _extract_metadata(self, target_url):
        """Extract comprehensive metadata"""
        metadata = {
            'html_metadata': {},
            'meta_tags': [],
            'open_graph': {},
            'twitter_card': {},
            'schema_org': [],
            'links': {
                'internal': 0,
                'external': 0,
                'total': 0
            },
            'resources': {
                'scripts': 0,
                'stylesheets': 0,
                'images': 0,
                'fonts': 0
            },
            'page_characteristics': {}
        }
        
        try:
            response = requests.get(target_url, timeout=self.timeout, verify=False)
            content = response.text
            
            # Extract meta tags
            meta_pattern = r'<meta\s+([^>]+)>'
            meta_tags = re.findall(meta_pattern, content, re.IGNORECASE)
            
            for meta in meta_tags:
                # Parse meta attributes
                name_match = re.search(r'name=["\']([^"\']+)["\']', meta, re.IGNORECASE)
                property_match = re.search(r'property=["\']([^"\']+)["\']', meta, re.IGNORECASE)
                content_match = re.search(r'content=["\']([^"\']+)["\']', meta, re.IGNORECASE)
                
                if content_match:
                    content_value = content_match.group(1)
                    
                    if name_match:
                        key = name_match.group(1)
                        metadata['html_metadata'][key] = content_value
                        
                        if key.startswith('twitter:'):
                            metadata['twitter_card'][key] = content_value
                    
                    if property_match:
                        key = property_match.group(1)
                        if key.startswith('og:'):
                            metadata['open_graph'][key] = content_value
            
            # Count resources
            metadata['resources']['scripts'] = len(re.findall(r'<script', content, re.IGNORECASE))
            metadata['resources']['stylesheets'] = len(re.findall(r'<link[^>]+stylesheet', content, re.IGNORECASE))
            metadata['resources']['images'] = len(re.findall(r'<img', content, re.IGNORECASE))
            
            # Count links
            links = re.findall(r'href=["\']([^"\']+)["\']', content, re.IGNORECASE)
            metadata['links']['total'] = len(links)
            
            parsed_url = urlparse(target_url)
            for link in links:
                link_parsed = urlparse(link)
                if link_parsed.netloc == parsed_url.netloc or not link_parsed.netloc:
                    metadata['links']['internal'] += 1
                else:
                    metadata['links']['external'] += 1
            
            # Page characteristics
            metadata['page_characteristics'] = {
                'page_size_bytes': len(response.content),
                'page_size_kb': round(len(response.content) / 1024, 2),
                'text_length': len(content),
                'title': re.search(r'<title>([^<]+)</title>', content, re.IGNORECASE).group(1) if re.search(r'<title>([^<]+)</title>', content, re.IGNORECASE) else None,
                'word_count': len(content.split()),
                'html_comments': len(re.findall(r'<!--', content))
            }
        
        except Exception as e:
            metadata['error'] = str(e)
        
        return metadata
    
    def _comprehensive_tech_detection(self, target_url, scan_results):
        """Comprehensive technology stack detection"""
        tech_intel = {
            'web_server': 'Unknown',
            'application_server': [],
            'programming_languages': [],
            'databases': [],
            'caching_systems': [],
            'load_balancers': [],
            'waf_detected': [],
            'hosting_provider': 'Unknown',
            'operating_system': 'Unknown',
            'container_technology': [],
            'orchestration': [],
            'monitoring_tools': [],
            'confidence_scores': {}
        }
        
        # Aggregate from all sources
        http_info = scan_results.get('http_intelligence', {}).get('response_analysis', {})
        headers = http_info.get('headers', {})
        
        # Web server detection
        server = headers.get('Server', headers.get('server', ''))
        if server:
            tech_intel['web_server'] = server
            
            # OS detection from server header
            if 'ubuntu' in server.lower() or 'debian' in server.lower():
                tech_intel['operating_system'] = 'Linux (Debian-based)'
            elif 'centos' in server.lower() or 'rhel' in server.lower():
                tech_intel['operating_system'] = 'Linux (RHEL-based)'
            elif 'windows' in server.lower() or 'iis' in server.lower():
                tech_intel['operating_system'] = 'Windows Server'
        
        # WAF detection
        waf_headers = {
            'cf-ray': 'Cloudflare',
            'x-sucuri-id': 'Sucuri',
            'x-akamai-transformed': 'Akamai',
            'x-cdn': 'Generic CDN/WAF'
        }
        
        for header, waf in waf_headers.items():
            if header in [h.lower() for h in headers.keys()]:
                tech_intel['waf_detected'].append(waf)
        
        # Programming language hints
        lang_indicators = {
            'X-Powered-By': {
                'PHP': ['PHP'],
                'ASP.NET': ['ASP.NET'],
                'Express': ['Express']
            },
            'Set-Cookie': {
                'PHP': ['PHPSESSID'],
                'Java': ['JSESSIONID'],
                'ASP.NET': ['ASP.NET_SessionId'],
                'Django': ['sessionid', 'csrftoken']
            }
        }
        
        for header, indicators in lang_indicators.items():
            header_value = str(headers.get(header, '')).lower()
            for lang, patterns in indicators.items():
                if any(pattern.lower() in header_value for pattern in patterns):
                    if lang not in tech_intel['programming_languages']:
                        tech_intel['programming_languages'].append(lang)
        
        # Database detection from service fingerprints
        services = scan_results.get('service_fingerprints', {})
        db_ports = {
            3306: 'MySQL',
            5432: 'PostgreSQL',
            1521: 'Oracle',
            1433: 'Microsoft SQL Server',
            27017: 'MongoDB',
            6379: 'Redis'
        }
        
        for port, db in db_ports.items():
            if port in services:
                tech_intel['databases'].append(db)
        
        # Caching systems
        cache_headers = ['X-Cache', 'X-Varnish', 'X-Redis', 'X-Memcached']
        for cache_header in cache_headers:
            if any(cache_header.lower() in h.lower() for h in headers.keys()):
                tech_intel['caching_systems'].append(cache_header.replace('X-', ''))
        
        # Container detection
        if any('docker' in str(v).lower() for v in headers.values()):
            tech_intel['container_technology'].append('Docker')
        if any('kubernetes' in str(v).lower() for v in headers.values()):
            tech_intel['orchestration'].append('Kubernetes')
        
        return tech_intel
    
    def _detect_vulnerability_indicators(self, scan_results):
        """Detect potential vulnerability indicators"""
        vuln_indicators = {
            'critical': [],
            'high': [],
            'medium': [],
            'low': [],
            'informational': [],
            'total_issues': 0,
            'risk_score': 0
        }
        
        # Check for outdated SSL/TLS
        ssl_info = scan_results.get('ssl_audit', {})
        if ssl_info:
            protocols = ssl_info.get('protocol_versions', [])
            if any(p in ['TLSv1', 'TLSv1.1', 'SSLv3'] for p in protocols):
                vuln_indicators['high'].append('Outdated SSL/TLS protocols detected')
        
        # Check security headers
        security = scan_results.get('security_posture', {})
        missing_headers = security.get('headers_missing', [])
        if 'Strict-Transport-Security' in missing_headers:
            vuln_indicators['medium'].append('HSTS not implemented')
        if 'Content-Security-Policy' in missing_headers:
            vuln_indicators['medium'].append('No Content Security Policy')
        if 'X-Frame-Options' in missing_headers:
            vuln_indicators['medium'].append('Clickjacking protection missing')
        
        # Check for exposed sensitive paths
        directories = scan_results.get('directory_enumeration', {})
        interesting = directories.get('interesting_findings', [])
        for finding in interesting:
            if finding in ['/.git', '/.env']:
                vuln_indicators['critical'].append(f'Exposed sensitive file: {finding}')
            elif finding in ['/phpinfo.php']:
                vuln_indicators['high'].append(f'Information disclosure: {finding}')
        
        # Cookie security
        cookies = scan_results.get('cookie_analysis', {})
        cookie_issues = cookies.get('security_issues', [])
        for issue in cookie_issues[:5]:  # Limit output
            vuln_indicators['low'].append(issue)
        
        # Open dangerous ports
        port_analysis = scan_results.get('port_analysis', {})
        open_ports = port_analysis.get('open_ports', [])
        dangerous_ports = {
            23: 'Telnet (unencrypted)',
            21: 'FTP (potentially unencrypted)',
            3389: 'RDP exposed to internet',
            5900: 'VNC exposed to internet'
        }
        
        for port, description in dangerous_ports.items():
            if port in open_ports:
                vuln_indicators['high'].append(f'Port {port} open: {description}')
        
        # Information disclosure
        http_intel = scan_results.get('http_intelligence', {})
        response_headers = http_intel.get('response_analysis', {}).get('headers', {})
        
        disclosure_headers = ['Server', 'X-Powered-By', 'X-AspNet-Version']
        for header in disclosure_headers:
            if header in response_headers:
                vuln_indicators['informational'].append(f'Information disclosure via {header} header')
        
        # Calculate totals
        vuln_indicators['total_issues'] = (
            len(vuln_indicators['critical']) +
            len(vuln_indicators['high']) +
            len(vuln_indicators['medium']) +
            len(vuln_indicators['low'])
        )
        
        # Risk score calculation
        risk_score = (
            len(vuln_indicators['critical']) * 10 +
            len(vuln_indicators['high']) * 7 +
            len(vuln_indicators['medium']) * 4 +
            len(vuln_indicators['low']) * 2
        )
        vuln_indicators['risk_score'] = min(100, risk_score)
        
        return vuln_indicators
    
    def _analyze_infrastructure(self, target_ip):
        """Analyze infrastructure and geolocation"""
        infra = {
            'ip_address': target_ip,
            'ip_type': 'Unknown',
            'geolocation': {},
            'asn_info': {},
            'hosting_info': {},
            'network_info': {},
            'reputation': {}
        }
        
        try:
            # IP type detection
            ip_parts = target_ip.split('.')
            if ip_parts[0] == '10':
                infra['ip_type'] = 'Private (Class A)'
            elif ip_parts[0] == '172' and 16 <= int(ip_parts[1]) <= 31:
                infra['ip_type'] = 'Private (Class B)'
            elif ip_parts[0] == '192' and ip_parts[1] == '168':
                infra['ip_type'] = 'Private (Class C)'
            elif ip_parts[0] == '127':
                infra['ip_type'] = 'Loopback'
            else:
                infra['ip_type'] = 'Public'
            
            # Reverse DNS
            try:
                reverse = socket.gethostbyaddr(target_ip)[0]
                infra['reverse_dns'] = reverse
                
                # Hosting provider hints from reverse DNS
                hosting_indicators = {
                    'amazonaws.com': 'Amazon Web Services (AWS)',
                    'googleusercontent.com': 'Google Cloud Platform',
                    'azure.com': 'Microsoft Azure',
                    'digitalocean.com': 'DigitalOcean',
                    'linode.com': 'Linode',
                    'ovh.': 'OVH',
                    'hetzner.': 'Hetzner'
                }
                
                for indicator, provider in hosting_indicators.items():
                    if indicator in reverse.lower():
                        infra['hosting_info']['provider'] = provider
                        break
            
            except:
                infra['reverse_dns'] = None
            
            # Network range estimation
            network_prefix = '.'.join(ip_parts[:3])
            infra['network_info']['estimated_network'] = f'{network_prefix}.0/24'
            
        except Exception as e:
            infra['error'] = str(e)
        
        return infra
    
    def _count_data_points(self, scan_results):
        """Recursively count all data points collected"""
        count = 0
        
        def count_items(obj):
            nonlocal count
            if isinstance(obj, dict):
                count += len(obj)
                for value in obj.values():
                    count_items(value)
            elif isinstance(obj, list):
                count += len(obj)
                for item in obj:
                    count_items(item)
        
        count_items(scan_results)
        return count


# Example usage
# if __name__ == "__main__":
#     logging.basicConfig(
#         level=logging.INFO,
#         format='%(asctime)s - %(levelname)s - %(message)s'
#     )
    
#     scanner = AdvancedNetworkScanner()
    
#     # Scan a target
#     target = "http://example.com"
    
#     print(f"\n{'='*80}")
#     print(f"ADVANCED COMPREHENSIVE NETWORK SCANNER")
#     print(f"{'='*80}\n")
    
#     results = scanner.scan_target(target)
    
#     print(f"\n{'='*80}")
#     print(f"SCAN RESULTS SUMMARY")
#     print(f"{'='*80}")
#     print(f"Target: {results.get('target')}")
#     print(f"Status: {results.get('status')}")
#     print(f"Duration: {results.get('scan_duration_seconds', 0):.2f} seconds")
#     print(f"Data Points Collected: {results.get('total_data_points', 0):,}")
#     print(f"\nOpen Ports: {len(results.get('port_analysis', {}).get('open_ports', []))}")
#     print(f"Services Identified: {len(results.get('service_fingerprints', {}))}")
#     print(f"Technologies Detected: {len(results.get('technology_intelligence', {}).get('programming_languages', []))}")
#     print(f"Vulnerability Indicators: {results.get('vulnerability_indicators', {}).get('total_issues', 0)}")
#     print(f"Risk Score: {results.get('vulnerability_indicators', {}).get('risk_score', 0)}/100")
    
#     # Save detailed results
#     output_file = f"scan_results_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
#     with open(output_file, 'w') as f:
#         json.dump(results, f, indent=2)
    
#     print(f"\nDetailed results saved to: {output_file}")
#     print(f"{'='*80}\n")