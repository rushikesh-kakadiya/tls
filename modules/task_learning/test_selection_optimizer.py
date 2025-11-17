# modules/task_learning/dynamic_test_integrator.py
"""
Dynamic Test Integration Framework
Integrates with FREE online security testing services

Supported Free Services:
1. OWASP ZAP (Local/Cloud)
2. Nikto (Command-line)
3. SSL Labs API (Free)
4. SecurityHeaders.com API (Free)
5. Mozilla Observatory API (Free)
6. Shodan API (Free tier)
7. URLScan.io API (Free)
8. VirusTotal API (Free tier)
"""

import logging
import requests
import subprocess
import json
import time
from datetime import datetime
from typing import Dict, List, Any, Optional
from abc import ABC, abstractmethod

logger = logging.getLogger(__name__)


class TestProvider(ABC):
    """Abstract base class for test providers"""
    
    @abstractmethod
    def is_available(self) -> bool:
        """Check if this provider is available"""
        pass
    
    @abstractmethod
    def run_tests(self, target: str, config: Dict[str, Any]) -> Dict[str, Any]:
        """Execute tests and return results"""
        pass
    
    @abstractmethod
    def get_test_types(self) -> List[str]:
        """Get list of test types this provider supports"""
        pass
    
    @abstractmethod
    def get_resource_cost(self) -> int:
        """Get relative resource cost (1-5)"""
        pass


class OWASPZAPProvider(TestProvider):
    """
    OWASP ZAP Integration
    Free, open-source web app scanner
    Can run locally or via Docker
    """
    
    def __init__(self, zap_url='http://localhost:8080', api_key=None):
        self.zap_url = zap_url
        self.api_key = api_key
        self.available = False
        self._check_availability()
    
    def _check_availability(self):
        try:
            response = requests.get(f'{self.zap_url}/JSON/core/view/version/', timeout=5)
            self.available = response.status_code == 200
            if self.available:
                logger.info(" OWASP ZAP is available")
        except:
            logger.debug("OWASP ZAP not available")
    
    def is_available(self) -> bool:
        return self.available
    
    def run_tests(self, target: str, config: Dict[str, Any]) -> Dict[str, Any]:
        """Run ZAP spider and active scan"""
        try:
            results = {
                'provider': 'OWASP_ZAP',
                'target': target,
                'timestamp': datetime.now().isoformat(),
                'findings': []
            }
            
            # Start spider
            logger.info(f"Starting ZAP spider scan on {target}")
            spider_params = {'url': target, 'apikey': self.api_key} if self.api_key else {'url': target}
            spider_resp = requests.get(f'{self.zap_url}/JSON/spider/action/scan/', params=spider_params)
            scan_id = spider_resp.json()['scan']
            
            # Wait for spider to complete
            while True:
                status_resp = requests.get(f'{self.zap_url}/JSON/spider/view/status/', 
                                          params={'scanId': scan_id, 'apikey': self.api_key} if self.api_key else {'scanId': scan_id})
                status = int(status_resp.json()['status'])
                if status >= 100:
                    break
                time.sleep(2)
            
            # Start active scan
            logger.info(f"Starting ZAP active scan on {target}")
            scan_params = {'url': target, 'apikey': self.api_key} if self.api_key else {'url': target}
            ascan_resp = requests.get(f'{self.zap_url}/JSON/ascan/action/scan/', params=scan_params)
            ascan_id = ascan_resp.json()['scan']
            
            # Wait for active scan (with timeout)
            timeout = config.get('max_duration', 10) * 60
            start_time = time.time()
            
            while time.time() - start_time < timeout:
                status_resp = requests.get(f'{self.zap_url}/JSON/ascan/view/status/', 
                                          params={'scanId': ascan_id, 'apikey': self.api_key} if self.api_key else {'scanId': ascan_id})
                status = int(status_resp.json()['status'])
                if status >= 100:
                    break
                time.sleep(5)
            
            # Get alerts/findings
            alerts_params = {'baseurl': target, 'apikey': self.api_key} if self.api_key else {'baseurl': target}
            alerts_resp = requests.get(f'{self.zap_url}/JSON/core/view/alerts/', params=alerts_params)
            alerts = alerts_resp.json()['alerts']
            
            # Process findings
            for alert in alerts:
                finding = {
                    'test': 'zap_active_scan',
                    'vulnerability_type': alert.get('alert', 'Unknown'),
                    'severity': self._map_zap_severity(alert.get('risk', 'Low')),
                    'confidence': self._map_zap_confidence(alert.get('confidence', 'Low')),
                    'description': alert.get('description', ''),
                    'url': alert.get('url', ''),
                    'solution': alert.get('solution', ''),
                    'reference': alert.get('reference', ''),
                    'cwe_id': f"CWE-{alert.get('cweid', '0')}" if alert.get('cweid') else None
                }
                results['findings'].append(finding)
            
            logger.info(f" ZAP scan completed: {len(alerts)} findings")
            return results
            
        except Exception as e:
            logger.error(f"ZAP scan failed: {str(e)}", exc_info=True)
            return {'provider': 'OWASP_ZAP', 'error': str(e), 'findings': []}
    
    def _map_zap_severity(self, zap_risk):
        mapping = {
            'Informational': 'Info',
            'Low': 'Low',
            'Medium': 'Medium',
            'High': 'High'
        }
        return mapping.get(zap_risk, 'Medium')
    
    def _map_zap_confidence(self, zap_conf):
        mapping = {
            'Low': 0.3,
            'Medium': 0.6,
            'High': 0.9
        }
        return mapping.get(zap_conf, 0.5)
    
    def get_test_types(self) -> List[str]:
        return ['sql_injection', 'xss', 'csrf', 'path_traversal', 
                'security_misconfiguration', 'command_injection']
    
    def get_resource_cost(self) -> int:
        return 4  # High resource cost


class NiktoProvider(TestProvider):
    """
    Nikto Web Scanner Integration
    Free, open-source web server scanner
    """
    
    def __init__(self):
        self.available = False
        self._check_availability()
    
    def _check_availability(self):
        try:
            result = subprocess.run(['nikto', '-Version'], 
                                   capture_output=True, text=True, timeout=5)
            self.available = result.returncode == 0
            if self.available:
                logger.info(" Nikto is available")
        except:
            logger.debug("Nikto not available (install with: apt-get install nikto)")
    
    def is_available(self) -> bool:
        return self.available
    
    def run_tests(self, target: str, config: Dict[str, Any]) -> Dict[str, Any]:
        """Run Nikto scan"""
        try:
            logger.info(f"Starting Nikto scan on {target}")
            
            # Run Nikto with JSON output
            cmd = ['nikto', '-h', target, '-Format', 'json', '-output', '/tmp/nikto_output.json']
            
            # Add timeout
            timeout = config.get('max_duration', 5) * 60
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            
            # Parse results
            with open('/tmp/nikto_output.json', 'r') as f:
                nikto_data = json.load(f)
            
            results = {
                'provider': 'NIKTO',
                'target': target,
                'timestamp': datetime.now().isoformat(),
                'findings': []
            }
            
            # Process vulnerabilities
            for vuln in nikto_data.get('vulnerabilities', []):
                finding = {
                    'test': 'nikto_scan',
                    'vulnerability_type': vuln.get('msg', 'Unknown'),
                    'severity': self._map_nikto_severity(vuln.get('OSVDB', {}).get('severity', 0)),
                    'confidence': 0.7,
                    'description': vuln.get('msg', ''),
                    'url': vuln.get('url', target),
                    'method': vuln.get('method', 'GET')
                }
                results['findings'].append(finding)
            
            logger.info(f" Nikto scan completed: {len(results['findings'])} findings")
            return results
            
        except Exception as e:
            logger.error(f"Nikto scan failed: {str(e)}", exc_info=True)
            return {'provider': 'NIKTO', 'error': str(e), 'findings': []}
    
    def _map_nikto_severity(self, osvdb_severity):
        if osvdb_severity >= 8:
            return 'Critical'
        elif osvdb_severity >= 6:
            return 'High'
        elif osvdb_severity >= 4:
            return 'Medium'
        else:
            return 'Low'
    
    def get_test_types(self) -> List[str]:
        return ['security_misconfiguration', 'outdated_software', 
                'default_credentials', 'information_disclosure']
    
    def get_resource_cost(self) -> int:
        return 2  # Medium resource cost


class SSLLabsProvider(TestProvider):
    """
    SSL Labs API Integration
    Free SSL/TLS configuration testing
    Rate limit: 1 assessment every 2 minutes
    """
    
    def __init__(self):
        self.api_url = 'https://api.ssllabs.com/api/v3'
        self.available = True
    
    def is_available(self) -> bool:
        return self.available
    
    def run_tests(self, target: str, config: Dict[str, Any]) -> Dict[str, Any]:
        """Run SSL Labs analysis"""
        try:
            # Extract hostname
            from urllib.parse import urlparse
            hostname = urlparse(target if '://' in target else f'https://{target}').hostname
            
            logger.info(f"Starting SSL Labs analysis on {hostname}")
            
            # Start analysis
            params = {
                'host': hostname,
                'publish': 'off',
                'fromCache': 'on',
                'all': 'done'
            }
            
            response = requests.get(f'{self.api_url}/analyze', params=params)
            data = response.json()
            
            # Wait for completion (with timeout)
            timeout = 300  # 5 minutes max
            start_time = time.time()
            
            while data['status'] not in ['READY', 'ERROR'] and time.time() - start_time < timeout:
                time.sleep(10)
                response = requests.get(f'{self.api_url}/analyze', params=params)
                data = response.json()
            
            results = {
                'provider': 'SSL_LABS',
                'target': hostname,
                'timestamp': datetime.now().isoformat(),
                'findings': []
            }
            
            # Process results
            if data['status'] == 'READY':
                for endpoint in data.get('endpoints', []):
                    grade = endpoint.get('grade', 'T')
                    
                    # Convert grade to finding
                    if grade in ['F', 'T', 'M']:
                        severity = 'Critical'
                    elif grade in ['C', 'D']:
                        severity = 'High'
                    elif grade == 'B':
                        severity = 'Medium'
                    else:
                        severity = 'Low'
                    
                    if grade not in ['A+', 'A', 'A-']:
                        finding = {
                            'test': 'ssl_labs_scan',
                            'vulnerability_type': 'SSL/TLS Configuration Issue',
                            'severity': severity,
                            'confidence': 0.95,
                            'description': f'SSL Labs grade: {grade}',
                            'details': endpoint.get('details', {}),
                            'grade': grade
                        }
                        results['findings'].append(finding)
            
            logger.info(f" SSL Labs scan completed: {len(results['findings'])} findings")
            return results
            
        except Exception as e:
            logger.error(f"SSL Labs scan failed: {str(e)}", exc_info=True)
            return {'provider': 'SSL_LABS', 'error': str(e), 'findings': []}
    
    def get_test_types(self) -> List[str]:
        return ['ssl_tls_configuration', 'weak_encryption', 'certificate_validation']
    
    def get_resource_cost(self) -> int:
        return 1  # Low resource cost (API-based)


class SecurityHeadersProvider(TestProvider):
    """
    SecurityHeaders.com API Integration
    Free security headers analysis
    """
    
    def __init__(self):
        self.api_url = 'https://securityheaders.com'
        self.available = True
    
    def is_available(self) -> bool:
        return self.available
    
    def run_tests(self, target: str, config: Dict[str, Any]) -> Dict[str, Any]:
        """Analyze security headers"""
        try:
            logger.info(f"Analyzing security headers for {target}")
            
            # Make request with specific headers
            headers = {
                'User-Agent': 'Mozilla/5.0 (Security Scanner)',
                'Accept': 'application/json'
            }
            
            response = requests.get(f'{self.api_url}/?q={target}&followRedirects=on', 
                                   headers=headers, timeout=30)
            
            results = {
                'provider': 'SECURITY_HEADERS',
                'target': target,
                'timestamp': datetime.now().isoformat(),
                'findings': []
            }
            
            # Parse response (SecurityHeaders returns HTML, so we'll make direct requests)
            # Alternative: Direct header check
            direct_response = requests.get(target, timeout=10, verify=False)
            headers_present = direct_response.headers
            
            # Check for missing security headers
            security_headers = {
                'Strict-Transport-Security': 'High',
                'Content-Security-Policy': 'High',
                'X-Frame-Options': 'Medium',
                'X-Content-Type-Options': 'Medium',
                'X-XSS-Protection': 'Low',
                'Referrer-Policy': 'Low',
                'Permissions-Policy': 'Medium'
            }
            
            for header, severity in security_headers.items():
                if header not in headers_present:
                    finding = {
                        'test': 'security_headers_check',
                        'vulnerability_type': f'Missing Security Header: {header}',
                        'severity': severity,
                        'confidence': 1.0,
                        'description': f'The {header} header is not set',
                        'recommendation': f'Add {header} header to improve security'
                    }
                    results['findings'].append(finding)
            
            logger.info(f" Security headers check completed: {len(results['findings'])} issues")
            return results
            
        except Exception as e:
            logger.error(f"Security headers check failed: {str(e)}", exc_info=True)
            return {'provider': 'SECURITY_HEADERS', 'error': str(e), 'findings': []}
    
    def get_test_types(self) -> List[str]:
        return ['security_headers', 'security_misconfiguration']
    
    def get_resource_cost(self) -> int:
        return 1  # Very low resource cost


class MozillaObservatoryProvider(TestProvider):
    """
    Mozilla Observatory API Integration
    Free security analysis tool
    """
    
    def __init__(self):
        self.api_url = 'https://http-observatory.security.mozilla.org/api/v1'
        self.available = True
    
    def is_available(self) -> bool:
        return self.available
    
    def run_tests(self, target: str, config: Dict[str, Any]) -> Dict[str, Any]:
        """Run Mozilla Observatory scan"""
        try:
            from urllib.parse import urlparse
            hostname = urlparse(target if '://' in target else f'https://{target}').hostname
            
            logger.info(f"Starting Mozilla Observatory scan on {hostname}")
            
            # Start scan with better error handling
            try:
                response = requests.post(
                    f'{self.api_url}/analyze',
                    params={'host': hostname, 'rescan': 'false'},
                    timeout=30,
                    headers={'User-Agent': 'SecurityScanner/1.0'}
                )
                
                # Check if response is JSON before parsing
                if response.status_code != 200:
                    logger.warning(f"Observatory returned status {response.status_code}: {response.text[:200]}")
                    return {
                        'provider': 'MOZILLA_OBSERVATORY',
                        'error': f'API returned status {response.status_code}',
                        'findings': []
                    }
                
                # Verify content type
                content_type = response.headers.get('content-type', '')
                if 'application/json' not in content_type:
                    logger.warning(f"Observatory returned non-JSON content: {content_type}")
                    return {
                        'provider': 'MOZILLA_OBSERVATORY',
                        'error': f'API returned non-JSON response: {content_type}',
                        'findings': []
                    }
                
                scan_data = response.json()
                
            except requests.exceptions.JSONDecodeError as e:
                logger.error(f"Failed to parse Observatory JSON response: {str(e)}")
                logger.debug(f"Response content: {response.text[:500]}")
                return {
                    'provider': 'MOZILLA_OBSERVATORY',
                    'error': 'API returned invalid JSON - service may be unavailable',
                    'findings': []
                }
            except requests.exceptions.RequestException as e:
                logger.error(f"Observatory API request failed: {str(e)}")
                return {
                    'provider': 'MOZILLA_OBSERVATORY',
                    'error': f'API request failed: {str(e)}',
                    'findings': []
                }
            
            # Check for errors in the scan response
            if 'error' in scan_data:
                logger.warning(f"Observatory scan error: {scan_data['error']}")
                return {
                    'provider': 'MOZILLA_OBSERVATORY',
                    'error': scan_data['error'],
                    'findings': []
                }
            
            scan_id = scan_data.get('scan_id')
            if not scan_id:
                logger.warning("No scan_id returned from Observatory")
                return {
                    'provider': 'MOZILLA_OBSERVATORY',
                    'error': 'No scan_id returned',
                    'findings': []
                }
            
            # Wait for results with exponential backoff
            max_attempts = 30
            backoff_time = 2
            
            for attempt in range(max_attempts):
                try:
                    response = requests.get(
                        f'{self.api_url}/analyze',
                        params={'host': hostname},
                        timeout=30,
                        headers={'User-Agent': 'SecurityScanner/1.0'}
                    )
                    
                    if response.status_code != 200:
                        logger.warning(f"Observatory status check failed: {response.status_code}")
                        time.sleep(backoff_time)
                        backoff_time = min(backoff_time * 1.5, 10)
                        continue
                    
                    data = response.json()
                    state = data.get('state', 'UNKNOWN')
                    
                    if state == 'FINISHED':
                        break
                    elif state == 'FAILED':
                        logger.error(f"Observatory scan failed: {data.get('error', 'Unknown error')}")
                        return {
                            'provider': 'MOZILLA_OBSERVATORY',
                            'error': f"Scan failed: {data.get('error', 'Unknown error')}",
                            'findings': []
                        }
                    
                    logger.debug(f"Observatory scan state: {state} (attempt {attempt + 1}/{max_attempts})")
                    time.sleep(backoff_time)
                    
                except Exception as e:
                    logger.warning(f"Error checking Observatory status: {str(e)}")
                    time.sleep(backoff_time)
                    backoff_time = min(backoff_time * 1.5, 10)
            
            else:
                # Timeout reached
                logger.warning("Observatory scan timeout")
                return {
                    'provider': 'MOZILLA_OBSERVATORY',
                    'error': 'Scan timeout - results may be incomplete',
                    'findings': []
                }
            
            results = {
                'provider': 'MOZILLA_OBSERVATORY',
                'target': hostname,
                'timestamp': datetime.now().isoformat(),
                'findings': [],
                'score': data.get('score', 0),
                'grade': data.get('grade', 'F')
            }
            
            # Get detailed tests
            try:
                tests_response = requests.get(
                    f'{self.api_url}/getScanResults',
                    params={'scan': scan_id},
                    timeout=30,
                    headers={'User-Agent': 'SecurityScanner/1.0'}
                )
                
                if tests_response.status_code == 200:
                    tests = tests_response.json()
                    
                    # Process test results
                    for test_name, test_result in tests.items():
                        if isinstance(test_result, dict) and test_result.get('pass') == False:
                            finding = {
                                'test': 'mozilla_observatory',
                                'vulnerability_type': test_result.get('name', test_name),
                                'severity': self._map_observatory_severity(test_result.get('score_modifier', 0)),
                                'confidence': 0.9,
                                'description': test_result.get('score_description', ''),
                                'recommendation': test_result.get('expectation', '')
                            }
                            results['findings'].append(finding)
                else:
                    logger.warning(f"Failed to get detailed test results: {tests_response.status_code}")
                    
            except Exception as e:
                logger.warning(f"Failed to retrieve detailed test results: {str(e)}")
                # Continue with basic results
            
            logger.info(f" Mozilla Observatory scan completed: Grade {results['grade']}, {len(results['findings'])} findings")
            return results
            
        except Exception as e:
            logger.error(f"Mozilla Observatory scan failed: {str(e)}", exc_info=True)
            return {
                'provider': 'MOZILLA_OBSERVATORY',
                'error': str(e),
                'findings': []
            }
    
    def _map_observatory_severity(self, score_modifier):
        if score_modifier <= -20:
            return 'Critical'
        elif score_modifier <= -10:
            return 'High'
        elif score_modifier <= -5:
            return 'Medium'
        else:
            return 'Low'
    
    def get_test_types(self) -> List[str]:
        return ['security_headers', 'content_security_policy', 'cookies', 
                'cross_origin', 'security_misconfiguration']
    
    def get_resource_cost(self) -> int:
        return 1  # Low resource cost


class DynamicTestOrchestrator:
    """
    Orchestrates dynamic test execution across multiple FREE providers
    
    No hardcoded tests - all tests come from online services
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.providers: List[TestProvider] = []
        self._initialize_providers()
    
    def _initialize_providers(self):
        """Initialize all available providers"""
        logger.info("Initializing test providers...")
        
        # Initialize providers
        potential_providers = [
            OWASPZAPProvider(
                zap_url=self.config.get('zap_url', 'http://localhost:8080'),
                api_key=self.config.get('zap_api_key')
            ),
            NiktoProvider(),
            SSLLabsProvider(),
            SecurityHeadersProvider(),
            MozillaObservatoryProvider()
        ]
        
        # Only add available providers
        for provider in potential_providers:
            if provider.is_available():
                self.providers.append(provider)
                logger.info(f" Registered: {provider.__class__.__name__}")
            else:
                logger.debug(f"✗ Unavailable: {provider.__class__.__name__}")
        
        logger.info(f" {len(self.providers)} test providers available")
    
    def get_available_tests(self) -> Dict[str, Any]:
        """Get all available tests from all providers"""
        test_catalog = {}
        
        for provider in self.providers:
            provider_name = provider.__class__.__name__.replace('Provider', '')
            test_catalog[provider_name] = {
                'test_types': provider.get_test_types(),
                'resource_cost': provider.get_resource_cost(),
                'available': provider.is_available()
            }
        
        return test_catalog
    
    def execute_tests(self, target: str, risk_score: float, 
                     drift_score: float, config: Dict[str, Any]) -> Dict[str, Any]:
        """
        Execute tests dynamically based on available providers
        
        Selection strategy:
        - High risk: Run all available providers
        - Medium risk: Run fast providers + 1-2 comprehensive
        - Low risk: Run only fast providers
        """
        logger.info(f"Executing dynamic tests for {target}")
        logger.info(f"  Risk: {risk_score:.3f}, Drift: {drift_score:.3f}")
        
        all_results = {
            'target': target,
            'timestamp': datetime.now().isoformat(),
            'risk_score': risk_score,
            'drift_score': drift_score,
            'providers_used': [],
            'findings': [],
            'execution_summary': {}
        }
        
        # Select providers based on risk
        selected_providers = self._select_providers(risk_score, drift_score)
        
        # Execute tests
        for provider in selected_providers:
            provider_name = provider.__class__.__name__.replace('Provider', '')
            logger.info(f"Running {provider_name}...")
            
            try:
                results = provider.run_tests(target, config)
                
                all_results['providers_used'].append(provider_name)
                all_results['findings'].extend(results.get('findings', []))
                all_results['execution_summary'][provider_name] = {
                    'findings_count': len(results.get('findings', [])),
                    'status': 'completed' if 'error' not in results else 'failed',
                    'error': results.get('error')
                }
                
            except Exception as e:
                logger.error(f"{provider_name} failed: {str(e)}", exc_info=True)
                all_results['execution_summary'][provider_name] = {
                    'findings_count': 0,
                    'status': 'error',
                    'error': str(e)
                }
        
        # Deduplicate findings
        all_results['findings'] = self._deduplicate_findings(all_results['findings'])
        
        logger.info(f" Dynamic testing completed:")
        logger.info(f"  Providers used: {len(all_results['providers_used'])}")
        logger.info(f"  Total findings: {len(all_results['findings'])}")
        
        return all_results
    
    def _select_providers(self, risk_score: float, drift_score: float) -> List[TestProvider]:
        """Select which providers to run based on risk/drift"""
        selected = []
        
        # Always run fast providers
        fast_providers = [p for p in self.providers if p.get_resource_cost() <= 2]
        selected.extend(fast_providers)
        
        # High risk: Add comprehensive providers
        if risk_score >= 0.7 or drift_score >= 0.5:
            comprehensive = [p for p in self.providers if p.get_resource_cost() >= 3]
            selected.extend(comprehensive)
        
        # Remove duplicates
        selected = list(set(selected))
        
        logger.debug(f"Selected {len(selected)} providers for execution")
        return selected
    
    def _deduplicate_findings(self, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Remove duplicate findings from different providers"""
        unique_findings = []
        seen_signatures = set()
        
        for finding in findings:
            # Create signature based on vulnerability type and target
            signature = (
                finding.get('vulnerability_type', '').lower(),
                finding.get('url', '').lower(),
                finding.get('severity', '').lower()
            )
            
            if signature not in seen_signatures:
                unique_findings.append(finding)
                seen_signatures.add(signature)
        
        logger.debug(f"Deduplicated: {len(findings)} to {len(unique_findings)} findings")
        return unique_findings
    
    def get_provider_status(self) -> Dict[str, Any]:
        """Get status of all providers"""
        status = {}
        
        for provider in self.providers:
            provider_name = provider.__class__.__name__.replace('Provider', '')
            status[provider_name] = {
                'available': provider.is_available(),
                'test_types': provider.get_test_types(),
                'resource_cost': provider.get_resource_cost()
            }
        
        return status


# Usage Example
# if __name__ == "__main__":
#     logging.basicConfig(level=logging.INFO)
    
#     # Initialize orchestrator
#     orchestrator = DynamicTestOrchestrator()
    
#     # Show available tests
#     print("\nAvailable Test Providers:")
#     print("="*80)
#     catalog = orchestrator.get_available_tests()
#     for provider, info in catalog.items():
#         print(f"\n{provider}:")
#         print(f"  Status: {' Available' if info['available'] else '✗ Unavailable'}")
#         print(f"  Tests: {', '.join(info['test_types'])}")
#         print(f"  Cost: {info['resource_cost']}/5")
    
#     # Execute tests
#     print("\n" + "="*80)
#     print("Executing tests...")
#     print("="*80)
    
#     results = orchestrator.execute_tests(
#         target='https://example.com',
#         risk_score=0.75,
#         drift_score=0.25,
#         config={'max_duration': 5}
#     )
    
#     print(f"\nResults:")
#     print(f"  Providers used: {', '.join(results['providers_used'])}")
#     print(f"  Total findings: {len(results['findings'])}")
#     print(f"\nFindings by severity:")
#     for severity in ['Critical', 'High', 'Medium', 'Low']:
#         count = sum(1 for f in results['findings'] if f.get('severity') == severity)
#         if count > 0:
#             print(f"  {severity}: {count}")