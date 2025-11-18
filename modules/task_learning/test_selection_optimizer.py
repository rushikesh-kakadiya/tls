"""
Dynamic Test Integration Framework
ALWAYS executes OWASP ZAP scan regardless of risk score

Key Changes:
1. Removed risk-based conditional logic
2. Force comprehensive scan for ALL risk levels (0.0 to 1.0)
3. All test types and scanners always enabled
4. No test skipping based on risk thresholds
"""

import logging
import requests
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
    OWASP ZAP Integration - ALWAYS RUNS COMPREHENSIVE SCAN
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
                version_data = response.json()
                version = version_data.get('version', 'unknown')
                logger.info(f" OWASP ZAP is available (version: {version})")
        except Exception as e:
            logger.debug(f"OWASP ZAP not available: {e}")
    
    def is_available(self) -> bool:
        return self.available
    
    def run_tests(self, target: str, config: Dict[str, Any]) -> Dict[str, Any]:
        """
        FORCE RUN: Always execute comprehensive ZAP scan
        Ignores risk score - ALL tests run every time
        """
        try:
            results = {
                'provider': 'OWASP_ZAP',
                'target': target,
                'timestamp': datetime.now().isoformat(),
                'scan_mode': 'FORCED_COMPREHENSIVE',
                'findings': []
            }
            
            logger.info("="*80)
            logger.info("FORCED COMPREHENSIVE OWASP ZAP SCAN")
            logger.info(f"Target: {target}")
            logger.info(f"Mode: ALL TESTS ENABLED (risk score ignored)")
            logger.info("="*80)
            
            # Validate ZAP connection
            try:
                version_resp = requests.get(f'{self.zap_url}/JSON/core/view/version/', timeout=5)
                if version_resp.status_code != 200:
                    raise Exception(f"ZAP not responding correctly (status: {version_resp.status_code})")
                logger.info(f"      ZAP version: {version_resp.json().get('version', 'unknown')}")
            except requests.exceptions.RequestException as e:
                raise Exception(f"Cannot connect to ZAP at {self.zap_url}: {e}")
            
            # STEP 1: Enable ALL scanners (no exceptions)
            logger.info("[1/5] Enabling ALL ZAP scanners...")
            try:
                enable_params = {'ids': 'all'}
                if self.api_key:
                    enable_params['apikey'] = self.api_key
                    
                enable_resp = requests.get(
                    f'{self.zap_url}/JSON/ascan/action/enableAllScanners/', 
                    params=enable_params, 
                    timeout=10
                )
                
                if enable_resp.status_code == 200:
                    logger.info("       All scanners enabled")
                else:
                    logger.warning(f"      ! Scanner enable returned status {enable_resp.status_code}")
                    
            except Exception as e:
                logger.warning(f"      ! Scanner enable warning: {e}")
            
            # STEP 2: Set maximum attack strength
            logger.info("[2/5] Setting attack strength to MAXIMUM...")
            try:
                strength_params = {'id': 'all', 'attackStrength': 'INSANE'}
                if self.api_key:
                    strength_params['apikey'] = self.api_key
                    
                strength_resp = requests.get(
                    f'{self.zap_url}/JSON/ascan/action/setScannerAttackStrength/',
                    params=strength_params,
                    timeout=10
                )
                
                if strength_resp.status_code == 200:
                    logger.info("       Attack strength set to INSANE")
                else:
                    logger.warning(f"      ! Attack strength returned status {strength_resp.status_code}")
                    
            except Exception as e:
                logger.warning(f"      ! Attack strength warning: {e}")
            
            # STEP 3: Spider scan (discovery)
            logger.info(f"[3/5] Starting spider scan on {target}...")
            spider_params = {'url': target}
            if self.api_key:
                spider_params['apikey'] = self.api_key
                
            spider_resp = requests.get(
                f'{self.zap_url}/JSON/spider/action/scan/', 
                params=spider_params, 
                timeout=30
            )
            
            # Validate spider response
            spider_data = spider_resp.json()
            logger.debug(f"Spider scan response: {spider_data}")
            
            if spider_resp.status_code != 200:
                raise Exception(f"Spider scan failed with status {spider_resp.status_code}: {spider_data}")
            
            if 'scan' in spider_data:
                scan_id = spider_data['scan']
            elif 'scanId' in spider_data:
                scan_id = spider_data['scanId']
            else:
                raise Exception(f"Unexpected spider response format: {spider_data}")
            
            logger.info(f"      Spider scan ID: {scan_id}")
            
            # Wait for spider completion
            while True:
                status_params = {'scanId': scan_id}
                if self.api_key:
                    status_params['apikey'] = self.api_key
                    
                status_resp = requests.get(
                    f'{self.zap_url}/JSON/spider/view/status/',
                    params=status_params,
                    timeout=10
                )
                status = int(status_resp.json()['status'])
                
                if status % 20 == 0 or status >= 100:
                    logger.info(f"      Spider progress: {status}%")
                
                if status >= 100:
                    break
                time.sleep(2)
            
            logger.info("       Spider scan completed")
            
            # STEP 4: Active scan (ALL vulnerability tests)
            logger.info(f"[4/5] Starting COMPREHENSIVE active scan...")
            scan_params = {'url': target, 'recurse': 'true', 'inScopeOnly': 'false'}
            if self.api_key:
                scan_params['apikey'] = self.api_key
                
            ascan_resp = requests.get(
                f'{self.zap_url}/JSON/ascan/action/scan/',
                params=scan_params,
                timeout=30
            )
            
            # Parse response - handle both 'scan' and 'scanId' keys
            ascan_data = ascan_resp.json()
            logger.debug(f"Active scan response: {ascan_data}")
            
            if 'scan' in ascan_data:
                ascan_id = ascan_data['scan']
            elif 'scanId' in ascan_data:
                ascan_id = ascan_data['scanId']
            else:
                raise Exception(f"Unexpected ZAP response format: {ascan_data}")
            
            logger.info(f"      Active scan ID: {ascan_id}")
            
            # Wait for active scan with progress tracking
            timeout = config.get('max_duration', 20) * 60  # Default 20 minutes
            start_time = time.time()
            last_logged_progress = 0
            
            logger.info(f"      Maximum duration: {timeout//60} minutes")
            
            while time.time() - start_time < timeout:
                try:
                    status_params = {'scanId': ascan_id}
                    if self.api_key:
                        status_params['apikey'] = self.api_key
                        
                    status_resp = requests.get(
                        f'{self.zap_url}/JSON/ascan/view/status/',
                        params=status_params,
                        timeout=10
                    )
                    
                    if status_resp.status_code != 200:
                        logger.warning(f"      ! Status check failed: {status_resp.status_code}")
                        time.sleep(5)
                        continue
                    
                    status_data = status_resp.json()
                    status = int(status_data.get('status', 0))
                    
                    # Log every 10% progress
                    if status // 10 > last_logged_progress // 10:
                        logger.info(f"      Active scan progress: {status}%")
                        last_logged_progress = status
                    
                    if status >= 100:
                        break
                        
                except Exception as e:
                    logger.warning(f"      ! Status check error: {e}")
                    
                time.sleep(5)
            
            if status < 100:
                logger.warning(f"      ! Scan timeout reached at {status}%")
            else:
                logger.info("       Active scan completed")
            
            # STEP 5: Retrieve ALL findings
            logger.info("[5/5] Retrieving all findings...")
            try:
                alerts_params = {'baseurl': target}
                if self.api_key:
                    alerts_params['apikey'] = self.api_key
                    
                alerts_resp = requests.get(
                    f'{self.zap_url}/JSON/core/view/alerts/',
                    params=alerts_params,
                    timeout=30
                )
                
                if alerts_resp.status_code != 200:
                    logger.error(f"Failed to retrieve alerts: status {alerts_resp.status_code}")
                    alerts = []
                else:
                    alerts_data = alerts_resp.json()
                    alerts = alerts_data.get('alerts', [])
                    
            except Exception as e:
                logger.error(f"Error retrieving alerts: {e}")
                alerts = []
            
            # Process all findings
            severity_counts = {'Critical': 0, 'High': 0, 'Medium': 0, 'Low': 0, 'Info': 0}
            
            for alert in alerts:
                try:
                    severity = self._map_zap_severity(alert.get('risk', 'Low'))
                    severity_counts[severity] += 1
                    
                    finding = {
                        'test': 'zap_comprehensive_scan',
                        'vulnerability_type': alert.get('alert', 'Unknown'),
                        'severity': severity,
                        'confidence': self._map_zap_confidence(alert.get('confidence', 'Low')),
                        'description': alert.get('description', ''),
                        'url': alert.get('url', ''),
                        'solution': alert.get('solution', ''),
                        'reference': alert.get('reference', ''),
                        'cwe_id': f"CWE-{alert.get('cweid', '0')}" if alert.get('cweid') else None,
                        'plugin_id': alert.get('pluginId', ''),
                        'method': alert.get('method', 'GET'),
                        'evidence': alert.get('evidence', ''),
                        'attack': alert.get('attack', ''),
                        'param': alert.get('param', '')
                    }
                    results['findings'].append(finding)
                    
                except Exception as e:
                    logger.warning(f"Error processing alert: {e}")
            
            # Summary
            logger.info("="*80)
            logger.info("SCAN COMPLETED")
            logger.info(f"Total findings: {len(alerts)}")
            for sev, count in severity_counts.items():
                if count > 0:
                    logger.info(f"  {sev}: {count}")
            logger.info("="*80)
            
            results['severity_summary'] = severity_counts
            return results
            
        except Exception as e:
            logger.error(f"ZAP scan failed: {str(e)}", exc_info=True)
            return {
                'provider': 'OWASP_ZAP',
                'error': str(e),
                'findings': []
            }
    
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
            'High': 0.9,
            'Confirmed': 1.0
        }
        return mapping.get(zap_conf, 0.5)
    
    def get_test_types(self) -> List[str]:
        return [
            'sql_injection', 'xss', 'csrf', 'path_traversal',
            'security_misconfiguration', 'command_injection',
            'xxe', 'ssrf', 'authentication_bypass', 'session_management'
        ]
    
    def get_resource_cost(self) -> int:
        return 5  # Maximum resource cost (comprehensive scan)


class DynamicTestOrchestrator:
    """
    Orchestrates FORCED comprehensive OWASP ZAP scans
    
    CRITICAL: Risk score is IGNORED - all scans are comprehensive
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.providers: List[TestProvider] = []
        self._initialize_providers()
    
    def _initialize_providers(self):
        """Initialize ZAP provider"""
        logger.info("Initializing OWASP ZAP provider...")
        
        zap_provider = OWASPZAPProvider(
            zap_url=self.config.get('zap_url', 'http://localhost:8080'),
            api_key=self.config.get('zap_api_key')
        )
        
        if zap_provider.is_available():
            self.providers.append(zap_provider)
            logger.info(f" ZAP provider registered and ready")
        else:
            logger.error(" ZAP provider unavailable!")
            logger.info("\nTo start ZAP:")
            logger.info("docker run -p 8080:8080 owasp/zap2docker-stable zap.sh -daemon -host 0.0.0.0 -port 8080 -config api.disablekey=true")
    
    def execute_tests(self, target: str, risk_score: float = None, 
                     drift_score: float = None, config: Dict[str, Any] = None) -> Dict[str, Any]:
        """
        ALWAYS execute comprehensive ZAP scan
        
        Args:
            target: Target URL to scan
            risk_score: IGNORED - provided for compatibility only
            drift_score: IGNORED - provided for compatibility only
            config: Optional scan configuration
            
        Returns:
            Complete scan results with all findings
        """
        config = config or {}
        
        logger.info("="*80)
        logger.info("EXECUTING FORCED COMPREHENSIVE SCAN")
        logger.info(f"Target: {target}")
        
        # Log risk scores but IGNORE them
        if risk_score is not None:
            logger.info(f"Risk score (ignored): {risk_score:.3f}")
        if drift_score is not None:
            logger.info(f"Drift score (ignored): {drift_score:.3f}")
            
        logger.info("Scan policy: COMPREHENSIVE (ALL TESTS)")
        logger.info("="*80)
        
        all_results = {
            'target': target,
            'timestamp': datetime.now().isoformat(),
            'risk_score': risk_score,
            'drift_score': drift_score,
            'scan_policy': 'FORCED_COMPREHENSIVE',
            'risk_ignored': True,
            'providers_used': [],
            'findings': [],
            'execution_summary': {}
        }
        
        # Verify ZAP is available
        if not self.providers:
            error_msg = "CRITICAL: No ZAP provider available. Cannot execute scan."
            logger.error(error_msg)
            all_results['execution_summary']['error'] = error_msg
            return all_results
        
        # Force comprehensive scan configuration
        scan_config = {
            'max_duration': config.get('max_duration', 20),  # 20 minutes default
            'scan_policy': 'comprehensive',
            'attack_strength': 'INSANE',
            'all_tests_enabled': True
        }
        
        # Execute ZAP scan
        provider = self.providers[0]
        provider_name = "OWASP_ZAP"
        
        try:
            results = provider.run_tests(target, scan_config)
            
            all_results['providers_used'].append(provider_name)
            all_results['findings'].extend(results.get('findings', []))
            all_results['severity_summary'] = results.get('severity_summary', {})
            all_results['execution_summary'][provider_name] = {
                'findings_count': len(results.get('findings', [])),
                'status': 'completed' if 'error' not in results else 'failed',
                'error': results.get('error'),
                'scan_mode': results.get('scan_mode', 'FORCED_COMPREHENSIVE')
            }
            
            logger.info(f"\n Scan execution completed")
            logger.info(f"  Total findings: {len(all_results['findings'])}")
            
        except Exception as e:
            logger.error(f"Scan execution failed: {str(e)}", exc_info=True)
            all_results['execution_summary'][provider_name] = {
                'findings_count': 0,
                'status': 'error',
                'error': str(e)
            }
        
        return all_results
    
    def get_available_tests(self) -> Dict[str, Any]:
        """
        Get all available tests from ZAP provider
        
        Returns test catalog for compatibility with system orchestrator
        """
        test_catalog = {}
        
        for provider in self.providers:
            provider_name = provider.__class__.__name__.replace('Provider', '')
            test_catalog[provider_name] = {
                'test_types': provider.get_test_types(),
                'resource_cost': provider.get_resource_cost(),
                'available': provider.is_available(),
                'scan_mode': 'FORCED_COMPREHENSIVE'
            }
        
        if not test_catalog:
            test_catalog['OWASP_ZAP'] = {
                'test_types': [],
                'resource_cost': 5,
                'available': False,
                'scan_mode': 'FORCED_COMPREHENSIVE',
                'error': 'ZAP provider not initialized'
            }
        
        return test_catalog
    
    def get_provider_status(self) -> Dict[str, Any]:
        """Get ZAP provider status"""
        if not self.providers:
            return {
                'OWASP_ZAP': {
                    'available': False,
                    'error': 'Provider not initialized'
                }
            }
        
        provider = self.providers[0]
        return {
            'OWASP_ZAP': {
                'available': provider.is_available(),
                'test_types': provider.get_test_types(),
                'resource_cost': provider.get_resource_cost(),
                'scan_mode': 'FORCED_COMPREHENSIVE'
            }
        }