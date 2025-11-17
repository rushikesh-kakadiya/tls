# modules/data_collection/threat_intel_collector.py
import json
import logging
import requests
import time
import re
from datetime import datetime, timedelta
from collections import Counter
from config.database import get_db_manager
import os
import threading
import queue
from queue import Queue

logger = logging.getLogger(__name__)

class ThreatIntelCollector:
    """
    Enhanced Threat Intelligence Collector
    Combines multi-source real-time data with robust CVE-to-test mapping
    """
    
    def __init__(self):
        self.db = get_db_manager()
        
        # NVD Configuration
        self.nvd_api_url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
        self.nvd_api_key = None  # Optional: Set for higher rate limits
        
        # CISA Known Exploited Vulnerabilities (No API key needed)
        self.cisa_kev_url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
        
        # CVE Trends - Tracks social media trending CVEs (No API key needed)
        self.cvetrends_url = "https://cvetrends.com/api/cves/24hrs"
        
        # AlienVault OTX (Optional - requires free API key)
        self.otx_api_url = "https://otx.alienvault.com/api/v1"
        self.otx_api_key = None  # Set your OTX API key if available
        
        # Caching to reduce API calls
        self.cache = {}
        self.cache_duration = 3600  # 1 hour
        
        # Rate limiting
        self.last_nvd_call = 0
        self.nvd_rate_limit = 6.0  # 6 seconds between calls (safer than 0.6)
        self.max_retries = 3
        self.retry_delay = 10  # seconds
        self.enrichment_queue = Queue()
        self.enrichment_cache_file = 'cve_enrichment_cache.json'
        self.enriched_data = self._load_enrichment_cache()
        
        # Start background enrichment thread
        self.enrichment_thread = threading.Thread(
            target=self._background_enrichment_worker,
            daemon=True
        )
        self.enrichment_thread.start()

    def _load_enrichment_cache(self):
        """Load previously enriched CVE data from disk"""
        if os.path.exists(self.enrichment_cache_file):
            try:
                with open(self.enrichment_cache_file, 'r') as f:
                    return json.load(f)
            except:
                return {}
        return {}
    
    def _save_enrichment_cache(self):
        """Persist enriched data to disk"""
        try:
            with open(self.enrichment_cache_file, 'w') as f:
                json.dump(self.enriched_data, f, indent=2)
        except Exception as e:
            logger.warning(f"Failed to save enrichment cache: {e}")

    def shutdown(self):
        """Save enrichment data before exit"""
        logger.info("Saving enrichment cache before shutdown...")
        self._save_enrichment_cache()
        logger.info(f"Saved {len(self.enriched_data)} enriched CVE records")
    
    def fetch_recent_cves(self, hours=24):
        """
        Fetch CVEs published in last N hours from NVD
        Optimized to fetch only recent, relevant CVEs
        """
        try:
            logger.info(f"Fetching CVEs from last {hours} hours from NVD API")
            
            # Fetch from last 7 days (more relevant than 30 days)
            end_date = datetime.now()
            start_date = end_date - timedelta(days=7)
            
            pub_start = start_date.strftime('%Y-%m-%dT%H:%M:%S.000')
            pub_end = end_date.strftime('%Y-%m-%dT%H:%M:%S.000')
            
            params = {
                'pubStartDate': pub_start,
                'pubEndDate': pub_end,
                'resultsPerPage': 100
            }
            
            headers = {}
            if self.nvd_api_key:
                headers['apiKey'] = self.nvd_api_key
            
            # Rate limiting
            self._respect_rate_limit()
            
            try:
                response = requests.get(self.nvd_api_url, params=params, headers=headers, timeout=10)
                response.raise_for_status()
                data = response.json()
                
                cves = self._parse_nvd_response(data)
                
                logger.info(f"Successfully fetched {len(cves)} CVEs from NVD")
                return cves
                
            except requests.exceptions.RequestException as e:
                logger.warning(f"NVD API request failed: {str(e)}")
                return []
            
        except Exception as e:
            logger.error(f"Error fetching CVEs: {str(e)}")
            return []
    
    def fetch_trending_attacks(self):
        """
        Fetch real-time trending attacks from multiple authentic sources
        Returns prioritized list of currently exploited vulnerabilities
        """
        try:
            logger.info("Fetching real-time trending attacks from authentic APIs...")
            
            # Check cache first
            cache_key = 'trending_attacks'
            if self._is_cache_valid(cache_key):
                logger.info("Using cached trending attacks data")
                return self.cache[cache_key]['data']
            
            all_trending_attacks = []
            
            # SOURCE 1: CISA Known Exploited Vulnerabilities (HIGHEST PRIORITY)
            logger.info("  [1/3] Fetching CISA Known Exploited Vulnerabilities...")
            cisa_attacks = self._fetch_cisa_kev()
            all_trending_attacks.extend(cisa_attacks)
            logger.info(f"     Found {len(cisa_attacks)} actively exploited vulnerabilities")
            
            # SOURCE 2: CVE Trends (Social Media Trending)
            logger.info("  [2/3] Fetching CVE Trends (social media trending)...")
            cve_trends_attacks = self._fetch_cve_trends()
            all_trending_attacks.extend(cve_trends_attacks)
            logger.info(f"     Found {len(cve_trends_attacks)} trending CVEs")
            
            # SOURCE 3: NVD Recent Critical CVEs
            logger.info("  [3/3] Fetching recent critical CVEs from NVD...")
            nvd_attacks = self._fetch_nvd_recent_critical()
            all_trending_attacks.extend(nvd_attacks)
            logger.info(f"     Found {len(nvd_attacks)} recent critical CVEs")
            
            # SOURCE 4: AlienVault OTX (Optional)
            if self.otx_api_key:
                logger.info("  [4/4] Fetching AlienVault OTX threat pulses...")
                otx_attacks = self._fetch_otx_pulses()
                all_trending_attacks.extend(otx_attacks)
                logger.info(f"     Found {len(otx_attacks)} OTX threat indicators")
            
            # Aggregate and rank by frequency
            trending_attacks = self._aggregate_and_rank(all_trending_attacks)
            
            # Update cache
            self.cache[cache_key] = {
                'data': trending_attacks,
                'timestamp': time.time()
            }
            
            logger.info(f"\n Total: {len(trending_attacks)} trending attack patterns identified")
            return trending_attacks
            
        except Exception as e:
            logger.error(f"Error fetching trending attacks: {str(e)}")
            return self._get_fallback_attacks()
    
    def _fetch_cisa_kev(self):
        """
        Fetch CISA KEV with smart enrichment:
        - Returns immediately with cached or basic data
        - Queues missing CVEs for background enrichment
        """
        attacks = []
        try:
            response = requests.get(self.cisa_kev_url, timeout=10)
            response.raise_for_status()
            data = response.json()
            logger.info(f"Fetched {len(data.get('vulnerabilities', []))} entries from CISA KEV")
            
            vulnerabilities = data.get('vulnerabilities', [])
            ninety_days_ago = datetime.now() - timedelta(days=90)
            
            needs_enrichment = []
            
            for vuln in vulnerabilities:
                try:
                    date_added = datetime.strptime(vuln.get('dateAdded', '2000-01-01'), '%Y-%m-%d')
                    
                    if date_added > ninety_days_ago:
                        cve_id = vuln.get('cveID', '')
                        
                        # Check if we have enriched data (from previous runs)
                        if cve_id in self.enriched_data:
                            # Use cached enriched data
                            enriched = self.enriched_data[cve_id]
                            attacks.append({
                                'attack_type': enriched['attack_type'],
                                'frequency': 0.9,
                                'severity': 'Critical',
                                'cwe_id': enriched['cwe_id'],
                                'cve_id': cve_id,
                                'source': 'CISA_KEV',
                                'description': vuln.get('vulnerabilityName', ''),
                                'test_name': enriched['test_name'],
                                'enriched': True
                            })
                        else:
                            # Use placeholder data, queue for enrichment
                            attacks.append({
                                'attack_type': 'Known_Exploited',
                                'frequency': 0.9,
                                'severity': 'Critical',
                                'cwe_id': 'PENDING',  # Indicates enrichment needed
                                'cve_id': cve_id,
                                'source': 'CISA_KEV',
                                'description': vuln.get('vulnerabilityName', ''),
                                'test_name': f"Test_CISA_{cve_id.replace('-', '_')}",
                                'enriched': False
                            })
                            needs_enrichment.append(cve_id)
                            
                except Exception as e:
                    logger.debug(f"Error processing CISA KEV entry: {str(e)}")
                    continue
            
            # Queue CVEs for background enrichment
            if needs_enrichment:
                logger.info(f"     Queuing {len(needs_enrichment)} CVEs for background enrichment")
                for cve_id in needs_enrichment:
                    self.enrichment_queue.put(cve_id)
            
            enriched_count = sum(1 for a in attacks if a.get('enriched'))
            logger.info(f"     Using {enriched_count} enriched, {len(needs_enrichment)} pending enrichment")
            
            return attacks
            
        except Exception as e:
            logger.warning(f"CISA KEV fetch failed: {str(e)}")
            return []
        
    def _background_enrichment_worker(self):
        """Background thread that continuously enriches CVE data"""
        logger.info("Background CVE enrichment worker started")
        
        while True:
            try:
                # Get CVE from queue (blocks if empty)
                cve_id = self.enrichment_queue.get(timeout=60)
                
                # Skip if already enriched
                if cve_id in self.enriched_data:
                    self.enrichment_queue.task_done()
                    continue
                
                logger.debug(f"Enriching {cve_id}...")
                
                try:
                    # Fetch detailed CVE data from NVD
                    cve_details = self._get_cve_details_from_nvd(cve_id)
                    
                    if cve_details and cve_details.get('cwe_id') != 'UNKNOWN':
                        # Store enriched data
                        self.enriched_data[cve_id] = {
                            'cwe_id': cve_details['cwe_id'],
                            'attack_type': self._cwe_to_attack_type(cve_details['cwe_id']),
                            'test_name': self._cwe_to_test_name(cve_details['cwe_id']),
                            'enriched_at': datetime.now().isoformat()
                        }
                        
                        # Save every 10 enrichments
                        if len(self.enriched_data) % 10 == 0:
                            self._save_enrichment_cache()
                        
                        logger.debug(f"Successfully enriched {cve_id}: {self.enriched_data[cve_id]['cwe_id']}")
                    else:
                        logger.debug(f"No CWE data found for {cve_id}")
                        
                except Exception as e:
                    # FIX: Actually log the error with full traceback
                    logger.error(f"Failed to enrich {cve_id}: {str(e)}", exc_info=True)
                
                self.enrichment_queue.task_done()
                
                # Rate limiting
                time.sleep(0.6)
                
            except queue.Empty:
                # No work to do, continue waiting
                continue
            except Exception as e:
                # FIX: Log outer loop errors with traceback
                logger.error(f"Enrichment worker error: {str(e)}", exc_info=True)

    def _get_cve_details_from_nvd(self, cve_id):
        """
        Fetch CVE details from NVD API (without cache for enrichment)
        """
        try:
            url = f"https://services.nvd.nist.gov/rest/json/cves/2.0"
            params = {'cveId': cve_id}
            
            if hasattr(self, 'nvd_api_key') and self.nvd_api_key:
                headers = {'apiKey': self.nvd_api_key}
            else:
                headers = {}
            
            response = requests.get(url, params=params, headers=headers, timeout=10)
            response.raise_for_status()
            
            data = response.json()
            vulnerabilities = data.get('vulnerabilities', [])
            
            if vulnerabilities:
                vuln_data = vulnerabilities[0]
                cve = vuln_data.get('cve', {})
                
                # Extract CWE ID
                weaknesses = cve.get('weaknesses', [])
                cwe_id = 'UNKNOWN'
                
                for weakness in weaknesses:
                    descriptions = weakness.get('description', [])
                    for desc in descriptions:
                        if desc.get('lang') == 'en':
                            cwe_id = desc.get('value', 'UNKNOWN')
                            break
                    if cwe_id != 'UNKNOWN':
                        break
                
                return {'cwe_id': cwe_id}
            
            return None
            
        except Exception as e:
            logger.debug(f"NVD fetch failed for {cve_id}: {e}")
            return None
    
    def _fetch_cve_trends(self):
        """
        Fetch trending CVEs from CVETrends.com
        Tracks CVEs mentioned on Twitter/social media
        """
        attacks = []
        try:
            response = requests.get(self.cvetrends_url, timeout=10)
            response.raise_for_status()
            data = response.json()
            
            for cve_entry in data.get('data', [])[:20]:  # Top 20 trending
                try:
                    cve_id = cve_entry.get('cve', '')
                    
                    # Get detailed CVE data
                    cve_details = self._get_cve_details_cached(cve_id)
                    
                    attacks.append({
                        'attack_type': self._cwe_to_attack_type(cve_details.get('cwe_id', '')),
                        'frequency': 0.7,  # Medium-high frequency
                        'severity': self._cvss_to_severity(cve_details.get('cvss_score', 0)),
                        'cwe_id': cve_details.get('cwe_id', 'UNKNOWN'),
                        'cve_id': cve_id,
                        'source': 'CVE_TRENDS',
                        'description': cve_details.get('description', ''),
                        'test_name': self._cwe_to_test_name(cve_details.get('cwe_id', ''))
                    })
                except Exception as e:
                    logger.debug(f"Error processing CVE Trends entry: {str(e)}")
                    continue
            
            return attacks
            
        except Exception as e:
            logger.warning(f"CVE Trends fetch failed: {str(e)}")
            return []
    
    def _fetch_nvd_recent_critical(self):
        """
        FIXED: Fetch recent critical CVEs with retry logic
        """
        attacks = []
        
        for attempt in range(self.max_retries):
            try:
                # Last 7 days
                end_date = datetime.now()
                start_date = end_date - timedelta(days=7)
                
                params = {
                    'pubStartDate': start_date.strftime('%Y-%m-%dT%H:%M:%S.000'),
                    'pubEndDate': end_date.strftime('%Y-%m-%dT%H:%M:%S.999'),  # Add .999
                    'resultsPerPage': 20  # Reduced from 50
                }
                
                # FIXED: Don't filter by severity in params (causes 404)
                # Filter results after fetching instead
                
                headers = {}
                if self.nvd_api_key:
                    headers['apiKey'] = self.nvd_api_key
                
                self._respect_rate_limit()
                
                response = requests.get(self.nvd_api_url, params=params, 
                                    headers=headers, timeout=15)
                
                if response.status_code == 429:  # Rate limited
                    if attempt < self.max_retries - 1:
                        logger.warning(f"Rate limited, waiting {self.retry_delay}s...")
                        time.sleep(self.retry_delay)
                        continue
                    else:
                        logger.error("Max retries reached for NVD API")
                        break
                
                response.raise_for_status()
                data = response.json()
                
                # FIXED: Filter by severity AFTER fetching
                for vuln in data.get('vulnerabilities', []):
                    try:
                        cve_data = vuln.get('cve', {})
                        cve_id = cve_data.get('id', '')
                        
                        # Extract CVSS
                        metrics = cve_data.get('metrics', {})
                        cvss_score = 0.0
                        
                        if 'cvssMetricV31' in metrics and metrics['cvssMetricV31']:
                            cvss_score = metrics['cvssMetricV31'][0]['cvssData'].get('baseScore', 0.0)
                        elif 'cvssMetricV30' in metrics and metrics['cvssMetricV30']:
                            cvss_score = metrics['cvssMetricV30'][0]['cvssData'].get('baseScore', 0.0)
                        
                        # FIXED: Only include critical/high
                        if cvss_score < 7.0:
                            continue
                        
                        # Extract CWE
                        cwe_id = ''
                        weaknesses = cve_data.get('weaknesses', [])
                        if weaknesses:
                            cwe_descriptions = weaknesses[0].get('description', [])
                            if cwe_descriptions:
                                cwe_id = cwe_descriptions[0].get('value', '')
                        
                        attacks.append({
                            'attack_type': self._cwe_to_attack_type(cwe_id),
                            'frequency': 0.6,
                            'severity': self._cvss_to_severity(cvss_score),
                            'cwe_id': cwe_id,
                            'cve_id': cve_id,
                            'source': 'NVD',
                            'cvss_score': cvss_score,
                            'test_name': self._cwe_to_test_name(cwe_id)
                        })
                    except Exception as e:
                        logger.debug(f"Error processing NVD entry: {str(e)}")
                        continue
                
                logger.info(f"Successfully fetched {len(attacks)} critical/high CVEs from NVD")
                return attacks
                
            except requests.exceptions.RequestException as e:
                if attempt < self.max_retries - 1:
                    logger.warning(f"NVD request failed (attempt {attempt + 1}/{self.max_retries}): {str(e)}")
                    time.sleep(self.retry_delay)
                else:
                    logger.error(f"NVD fetch failed after {self.max_retries} attempts: {str(e)}")
                    break
            except Exception as e:
                logger.error(f"Unexpected error fetching NVD data: {str(e)}")
                break
        
        return attacks
    
    def _fetch_otx_pulses(self):
        """
        Fetch AlienVault OTX threat pulses (Optional - requires API key)
        """
        attacks = []
        
        if not self.otx_api_key:
            return attacks
        
        try:
            headers = {'X-OTX-API-KEY': self.otx_api_key}
            url = f"{self.otx_api_url}/pulses/subscribed"
            params = {'limit': 50, 'page': 1}
            
            response = requests.get(url, headers=headers, params=params, timeout=10)
            response.raise_for_status()
            data = response.json()
            
            for pulse in data.get('results', []):
                for indicator in pulse.get('indicators', []):
                    if indicator.get('type') == 'CVE':
                        cve_id = indicator.get('indicator', '')
                        cve_details = self._get_cve_details_cached(cve_id)
                        
                        attacks.append({
                            'attack_type': self._cwe_to_attack_type(cve_details.get('cwe_id', '')),
                            'frequency': 0.65,
                            'severity': 'High',
                            'cwe_id': cve_details.get('cwe_id', 'UNKNOWN'),
                            'cve_id': cve_id,
                            'source': 'ALIENVAULT_OTX',
                            'test_name': self._cwe_to_test_name(cve_details.get('cwe_id', ''))
                        })
            
            return attacks
            
        except Exception as e:
            logger.warning(f"OTX pulses fetch failed: {str(e)}")
            return []
    
    def _get_cve_details_cached(self, cve_id):
        """Get CVE details from NVD with caching"""
        cache_key = f"cve_details_{cve_id}"
        
        if self._is_cache_valid(cache_key):
            return self.cache[cache_key]['data']
        
        try:
            url = f"{self.nvd_api_url}?cveId={cve_id}"
            headers = {}
            if self.nvd_api_key:
                headers['apiKey'] = self.nvd_api_key
            
            self._respect_rate_limit()
            
            response = requests.get(url, headers=headers, timeout=5)
            response.raise_for_status()
            data = response.json()
            
            if not data.get('vulnerabilities'):
                return {'cwe_id': '', 'cvss_score': 0, 'description': ''}
            
            cve_data = data['vulnerabilities'][0]['cve']
            
            # Extract CWE
            cwe_id = ''
            weaknesses = cve_data.get('weaknesses', [])
            if weaknesses:
                cwe_descriptions = weaknesses[0].get('description', [])
                if cwe_descriptions:
                    cwe_id = cwe_descriptions[0].get('value', '')
            
            # Extract CVSS
            metrics = cve_data.get('metrics', {})
            cvss_score = 0.0
            if 'cvssMetricV31' in metrics and metrics['cvssMetricV31']:
                cvss_score = metrics['cvssMetricV31'][0]['cvssData'].get('baseScore', 0.0)
            
            # Extract description
            descriptions = cve_data.get('descriptions', [])
            description = ''
            for desc in descriptions:
                if desc.get('lang') == 'en':
                    description = desc.get('value', '')
                    break
            
            details = {
                'cwe_id': cwe_id,
                'cvss_score': cvss_score,
                'description': description
            }
            
            # Cache it
            self.cache[cache_key] = {
                'data': details,
                'timestamp': time.time()
            }
            
            return details
            
        except Exception as e:
            logger.debug(f"Failed to get CVE details for {cve_id}: {str(e)}")
            return {'cwe_id': '', 'cvss_score': 0, 'description': ''}
    
    def _aggregate_and_rank(self, all_attacks):
        """Aggregate attacks from multiple sources and rank by frequency"""
        attack_groups = {}
        
        for attack in all_attacks:
            attack_type = attack['attack_type']
            
            if attack_type not in attack_groups:
                attack_groups[attack_type] = {
                    'attack_type': attack_type,
                    'frequency': 0,
                    'severity': attack['severity'],
                    'cwe_id': attack['cwe_id'],
                    'sources': set(),
                    'cve_ids': [],
                    'test_name': attack['test_name']
                }
            
            # Aggregate frequency
            attack_groups[attack_type]['frequency'] += attack.get('frequency', 0.5)
            attack_groups[attack_type]['sources'].add(attack.get('source', 'UNKNOWN'))
            
            if attack.get('cve_id'):
                attack_groups[attack_type]['cve_ids'].append(attack['cve_id'])
        
        # Normalize frequencies
        max_freq = max((a['frequency'] for a in attack_groups.values()), default=1.0)
        
        for attack in attack_groups.values():
            attack['frequency'] = min(attack['frequency'] / max_freq, 1.0)
            attack['sources'] = list(attack['sources'])
            attack['source_count'] = len(attack['sources'])
        
        # Sort by frequency
        trending = sorted(attack_groups.values(), key=lambda x: x['frequency'], reverse=True)
        
        return trending[:50]  # Top 50
    
    def map_cve_to_test(self, cve_data):
        """
        Maps CVE to security tests with comprehensive CWE mapping
        GUARANTEED to return at least one test
        """
        relevant_tests = []
        cve_id = cve_data.get('cve_id', '')
        cvss_score = cve_data.get('cvss_score', 0)
        cwe_id = cve_data.get('cwe_id', '')

        # Comprehensive CWE to test mapping
        cwe_test_mapping = {
            # Injection Flaws
            'CWE-89': ['sql_injection_detection', 'parameterized_queries_check'],
            'CWE-78': ['command_injection_test', 'os_command_validation'],
            'CWE-79': ['xss_detection', 'input_validation_check', 'output_encoding_test'],
            'CWE-91': ['xml_injection_test', 'xxe_detection'],
            'CWE-94': ['code_injection_test', 'eval_detection'],
            'CWE-77': ['command_injection_test', 'shell_injection_check'],

            # Authentication & Session Management
            'CWE-287': ['authentication_bypass_test', 'session_hijacking_test', 'credential_stuffing_test'],
            'CWE-306': ['missing_authentication_test', 'unprotected_endpoints_scan'],
            'CWE-798': ['hardcoded_credentials_scan', 'default_credentials_test'],
            'CWE-613': ['session_fixation_test', 'session_management_check'],
            'CWE-620': ['unverified_password_change_test'],
            'CWE-640': ['weak_password_recovery_test'],

            # Access Control
            'CWE-22': ['path_traversal_test', 'directory_listing_check'],
            'CWE-352': ['csrf_detection', 'csrf_token_validation'],
            'CWE-434': ['file_upload_vulnerability', 'file_type_validation', 'unrestricted_upload_test'],
            'CWE-639': ['authorization_bypass_test', 'privilege_escalation_test'],
            'CWE-269': ['privilege_escalation_test', 'sudo_vulnerability_check'],
            'CWE-284': ['improper_access_control_test'],

            # Cryptography
            'CWE-327': ['weak_encryption_detection', 'ssl_tls_configuration_check'],
            'CWE-326': ['insufficient_encryption_test', 'key_strength_validation'],
            'CWE-328': ['weak_hash_detection', 'password_storage_test'],
            'CWE-311': ['missing_encryption_test'],
            'CWE-759': ['salt_less_hash_detection'],

            # Configuration & Deployment
            'CWE-16': ['security_misconfiguration_scan', 'default_config_check'],
            'CWE-209': ['information_disclosure_test', 'error_message_scan'],
            'CWE-200': ['sensitive_data_exposure_test', 'information_leakage_check'],
            'CWE-732': ['incorrect_permission_test', 'file_permission_check'],

            # Business Logic
            'CWE-840': ['race_condition_test', 'toctou_check'],
            'CWE-362': ['concurrent_execution_test'],
            'CWE-841': ['improper_enforcement_test'],

            # Deserialization & Injection
            'CWE-502': ['unsafe_deserialization_test', 'object_injection_check'],
            'CWE-611': ['xxe_detection', 'xml_external_entity_test'],
            'CWE-918': ['ssrf_test', 'server_side_request_forgery_check'],

            # Memory & Buffer Issues
            'CWE-120': ['buffer_overflow_test', 'stack_overflow_check'],
            'CWE-119': ['memory_corruption_test'],
            'CWE-125': ['out_of_bounds_read_test'],
            'CWE-787': ['out_of_bounds_write_test'],

            # Resource Management
            'CWE-400': ['denial_of_service_test', 'resource_exhaustion_check'],
            'CWE-770': ['allocation_of_resources_test'],
            'CWE-770': ['memory_leak_detection'],
        }

        # Determine priority based on CVSS
        if cvss_score >= 9.0:
            priority = 'CRITICAL'
        elif cvss_score >= 7.0:
            priority = 'HIGH'
        elif cvss_score >= 4.0:
            priority = 'MEDIUM'
        else:
            priority = 'LOW'

        tests_mapped = False

        # Try to map based on CWE
        if cwe_id and cwe_id in cwe_test_mapping:
            for test in cwe_test_mapping[cwe_id]:
                relevant_tests.append({
                    'test_name': test,
                    'priority': priority,
                    'cvss_score': cvss_score,
                    'cve_id': cve_id,
                    'cwe_id': cwe_id,
                    'mapping_method': 'CWE_DIRECT'
                })
            tests_mapped = True
            logger.info(f"Mapped {cve_id} ({cwe_id}) to {len(relevant_tests)} specific tests")

        # Fallback: Add generic tests if no CWE mapping
        if not tests_mapped:
            logger.info(f"No CWE mapping for {cve_id} (CWE: {cwe_id}), using generic tests")

            generic_tests = ['security_scan', 'vulnerability_assessment']

            if cvss_score >= 7.0:
                generic_tests.extend([
                    'critical_vulnerability_scan',
                    'exploit_detection',
                    'penetration_test'
                ])
            elif cvss_score >= 4.0:
                generic_tests.extend([
                    'moderate_risk_assessment',
                    'configuration_audit'
                ])

            for test in generic_tests:
                relevant_tests.append({
                    'test_name': test,
                    'priority': priority,
                    'cvss_score': cvss_score,
                    'cve_id': cve_id,
                    'cwe_id': cwe_id or 'UNKNOWN',
                    'mapping_method': 'GENERIC_FALLBACK'
                })

            logger.info(f"Added {len(generic_tests)} generic tests for {cve_id}")

        # FINAL CHECK: Emergency fallback
        if len(relevant_tests) == 0:
            logger.warning(f"CRITICAL: No tests mapped for {cve_id}, forcing basic scan")
            relevant_tests.append({
                'test_name': 'basic_security_scan',
                'priority': priority,
                'cvss_score': cvss_score,
                'cve_id': cve_id,
                'cwe_id': cwe_id or 'UNKNOWN',
                'mapping_method': 'EMERGENCY_FALLBACK'
            })

        logger.info(f"Final: Mapped {cve_id} to {len(relevant_tests)} tests")

        # Store threat intel in database
        if relevant_tests:
            self.store_threat_intel(cve_data, relevant_tests)

        return relevant_tests
    
    def _cwe_to_attack_type(self, cwe_id):
        """Map CWE to attack type name"""
        cwe_mapping = {
            'CWE-89': 'SQL_INJECTION',
            'CWE-78': 'COMMAND_INJECTION',
            'CWE-79': 'CROSS_SITE_SCRIPTING',
            'CWE-91': 'XML_INJECTION',
            'CWE-287': 'AUTHENTICATION_BYPASS',
            'CWE-22': 'PATH_TRAVERSAL',
            'CWE-352': 'CSRF',
            'CWE-434': 'FILE_UPLOAD_VULNERABILITY',
            'CWE-502': 'UNSAFE_DESERIALIZATION',
            'CWE-918': 'SERVER_SIDE_REQUEST_FORGERY',
            'CWE-200': 'SENSITIVE_DATA_EXPOSURE',
            'CWE-327': 'WEAK_ENCRYPTION',
            'CWE-639': 'AUTHORIZATION_BYPASS',
            'CWE-269': 'PRIVILEGE_ESCALATION',
            'CWE-120': 'BUFFER_OVERFLOW',
            'CWE-611': 'XXE_INJECTION',
            'CWE-306': 'MISSING_AUTHENTICATION',
            'CWE-798': 'HARDCODED_CREDENTIALS',
            'CWE-400': 'DENIAL_OF_SERVICE',
            'CWE-94': 'CODE_INJECTION',
        }
        
        return cwe_mapping.get(cwe_id, 'UNKNOWN_VULNERABILITY')
    
    def _cwe_to_test_name(self, cwe_id):
        """Map CWE to test name"""
        test_mapping = {
            'CWE-89': 'sql_injection_detection',
            'CWE-78': 'command_injection_test',
            'CWE-79': 'xss_detection',
            'CWE-91': 'xml_injection_test',
            'CWE-287': 'authentication_bypass_test',
            'CWE-22': 'path_traversal_test',
            'CWE-352': 'csrf_detection',
            'CWE-434': 'file_upload_vulnerability',
            'CWE-502': 'unsafe_deserialization_test',
            'CWE-918': 'ssrf_test',
            'CWE-200': 'sensitive_data_exposure_test',
            'CWE-327': 'weak_encryption_detection',
            'CWE-639': 'authorization_bypass_test',
            'CWE-269': 'privilege_escalation_test',
            'CWE-120': 'buffer_overflow_test',
            'CWE-611': 'xxe_detection',
        }
        
        return test_mapping.get(cwe_id, 'generic_vulnerability_scan')
    
    def _cvss_to_severity(self, cvss_score):
        """Convert CVSS score to severity"""
        if cvss_score >= 9.0:
            return 'Critical'
        elif cvss_score >= 7.0:
            return 'High'
        elif cvss_score >= 4.0:
            return 'Medium'
        else:
            return 'Low'
    
    def _is_cache_valid(self, cache_key):
        """Check if cache is still valid"""
        if cache_key not in self.cache:
            return False
        
        age = time.time() - self.cache[cache_key]['timestamp']
        return age < self.cache_duration
    
    def _respect_rate_limit(self):
        """Respect NVD API rate limiting"""
        if self.nvd_api_key:
            return  # No rate limiting with API key
        
        elapsed = time.time() - self.last_nvd_call
        if elapsed < self.nvd_rate_limit:
            time.sleep(self.nvd_rate_limit - elapsed)
        
        self.last_nvd_call = time.time()
    
    def _get_fallback_attacks(self):
        """Fallback to hardcoded attacks if all APIs fail"""
        logger.warning("Using fallback hardcoded attack patterns")
        return [
            {'attack_type': 'SQL_INJECTION', 'frequency': 0.35, 'severity': 'Critical', 
             'cwe_id': 'CWE-89', 'test_name': 'sql_injection_detection'},
            {'attack_type': 'CROSS_SITE_SCRIPTING', 'frequency': 0.28, 'severity': 'High',
             'cwe_id': 'CWE-79', 'test_name': 'xss_detection'},
            {'attack_type': 'AUTHENTICATION_BYPASS', 'frequency': 0.22, 'severity': 'Critical',
             'cwe_id': 'CWE-287', 'test_name': 'authentication_bypass_test'},
            {'attack_type': 'COMMAND_INJECTION', 'frequency': 0.18, 'severity': 'Critical',
             'cwe_id': 'CWE-78', 'test_name': 'command_injection_test'},
            {'attack_type': 'PATH_TRAVERSAL', 'frequency': 0.15, 'severity': 'High',
             'cwe_id': 'CWE-22', 'test_name': 'path_traversal_test'},
        ]
    
    def _parse_nvd_response(self, data):
        """Parse NVD API response"""
        cves = []
        
        try:
            vulnerabilities = data.get('vulnerabilities', [])
            
            for vuln in vulnerabilities:
                cve_data = vuln.get('cve', {})
                cve_id = cve_data.get('id', 'UNKNOWN')
                
                metrics = cve_data.get('metrics', {})
                cvss_score = 0.0
                cvss_vector = ''
                
                if 'cvssMetricV31' in metrics and metrics['cvssMetricV31']:
                    cvss_data = metrics['cvssMetricV31'][0]['cvssData']
                    cvss_score = cvss_data.get('baseScore', 0.0)
                    cvss_vector = cvss_data.get('vectorString', '')
                elif 'cvssMetricV30' in metrics and metrics['cvssMetricV30']:
                    cvss_data = metrics['cvssMetricV30'][0]['cvssData']
                    cvss_score = cvss_data.get('baseScore', 0.0)
                    cvss_vector = cvss_data.get('vectorString', '')
                elif 'cvssMetricV2' in metrics and metrics['cvssMetricV2']:
                    cvss_data = metrics['cvssMetricV2'][0]['cvssData']
                    cvss_score = cvss_data.get('baseScore', 0.0)
                    cvss_vector = cvss_data.get('vectorString', '')
                
                descriptions = cve_data.get('descriptions', [])
                description = ''
                for desc in descriptions:
                    if desc.get('lang') == 'en':
                        description = desc.get('value', '')
                        break
                
                affected_products = []
                configurations = cve_data.get('configurations', [])
                for config in configurations:
                    nodes = config.get('nodes', [])
                    for node in nodes:
                        cpe_matches = node.get('cpeMatch', [])
                        for match in cpe_matches:
                            if match.get('vulnerable', False):
                                cpe = match.get('criteria', '')
                                affected_products.append(cpe)
                
                exploit_available = False
                references = cve_data.get('references', [])
                for ref in references:
                    tags = ref.get('tags', [])
                    if 'Exploit' in tags or 'exploit' in ref.get('url', '').lower():
                        exploit_available = True
                        break
                
                weaknesses = cve_data.get('weaknesses', [])
                cwe_id = ''
                if weaknesses:
                    cwe_descriptions = weaknesses[0].get('description', [])
                    if cwe_descriptions:
                        cwe_id = cwe_descriptions[0].get('value', '')
                
                cves.append({
                    'cve_id': cve_id,
                    'published_date': cve_data.get('published', ''),
                    'cvss_score': cvss_score,
                    'cvss_vector': cvss_vector,
                    'affected_products': affected_products,
                    'exploit_available': exploit_available,
                    'description': description,
                    'cwe_id': cwe_id
                })
            
            return cves
            
        except Exception as e:
            logger.error(f"Error parsing NVD response: {str(e)}")
            return []
    
    def fetch_cves_by_product(self, product_name, version=None):
        """Fetch CVEs for a specific product/software"""
        try:
            logger.info(f"Fetching CVEs for product: {product_name} {version or ''}")
            
            params = {
                'keywordSearch': product_name,
                'resultsPerPage': 50
            }
            
            headers = {}
            if self.nvd_api_key:
                headers['apiKey'] = self.nvd_api_key
            
            self._respect_rate_limit()
            
            try:
                response = requests.get(self.nvd_api_url, params=params, headers=headers, timeout=10)
                response.raise_for_status()
                data = response.json()
                
                cves = self._parse_nvd_response(data)
                
                if version:
                    cves = [cve for cve in cves if self._matches_version(cve, version)]
                
                logger.info(f"Found {len(cves)} CVEs for {product_name}")
                return cves
                
            except requests.exceptions.RequestException as e:
                logger.warning(f"NVD API request failed: {str(e)}")
                return []
            
        except Exception as e:
            logger.error(f"Error fetching CVEs by product: {str(e)}")
            return []
    
    def fetch_cves_by_cpe(self, cpe_string):
        """Fetch CVEs using CPE"""
        try:
            logger.info(f"Fetching CVEs for CPE: {cpe_string}")
            
            params = {
                'cpeName': cpe_string,
                'resultsPerPage': 100
            }
            
            headers = {}
            if self.nvd_api_key:
                headers['apiKey'] = self.nvd_api_key
            
            self._respect_rate_limit()
            
            try:
                response = requests.get(self.nvd_api_url, params=params, headers=headers, timeout=10)
                response.raise_for_status()
                data = response.json()
                
                cves = self._parse_nvd_response(data)
                logger.info(f"Found {len(cves)} CVEs for CPE")
                return cves
                
            except requests.exceptions.RequestException as e:
                logger.warning(f"NVD API request failed: {str(e)}")
                return []
            
        except Exception as e:
            logger.error(f"Error fetching CVEs by CPE: {str(e)}")
            return []
    
    def fetch_cves_by_id(self, cve_id):
        """Fetch specific CVE by ID"""
        try:
            logger.info(f"Fetching CVE: {cve_id}")
            
            url = f"{self.nvd_api_url}?cveId={cve_id}"
            
            headers = {}
            if self.nvd_api_key:
                headers['apiKey'] = self.nvd_api_key
            
            self._respect_rate_limit()
            
            try:
                response = requests.get(url, headers=headers, timeout=10)
                response.raise_for_status()
                data = response.json()
                
                cves = self._parse_nvd_response(data)
                return cves[0] if cves else None
                
            except requests.exceptions.RequestException as e:
                logger.warning(f"NVD API request failed: {str(e)}")
                return None
            
        except Exception as e:
            logger.error(f"Error fetching CVE by ID: {str(e)}")
            return None
    
    def _matches_version(self, cve, version):
        """Check if CVE affects the specified version"""
        for product in cve.get('affected_products', []):
            if version in product:
                return True
        return False
    
    def store_threat_intel(self, cve_data, relevant_tests):
        """Store threat intelligence in database"""
        try:
            query = """
                INSERT INTO threat_intelligence 
                (cve_id, published_date, cvss_score, affected_products, 
                 exploit_available, description, relevant_tests)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (cve_id) DO UPDATE SET
                    cvss_score = EXCLUDED.cvss_score,
                    relevant_tests = EXCLUDED.relevant_tests,
                    updated_at = NOW()
            """
            
            params = (
                cve_data.get('cve_id'),
                cve_data.get('published_date', datetime.now().isoformat()),
                cve_data.get('cvss_score', 0),
                json.dumps(cve_data.get('affected_products', [])),
                cve_data.get('exploit_available', False),
                cve_data.get('description', ''),
                json.dumps(relevant_tests)
            )
            
            self.db.execute_query(query, params)
            logger.debug(f"Stored threat intel: {cve_data.get('cve_id')}")
        except Exception as e:
            logger.error(f"Error storing threat intel: {str(e)}")
    
    def get_recent_threats(self, hours=24):
        """Retrieve recent threat intelligence from database"""
        try:
            query = """
                SELECT * FROM threat_intelligence 
                WHERE created_at > NOW() - INTERVAL '%s hours'
                ORDER BY cvss_score DESC
            """
            results = self.db.fetch_query(query, (hours,))
            return results
        except Exception as e:
            logger.error(f"Error retrieving recent threats: {str(e)}")
            return []
    
    def collect_threats(self, target):
        """
        Collect all threats for a given target
        Aggregates CVEs from multiple sources
        """
        try:
            logger.info(f"Collecting threats for target: {target}")
            
            threats = {
                'target': target,
                'timestamp': datetime.now().isoformat(),
                'cves': [],
                'critical_cves': 0,
                'high_cves': 0,
                'medium_cves': 0,
                'low_cves': 0,
                'trending_attacks': [],
                'avg_cvss': 0.0,
                'epss_score': 0.0,
                'attack_vector': 'NETWORK',
                'attack_complexity': 'HIGH',
                'privileges_required': 'HIGH',
                'user_interaction': 'REQUIRED',
                'conf_impact': 'NONE',
                'integ_impact': 'NONE',
                'avail_impact': 'NONE',
                'days_since_publication': 30,
                'vendor_response_days': 60
            }
            
            # Fetch recent CVEs
            logger.info("  Fetching recent CVEs...")
            recent_cves = self.fetch_recent_cves(hours=24)
            threats['cves'].extend(recent_cves)
            
            # Fetch trending attacks (multi-source)
            logger.info("  Fetching trending attacks...")
            trending = self.fetch_trending_attacks()
            threats['trending_attacks'] = trending
            
            # Analyze severity distribution
            for cve in threats['cves']:
                cvss = cve.get('cvss_score', 0)
                if cvss >= 9.0:
                    threats['critical_cves'] += 1
                elif cvss >= 7.0:
                    threats['high_cves'] += 1
                elif cvss >= 4.0:
                    threats['medium_cves'] += 1
                else:
                    threats['low_cves'] += 1
            
            # Calculate average CVSS
            if threats['cves']:
                total_cvss = sum(cve.get('cvss_score', 0) for cve in threats['cves'])
                threats['avg_cvss'] = total_cvss / len(threats['cves'])
            
            logger.info(f" Collected threats: {len(threats['cves'])} CVEs, "
                       f"{threats['critical_cves']} critical, "
                       f"{threats['high_cves']} high, "
                       f"{len(trending)} trending attack patterns")
            
            return threats
            
        except Exception as e:
            logger.error(f"Error collecting threats: {str(e)}")
            return {
                'target': target,
                'timestamp': datetime.now().isoformat(),
                'cves': [],
                'critical_cves': 0,
                'high_cves': 0,
                'trending_attacks': [],
                'avg_cvss': 0.0
            }
    
    def get_statistics(self):
        """Get threat intelligence statistics"""
        try:
            query = """
                SELECT 
                    COUNT(*) as total_threats,
                    AVG(cvss_score) as avg_cvss,
                    COUNT(CASE WHEN cvss_score >= 9.0 THEN 1 END) as critical_count,
                    COUNT(CASE WHEN cvss_score >= 7.0 AND cvss_score < 9.0 THEN 1 END) as high_count,
                    COUNT(CASE WHEN exploit_available = true THEN 1 END) as exploited_count
                FROM threat_intelligence
                WHERE created_at > NOW() - INTERVAL '30 days'
            """
            
            result = self.db.fetch_query(query)
            if result:
                return result[0]
            return None
            
        except Exception as e:
            logger.error(f"Error getting statistics: {str(e)}")
            return None