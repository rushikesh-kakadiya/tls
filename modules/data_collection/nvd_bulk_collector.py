# modules/data_collection/nvd_bulk_collector.py
"""
NVD Bulk Data Collector for ML Training
Utilizes API key for high-rate data collection (50 requests/30 seconds)
Collects millions of CVE records for training drift detection and risk prediction models
"""

import json
import logging
import requests
import time
from datetime import datetime, timedelta
from pathlib import Path
import asyncio
from tqdm import tqdm
from concurrent.futures import ThreadPoolExecutor, as_completed
from config.database import get_db_manager

logger = logging.getLogger(__name__)

class NVDBulkCollector:
    """
    High-performance bulk CVE collector for training data
    
    Features:
    - Uses API key for 50 req/30sec rate limit
    - Parallel requests for faster collection
    - Automatic pagination through all CVEs
    - Progress tracking and resume capability
    - Structured storage for ML training
    """
    
    def __init__(self, api_key="d21532ed-4d82-42a6-bfcd-e313fb8c664e"):
        self.nvd_api_url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
        self.api_key = api_key
        self.db = get_db_manager()
        
        # Rate limiting with API key: 50 requests per 30 seconds
        self.requests_per_window = 50
        self.window_seconds = 30
        self.min_request_interval = self.window_seconds / self.requests_per_window  # 0.6 seconds
        
        # Request tracking
        self.request_times = []
        self.total_requests = 0
        self.total_cves_collected = 0
        
        # Storage
        self.data_dir = Path("training_data/nvd_bulk")
        self.data_dir.mkdir(parents=True, exist_ok=True)
        
        # Resume capability
        self.checkpoint_file = self.data_dir / "collection_checkpoint.json"
        self.checkpoint = self._load_checkpoint()
        
        logger.info(f" NVD Bulk Collector initialized")
        logger.info(f"   API Key: {'***' + api_key[-8:] if api_key else 'NONE'}")
        logger.info(f"   Rate Limit: {self.requests_per_window} req/{self.window_seconds}s")
        logger.info(f"   Data Directory: {self.data_dir}")
    
    def _load_checkpoint(self):
        """Load collection progress checkpoint"""
        if self.checkpoint_file.exists():
            try:
                with open(self.checkpoint_file, 'r') as f:
                    checkpoint = json.load(f)
                logger.info(f"📂 Loaded checkpoint: {checkpoint['total_cves']} CVEs collected")
                return checkpoint
            except:
                pass
        return {
            'last_collection_date': None,
            'total_cves': 0,
            'collections': []
        }
    
    def _save_checkpoint(self):
        """Save collection progress"""
        try:
            with open(self.checkpoint_file, 'w') as f:
                json.dump(self.checkpoint, f, indent=2)
            logger.debug(f"💾 Checkpoint saved: {self.checkpoint['total_cves']} CVEs")
        except Exception as e:
            logger.error(f"Failed to save checkpoint: {e}")
    
    def _respect_rate_limit(self):
        """
        Intelligent rate limiting for API key (50 req/30sec)
        """
        current_time = time.time()
        
        # Remove requests older than window
        self.request_times = [t for t in self.request_times 
                             if current_time - t < self.window_seconds]
        
        # Check if we're at the limit
        if len(self.request_times) >= self.requests_per_window:
            # Calculate wait time
            oldest_request = self.request_times[0]
            wait_time = self.window_seconds - (current_time - oldest_request) + 0.1
            
            if wait_time > 0:
                logger.debug(f"⏸️  Rate limit reached, waiting {wait_time:.1f}s...")
                time.sleep(wait_time)
                current_time = time.time()
        
        # Record this request
        self.request_times.append(current_time)
        self.total_requests += 1
    
    def collect_all_cves_by_year(self, start_year=2010, end_year=None):
        """
        Collect ALL CVEs year by year for maximum data volume
        
        Args:
            start_year: Starting year (default: 2010 for ~15 years of data)
            end_year: End year (default: current year)
        
        Returns:
            Total number of CVEs collected
        """
        if end_year is None:
            end_year = datetime.now().year
        
        logger.info("\n" + "="*80)
        logger.info(f"🚀 BULK CVE COLLECTION: {start_year} to {end_year}")
        logger.info(f"   Estimated CVEs: {(end_year - start_year + 1) * 20000:,} (20k/year avg)")
        logger.info("="*80 + "\n")
        
        total_collected = 0
        
        for year in range(start_year, end_year + 1):
            logger.info(f"\n📅 Collecting CVEs for year: {year}")
            
            year_cves = self._collect_year_cves(year)
            total_collected += len(year_cves)
            
            # Save year data
            year_file = self.data_dir / f"nvd_cves_{year}.json"
            with open(year_file, 'w') as f:
                json.dump(year_cves, f, indent=2)
            
            logger.info(f" Year {year}: {len(year_cves):,} CVEs collected")
            logger.info(f"   Saved to: {year_file}")
            
            # Update checkpoint
            self.checkpoint['collections'].append({
                'year': year,
                'cves_collected': len(year_cves),
                'timestamp': datetime.now().isoformat()
            })
            self.checkpoint['total_cves'] = total_collected
            self._save_checkpoint()
        
        logger.info("\n" + "="*80)
        logger.info(f" COLLECTION COMPLETE")
        logger.info(f"   Total CVEs: {total_collected:,}")
        logger.info(f"   Total Requests: {self.total_requests:,}")
        logger.info(f"   Data Directory: {self.data_dir}")
        logger.info("="*80)
        
        # Store in database
        self._bulk_store_to_database(total_collected)
        
        return total_collected
    
    def _collect_year_cves(self, year):
        """
        Collect all CVEs for a specific year with pagination
        """
        all_cves = []
        start_index = 0
        results_per_page = 2000  # Maximum allowed by NVD
        
        # Year date range
        start_date = f"{year}-01-01T00:00:00.000"
        end_date = f"{year}-12-31T23:59:59.999"
        
        # First request to get total count
        logger.info(f"   Fetching initial batch...")
        first_batch = self._fetch_cves_page(start_date, end_date, start_index, results_per_page)
        
        if not first_batch:
            logger.warning(f"   No CVEs found for {year}")
            return []
        
        total_results = first_batch.get('totalResults', 0)
        all_cves.extend(first_batch.get('cves', []))
        
        logger.info(f"   Total CVEs in {year}: {total_results:,}")
        
        # Calculate remaining pages
        remaining_pages = (total_results - results_per_page) // results_per_page + 1
        
        if remaining_pages > 0:
            logger.info(f"   Fetching {remaining_pages} additional pages...")
            
            # Use progress bar
            with tqdm(total=remaining_pages, desc=f"   Year {year}", 
                     unit="page", leave=False) as pbar:
                
                for page in range(1, remaining_pages + 1):
                    start_index = page * results_per_page
                    
                    batch = self._fetch_cves_page(start_date, end_date, 
                                                 start_index, results_per_page)
                    
                    if batch:
                        all_cves.extend(batch.get('cves', []))
                    
                    pbar.update(1)
                    
                    # Small delay between pages
                    time.sleep(0.1)
        
        return all_cves
    
    def _fetch_cves_page(self, pub_start, pub_end, start_index, results_per_page):
        """
        Fetch a single page of CVEs with rate limiting
        """
        try:
            params = {
                'pubStartDate': pub_start,
                'pubEndDate': pub_end,
                'startIndex': start_index,
                'resultsPerPage': results_per_page
            }
            
            headers = {
                'apiKey': self.api_key
            }
            
            # Rate limiting
            self._respect_rate_limit()
            
            response = requests.get(
                self.nvd_api_url,
                params=params,
                headers=headers,
                timeout=30
            )
            
            if response.status_code == 429:
                logger.warning("Rate limited! Waiting 60s...")
                time.sleep(60)
                return self._fetch_cves_page(pub_start, pub_end, start_index, results_per_page)
            
            response.raise_for_status()
            data = response.json()
            
            # Parse CVEs
            vulnerabilities = data.get('vulnerabilities', [])
            parsed_cves = [self._parse_cve(v) for v in vulnerabilities]
            
            return {
                'totalResults': data.get('totalResults', 0),
                'cves': parsed_cves
            }
            
        except Exception as e:
            logger.error(f"Failed to fetch page: {e}")
            return None
    
    def _parse_cve(self, vulnerability):
        """
        Parse CVE data into structured format for ML training
        """
        try:
            cve_data = vulnerability.get('cve', {})
            cve_id = cve_data.get('id', '')
            
            # Extract CVSS scores (v3.1, v3.0, v2.0)
            metrics = cve_data.get('metrics', {})
            cvss_v3_score = 0.0
            cvss_v3_vector = ''
            attack_vector = 'NETWORK'
            attack_complexity = 'HIGH'
            privileges_required = 'HIGH'
            user_interaction = 'REQUIRED'
            scope = 'UNCHANGED'
            conf_impact = 'NONE'
            integ_impact = 'NONE'
            avail_impact = 'NONE'
            
            # Try CVSS v3.1 first
            if 'cvssMetricV31' in metrics and metrics['cvssMetricV31']:
                cvss_data = metrics['cvssMetricV31'][0]['cvssData']
                cvss_v3_score = cvss_data.get('baseScore', 0.0)
                cvss_v3_vector = cvss_data.get('vectorString', '')
                attack_vector = cvss_data.get('attackVector', 'NETWORK')
                attack_complexity = cvss_data.get('attackComplexity', 'HIGH')
                privileges_required = cvss_data.get('privilegesRequired', 'HIGH')
                user_interaction = cvss_data.get('userInteraction', 'REQUIRED')
                scope = cvss_data.get('scope', 'UNCHANGED')
                conf_impact = cvss_data.get('confidentialityImpact', 'NONE')
                integ_impact = cvss_data.get('integrityImpact', 'NONE')
                avail_impact = cvss_data.get('availabilityImpact', 'NONE')
            elif 'cvssMetricV30' in metrics and metrics['cvssMetricV30']:
                cvss_data = metrics['cvssMetricV30'][0]['cvssData']
                cvss_v3_score = cvss_data.get('baseScore', 0.0)
                cvss_v3_vector = cvss_data.get('vectorString', '')
                attack_vector = cvss_data.get('attackVector', 'NETWORK')
                attack_complexity = cvss_data.get('attackComplexity', 'HIGH')
                privileges_required = cvss_data.get('privilegesRequired', 'HIGH')
                user_interaction = cvss_data.get('userInteraction', 'REQUIRED')
            
            # Extract CWE
            weaknesses = cve_data.get('weaknesses', [])
            cwe_ids = []
            for weakness in weaknesses:
                for desc in weakness.get('description', []):
                    if desc.get('lang') == 'en':
                        cwe_ids.append(desc.get('value', ''))
            
            # Extract description
            descriptions = cve_data.get('descriptions', [])
            description = ''
            for desc in descriptions:
                if desc.get('lang') == 'en':
                    description = desc.get('value', '')
                    break
            
            # Extract references
            references = cve_data.get('references', [])
            exploit_available = any('Exploit' in ref.get('tags', []) for ref in references)
            
            # Published/Modified dates
            published = cve_data.get('published', '')
            last_modified = cve_data.get('lastModified', '')
            
            # Calculate days since publication
            days_since_pub = 0
            if published:
                try:
                    pub_date = datetime.fromisoformat(published.replace('Z', '+00:00'))
                    days_since_pub = (datetime.now(pub_date.tzinfo) - pub_date).days
                except:
                    pass
            
            return {
                'cve_id': cve_id,
                'published_date': published,
                'last_modified_date': last_modified,
                'days_since_publication': days_since_pub,
                
                # CVSS Metrics (for ML features)
                'cvss_score': cvss_v3_score,
                'cvss_vector': cvss_v3_vector,
                'attack_vector': attack_vector,
                'attack_complexity': attack_complexity,
                'privileges_required': privileges_required,
                'user_interaction': user_interaction,
                'scope': scope,
                'confidentiality_impact': conf_impact,
                'integrity_impact': integ_impact,
                'availability_impact': avail_impact,
                
                # Weakness info
                'cwe_ids': cwe_ids,
                'primary_cwe': cwe_ids[0] if cwe_ids else 'UNKNOWN',
                
                # Additional features
                'exploit_available': exploit_available,
                'description': description,
                'description_length': len(description),
                'reference_count': len(references),
                
                # Categorization
                'severity': self._cvss_to_severity(cvss_v3_score),
                'attack_type': self._cwe_to_attack_type(cwe_ids[0] if cwe_ids else '')
            }
            
        except Exception as e:
            logger.error(f"Error parsing CVE: {e}")
            return None
    
    def _cvss_to_severity(self, score):
        """Convert CVSS score to severity category"""
        if score >= 9.0:
            return 'CRITICAL'
        elif score >= 7.0:
            return 'HIGH'
        elif score >= 4.0:
            return 'MEDIUM'
        elif score > 0:
            return 'LOW'
        else:
            return 'NONE'
    
    def _cwe_to_attack_type(self, cwe_id):
        """Map CWE to attack type"""
        cwe_mapping = {
            'CWE-89': 'SQL_INJECTION',
            'CWE-79': 'XSS',
            'CWE-78': 'COMMAND_INJECTION',
            'CWE-22': 'PATH_TRAVERSAL',
            'CWE-352': 'CSRF',
            'CWE-434': 'FILE_UPLOAD',
            'CWE-502': 'DESERIALIZATION',
            'CWE-918': 'SSRF',
            'CWE-287': 'AUTH_BYPASS',
            'CWE-200': 'INFO_DISCLOSURE',
            'CWE-119': 'BUFFER_OVERFLOW',
            'CWE-125': 'OUT_OF_BOUNDS_READ',
            'CWE-787': 'OUT_OF_BOUNDS_WRITE',
            'CWE-416': 'USE_AFTER_FREE',
            'CWE-190': 'INTEGER_OVERFLOW',
        }
        return cwe_mapping.get(cwe_id, 'UNKNOWN')
    
    def _bulk_store_to_database(self, total_cves):
        """
        Store collected CVEs in database for ML training
        """
        logger.info("\n📦 Storing CVEs in database...")
        
        try:
            # Create training data table
            self.db.connection.cursor().execute("""
                CREATE TABLE IF NOT EXISTS nvd_training_data (
                    id SERIAL PRIMARY KEY,
                    cve_id VARCHAR(50) UNIQUE,
                    published_date TIMESTAMP,
                    cvss_score FLOAT,
                    attack_vector VARCHAR(50),
                    attack_complexity VARCHAR(50),
                    privileges_required VARCHAR(50),
                    user_interaction VARCHAR(50),
                    confidentiality_impact VARCHAR(50),
                    integrity_impact VARCHAR(50),
                    availability_impact VARCHAR(50),
                    cwe_ids TEXT[],
                    primary_cwe VARCHAR(50),
                    exploit_available BOOLEAN,
                    severity VARCHAR(20),
                    attack_type VARCHAR(50),
                    days_since_publication INT,
                    description TEXT,
                    created_at TIMESTAMP DEFAULT NOW()
                )
            """)
            
            # Bulk insert from JSON files
            inserted = 0
            for json_file in self.data_dir.glob("nvd_cves_*.json"):
                with open(json_file, 'r') as f:
                    cves = json.load(f)
                
                for cve in cves:
                    try:
                        query = """
                            INSERT INTO nvd_training_data 
                            (cve_id, published_date, cvss_score, attack_vector, 
                             attack_complexity, privileges_required, user_interaction,
                             confidentiality_impact, integrity_impact, availability_impact,
                             cwe_ids, primary_cwe, exploit_available, severity, 
                             attack_type, days_since_publication, description)
                            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                            ON CONFLICT (cve_id) DO NOTHING
                        """
                        
                        self.db.execute_query(query, (
                            cve['cve_id'],
                            cve['published_date'],
                            cve['cvss_score'],
                            cve['attack_vector'],
                            cve['attack_complexity'],
                            cve['privileges_required'],
                            cve['user_interaction'],
                            cve['confidentiality_impact'],
                            cve['integrity_impact'],
                            cve['availability_impact'],
                            cve['cwe_ids'],
                            cve['primary_cwe'],
                            cve['exploit_available'],
                            cve['severity'],
                            cve['attack_type'],
                            cve['days_since_publication'],
                            cve['description']
                        ))
                        inserted += 1
                    except Exception as e:
                        logger.debug(f"Skipped duplicate: {cve['cve_id']}")
            
            logger.info(f" Stored {inserted:,} CVEs in database")
            logger.info(f"   Table: nvd_training_data")
            
        except Exception as e:
            logger.error(f"Database storage failed: {e}")
    
    def get_training_statistics(self):
        """
        Get statistics about collected training data
        """
        try:
            query = """
                SELECT 
                    COUNT(*) as total_cves,
                    COUNT(CASE WHEN severity = 'CRITICAL' THEN 1 END) as critical,
                    COUNT(CASE WHEN severity = 'HIGH' THEN 1 END) as high,
                    COUNT(CASE WHEN severity = 'MEDIUM' THEN 1 END) as medium,
                    COUNT(CASE WHEN severity = 'LOW' THEN 1 END) as low,
                    COUNT(CASE WHEN exploit_available = true THEN 1 END) as with_exploits,
                    AVG(cvss_score) as avg_cvss,
                    COUNT(DISTINCT primary_cwe) as unique_cwes,
                    COUNT(DISTINCT attack_type) as unique_attack_types,
                    MIN(published_date) as earliest_cve,
                    MAX(published_date) as latest_cve
                FROM nvd_training_data
            """
            
            result = self.db.fetch_query(query)
            if result:
                stats = result[0]
                logger.info("\n" + "="*80)
                logger.info("📊 TRAINING DATA STATISTICS")
                logger.info("="*80)
                logger.info(f"Total CVEs: {stats[0]:,}")
                logger.info(f"  Critical: {stats[1]:,}")
                logger.info(f"  High: {stats[2]:,}")
                logger.info(f"  Medium: {stats[3]:,}")
                logger.info(f"  Low: {stats[4]:,}")
                logger.info(f"With Exploits: {stats[5]:,}")
                logger.info(f"Average CVSS: {stats[6]:.2f}")
                logger.info(f"Unique CWEs: {stats[7]}")
                logger.info(f"Unique Attack Types: {stats[8]}")
                logger.info(f"Date Range: {stats[9]} to {stats[10]}")
                logger.info("="*80)
                
                return stats
            
        except Exception as e:
            logger.error(f"Failed to get statistics: {e}")
            return None
    
    def export_for_ml_training(self, output_file="training_data/nvd_ml_dataset.json"):
        """
        Export collected data in ML-ready format
        """
        logger.info(f"\n📤 Exporting ML training dataset to {output_file}")
        
        try:
            query = """
                SELECT 
                    cve_id, cvss_score, attack_vector, attack_complexity,
                    privileges_required, user_interaction, confidentiality_impact,
                    integrity_impact, availability_impact, primary_cwe, 
                    exploit_available, severity, attack_type, days_since_publication
                FROM nvd_training_data
                ORDER BY published_date DESC
            """
            
            results = self.db.fetch_query(query)
            
            ml_dataset = []
            for row in results:
                ml_dataset.append({
                    'cve_id': row[0],
                    'cvss_score': row[1],
                    'attack_vector': row[2],
                    'attack_complexity': row[3],
                    'privileges_required': row[4],
                    'user_interaction': row[5],
                    'confidentiality_impact': row[6],
                    'integrity_impact': row[7],
                    'availability_impact': row[8],
                    'primary_cwe': row[9],
                    'exploit_available': row[10],
                    'severity': row[11],
                    'attack_type': row[12],
                    'days_since_publication': row[13]
                })
            
            # Save to file
            output_path = Path(output_file)
            output_path.parent.mkdir(parents=True, exist_ok=True)
            
            with open(output_path, 'w') as f:
                json.dump(ml_dataset, f, indent=2)
            
            logger.info(f" Exported {len(ml_dataset):,} CVEs to {output_file}")
            logger.info(f"   File size: {output_path.stat().st_size / 1024 / 1024:.2f} MB")
            
            return output_path
            
        except Exception as e:
            logger.error(f"Export failed: {e}")
            return None


# Usage example
if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    
    collector = NVDBulkCollector(api_key="d21532ed-4d82-42a6-bfcd-e313fb8c664e")
    
    # Collect ALL CVEs from 2010 to present (15+ years = ~300,000 CVEs)
    total_cves = collector.collect_all_cves_by_year(start_year=2010)
    
    # Get statistics
    stats = collector.get_training_statistics()
    
    # Export for ML training
    collector.export_for_ml_training()
    
    print(f"\n Collection complete: {total_cves:,} CVEs ready for training!")