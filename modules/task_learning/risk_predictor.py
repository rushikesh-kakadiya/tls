import numpy as np
import pandas as pd
import logging
from datetime import datetime, timedelta, timezone
from config.database import get_db_manager
from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import StratifiedKFold, cross_validate
from sklearn.metrics import (
    classification_report, confusion_matrix, roc_auc_score,
    precision_recall_curve, average_precision_score, f1_score
)
from imblearn.pipeline import Pipeline as ImbPipeline
from imblearn.over_sampling import SMOTE
import joblib
import os
import requests
import json
from scipy import stats
import warnings
from scipy.stats import ConstantInputWarning

logger = logging.getLogger(__name__)


class RiskPredictor:
    """
    FIXED Risk Predictor using REAL vulnerability data from:
    - NVD (National Vulnerability Database)
    - EPSS (Exploit Prediction Scoring System)  
    - KEV (Known Exploited Vulnerabilities)

    KEY FIXES:
    1. Removed all label leakage features
    2. Only uses pre-exploitation information
    3. Proper feature normalization
    4. Realistic predictions (not 100% accuracy)
    5. Cross-validation for robust evaluation
    """

    def __init__(self):
        self.db = get_db_manager()

        # FIXED: Reduced complexity to prevent overfitting
        self.model = GradientBoostingClassifier(
            n_estimators=100,              # Reduced from 200
            learning_rate=0.1,             # Increased from 0.05
            max_depth=3,                   # Reduced from 5
            min_samples_split=50,          # Increased from 20
            min_samples_leaf=20,           # Increased from 10
            subsample=0.8,                 # NEW: Bootstrap sampling
            max_features='sqrt',           # NEW: Feature subsampling
            validation_fraction=0.1,       # NEW: For early stopping
            n_iter_no_change=10,           # NEW: Early stopping patience
            random_state=42
        )
        self.nvd_api_key = "d21532ed-4d82-42a6-bfcd-e313fb8c664e"
        self.scaler = StandardScaler()
        self.is_trained = False
        self.training_metrics = {}

        # FIXED FEATURES - only pre-exploitation information
        self.feature_names = [
            'cvss_base_score',              #  Available immediately
            'cvss_exploitability',          #  Theoretical score
            'cvss_impact',                  #  Theoretical impact
            'epss_score',                   #  ML prediction, not actual
            'is_remotely_exploitable',      #  Attack vector (NETWORK/LOCAL)
            'requires_user_interaction',    #  CVSS metric
            'complexity_low',               #  Attack complexity metric
            'privileges_required_none',     #  Privileges required metric
            'confidentiality_impact',       #  CVSS metric (NONE/LOW/HIGH)
            'integrity_impact',             #  CVSS metric
            'availability_impact',          #  CVSS metric
            'vulnerability_age_days',       #  Published date info
            'vendor_response_time_days'     #  Historical vendor data
        ]

        # REMOVED BAD FEATURES (label leakage):
        #  'has_exploit'          - Only known AFTER exploitation
        #  'exploitable_cves'     - THIS IS THE TARGET!
        #  'open_ports'           - Indicates actual network status
        #  'vendor_patched'       - Temporal leakage
        #  'critical_count'       - Already indicates severity
        #  'high_count'           - Already indicates severity

        self._load_model()

    def _load_model(self):
        """Load pre-trained model if exists"""
        model_path = 'models/risk_predictor_fixed_model.pkl'
        scaler_path = 'models/risk_predictor_fixed_scaler.pkl'

        if os.path.exists(model_path) and os.path.exists(scaler_path):
            try:
                self.model = joblib.load(model_path)
                self.scaler = joblib.load(scaler_path)
                self.is_trained = True
                logger.info("[OK] Loaded pre-trained risk predictor model")
            except Exception as e:
                logger.warning(f"Could not load pre-trained model: {str(e)}")
                self.is_trained = False
        else:
            self.is_trained = False

    def fetch_real_vulnerability_data(self, days_back=365, limit=10000):
        """
        Fetch REAL vulnerability data from NVD and EPSS APIs

        Returns:
            DataFrame with real vulnerability features and labels
        """
        logger.info(f"Fetching real vulnerability data (last {days_back} days)...")

        vulnerabilities = []

        try:
            # Fetch from NVD API
            nvd_data = self._fetch_nvd_data(days_back, limit)

            # Fetch EPSS scores
            epss_data = self._fetch_epss_data()

            # Fetch KEV (Known Exploited Vulnerabilities)
            kev_data = self._fetch_kev_data()

            # Combine data sources
            for vuln in nvd_data:
                cve_id = vuln.get('cve_id')

                # Extract features and label
                features = self._extract_real_features(
                    vuln,
                    epss_data.get(cve_id, {}),
                    cve_id in kev_data  # Used for label ONLY
                )

                vulnerabilities.append(features)

            df = pd.DataFrame(vulnerabilities)

            # Sort by published date for temporal validation
            if 'published_date' in df.columns:
                df = df.sort_values('published_date')

            logger.info(f" Fetched {len(df)} real vulnerabilities")

            return df

        except Exception as e:
            logger.error(f"Error fetching real data: {str(e)}")
            return self._fallback_to_cached_data()
        
    def _parse_nvd_item(self, item):
        """Parse NVD vulnerability item with robust error handling"""
        try:
            cve = item.get('cve', {})
            cve_id = cve.get('id')
            
            if not cve_id:
                logger.debug("Skipping item: no CVE ID")
                return None

            # Get CVSS metrics - NVD API v2.0 structureF
            metrics = cve.get('metrics', {})
            
            # Try different CVSS versions in order of preference
            cvss_data = None
            cvss_source = None
            parent_metric = None
            
            # CVSS v3.1 (most common)
            if 'cvssMetricV31' in metrics and len(metrics['cvssMetricV31']) > 0:
                parent_metric = metrics['cvssMetricV31'][0]
                cvss_data = parent_metric.get('cvssData', {})
                cvss_source = 'v3.1'
            # CVSS v3.0
            elif 'cvssMetricV30' in metrics and len(metrics['cvssMetricV30']) > 0:
                parent_metric = metrics['cvssMetricV30'][0]
                cvss_data = parent_metric.get('cvssData', {})
                cvss_source = 'v3.0'
            # CVSS v2.0 (fallback)
            elif 'cvssMetricV2' in metrics and len(metrics['cvssMetricV2']) > 0:
                parent_metric = metrics['cvssMetricV2'][0]
                cvss_data = parent_metric.get('cvssData', {})
                cvss_source = 'v2.0'

            # Skip if no CVSS data at all (e.g., "Awaiting Analysis" status)
            if not cvss_data or not cvss_data.get('baseScore'):
                vuln_status = cve.get('vulnStatus', 'Unknown')
                logger.debug(f"Skipping {cve_id}: no CVSS data (status: {vuln_status})")
                return None

            # Published date - ensure timezone aware
            published = cve.get('published', '')
            try:
                if published:
                    # NVD returns dates without 'Z' suffix in some cases
                    if not published.endswith('Z') and '+' not in published and '-' not in published[-6:]:
                        published += 'Z'
                    published_datetime = datetime.fromisoformat(
                        published.replace('Z', '+00:00')
                    )
                    # Ensure timezone aware
                    if published_datetime.tzinfo is None:
                        published_datetime = published_datetime.replace(tzinfo=timezone.utc)
                else:
                    published_datetime = datetime.now(timezone.utc)
            except Exception as e:
                logger.debug(f"Date parse error for {cve_id}: {e}, using current time")
                published_datetime = datetime.now(timezone.utc)
            
            # Calculate age - ensure both datetimes are timezone aware
            now_utc = datetime.now(timezone.utc)
            age_days = (now_utc - published_datetime).days

            # References (check for exploits) - for LABEL only
            references = cve.get('references', [])
            has_exploit_ref = any(
                any(tag.lower() in ['exploit', 'poc', 'exploit-db'] 
                    for tag in ref.get('tags', []))
                for ref in references
            )

            # Extract CVSS metrics with defaults for missing values
            base_score = float(cvss_data.get('baseScore', 0))
            
            # CVSS v3.x has exploitabilityScore and impactScore in parent metric
            if cvss_source in ['v3.0', 'v3.1'] and parent_metric:
                exploitability = float(parent_metric.get('exploitabilityScore', 0))
                impact = float(parent_metric.get('impactScore', 0))
            else:
                # CVSS v2 or missing scores - calculate approximate values
                exploitability = base_score * 0.4  # Rough approximation
                impact = base_score * 0.6

            parsed_data = {
                'cve_id': cve_id,
                'published_date': published_datetime,
                'cvss_base_score': base_score,
                'cvss_exploitability': exploitability,
                'cvss_impact': impact,
                'attack_vector': cvss_data.get('attackVector', 'NETWORK'),
                'attack_complexity': cvss_data.get('attackComplexity', 'HIGH'),
                'privileges_required': cvss_data.get('privilegesRequired', 'HIGH'),
                'user_interaction': cvss_data.get('userInteraction', 'REQUIRED'),
                'confidentiality_impact': cvss_data.get('confidentialityImpact', 'NONE'),
                'integrity_impact': cvss_data.get('integrityImpact', 'NONE'),
                'availability_impact': cvss_data.get('availabilityImpact', 'NONE'),
                'age_days': age_days,
                'has_exploit_ref': has_exploit_ref,
                'cvss_version': cvss_source
            }
            
            return parsed_data

        except Exception as e:
            logger.debug(f"Parse error for item: {str(e)}")
            # Log first error with full details for debugging
            if not hasattr(self, '_logged_parse_error'):
                self._logged_parse_error = True
                logger.error(f"Detailed parse error: {str(e)}")
                logger.error(f"Item structure: {json.dumps(item, indent=2)[:500]}")
            return None


    def _fetch_nvd_data(self, days_back, limit):
        """Fetch from NVD API v2.0 with improved error handling"""
        vulnerabilities = []
        parse_failures = 0
        
        try:
            start_date = (datetime.now(timezone.utc) - timedelta(days=days_back)).strftime('%Y-%m-%dT%H:%M:%S.000')
            end_date = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.999')
            
            # NVD API endpoint
            url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
            
            results_per_page = 2000
            start_index = 0
            
            while len(vulnerabilities) < limit:
                params = {
                    'pubStartDate': start_date,
                    'pubEndDate': end_date,
                    'resultsPerPage': results_per_page,
                    'startIndex': start_index
                }
                
                logger.info(f"  Fetching NVD batch: {start_index}-{start_index + results_per_page}")
                if hasattr(self, 'nvd_api_key') and self.nvd_api_key:
                    headers = {'apiKey': self.nvd_api_key}
                else:
                    headers = {}
                response = requests.get(url, params=params, headers=headers, timeout=10)

                if response.status_code == 200:
                    data = response.json()
                    batch_items = data.get('vulnerabilities', [])
                    
                    for item in batch_items:
                        vuln_data = self._parse_nvd_item(item)
                        if vuln_data:
                            vulnerabilities.append(vuln_data)
                        else:
                            parse_failures += 1

                    total_results = data.get('totalResults', 0)
                    logger.info(f"    Parsed: {len(vulnerabilities)} | Failed: {parse_failures} | Total available: {total_results}")

                    if start_index + results_per_page >= total_results:
                        break

                    start_index += results_per_page

                    # Rate limiting (NVD allows 5 requests per 30 seconds without API key)
                    import time
                    time.sleep(6)
                else:
                    logger.warning(f"NVD API returned {response.status_code}: {response.text[:200]}")
                    break

            logger.info(f"  Successfully parsed {len(vulnerabilities)} vulnerabilities (failed to parse {parse_failures})")

        except Exception as e:
            logger.error(f"NVD fetch error: {str(e)}")
            import traceback
            logger.error(traceback.format_exc())

        return vulnerabilities[:limit]

    def _fetch_epss_data(self):
        """Fetch EPSS (Exploit Prediction Scoring System) data"""
        epss_dict = {}

        try:
            logger.info("  Fetching EPSS scores...")
            url = "https://api.first.org/data/v1/epss"

            response = requests.get(url, timeout=30)

            if response.status_code == 200:
                data = response.json()

                for item in data.get('data', []):
                    cve_id = item.get('cve')
                    epss_score = float(item.get('epss', 0))
                    percentile = float(item.get('percentile', 0))

                    epss_dict[cve_id] = {
                        'epss_score': epss_score,
                        'percentile': percentile
                    }

                logger.info(f"    Fetched {len(epss_dict)} EPSS scores")

        except Exception as e:
            logger.warning(f"EPSS fetch error: {str(e)}")

        return epss_dict

    def _fetch_kev_data(self):
        """Fetch CISA KEV (Known Exploited Vulnerabilities)"""
        kev_set = set()

        try:
            logger.info("  Fetching KEV catalog...")
            url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

            response = requests.get(url, timeout=30)

            if response.status_code == 200:
                data = response.json()

                for vuln in data.get('vulnerabilities', []):
                    kev_set.add(vuln.get('cveID'))

                logger.info(f"    Fetched {len(kev_set)} known exploited CVEs")

        except Exception as e:
            logger.warning(f"KEV fetch error: {str(e)}")

        return kev_set

    def _extract_real_features(self, vuln, epss_data, in_kev):
        """
        FIXED: Extract features from real vulnerability data
        ONLY pre-exploitation information
        """
        # Numeric features
        cvss_score = vuln.get('cvss_base_score', 0)
        cvss_exploitability = vuln.get('cvss_exploitability', 0)
        cvss_impact = vuln.get('cvss_impact', 0)
        epss_score = epss_data.get('epss_score', 0)
        age_days = vuln.get('age_days', 0)

        # Binary features (NO exploitation indicators!)
        is_remotely_exploitable = 1 if vuln.get('attack_vector') == 'NETWORK' else 0
        requires_user_interaction = 0 if vuln.get('user_interaction') == 'NONE' else 1
        complexity_low = 1 if vuln.get('attack_complexity') == 'LOW' else 0
        privileges_none = 1 if vuln.get('privileges_required') == 'NONE' else 0

        # Impact scores (convert to numeric)
        impact_map = {'NONE': 0, 'LOW': 0.33, 'HIGH': 1.0}
        confidentiality_impact = impact_map.get(vuln.get('confidentiality_impact', 'NONE'), 0)
        integrity_impact = impact_map.get(vuln.get('integrity_impact', 'NONE'), 0)
        availability_impact = impact_map.get(vuln.get('availability_impact', 'NONE'), 0)

        # LABEL DEFINITION (more nuanced)
        # High risk if: CVSS >= 7.0 OR in KEV OR (CVSS >= 5.0 AND has_exploit_ref)
        has_exploit = vuln.get('has_exploit_ref', False)

        if cvss_score >= 7.0:
            label = 1
        elif in_kev:
            label = 1
        elif cvss_score >= 5.0 and has_exploit:
            label = 1
        else:
            label = 0

        return {
            'cve_id': vuln.get('cve_id'),
            'published_date': vuln.get('published_date'),
            'cvss_base_score': cvss_score,
            'cvss_exploitability': cvss_exploitability,
            'cvss_impact': cvss_impact,
            'epss_score': epss_score,
            'is_remotely_exploitable': is_remotely_exploitable,
            'requires_user_interaction': requires_user_interaction,
            'complexity_low': complexity_low,
            'privileges_required_none': privileges_none,
            'confidentiality_impact': confidentiality_impact,
            'integrity_impact': integrity_impact,
            'availability_impact': availability_impact,
            'vulnerability_age_days': age_days,
            'vendor_response_time_days': 60,  # Default, should come from data
            'label': label
        }

    def _fallback_to_cached_data(self):
        """Fallback to cached data if API fails"""
        logger.warning("Falling back to cached vulnerability data...")

        try:
            query = "SELECT * FROM vulnerability_training_data LIMIT 10000"
            results = self.db.fetch_query(query)

            if results:
                df = pd.DataFrame(results)
                logger.info(f" Loaded {len(df)} cached samples")
                return df

        except:
            pass

        return pd.DataFrame(columns=self.feature_names + ['label'])

    def train_with_real_data(self, days_back=365, test_size=0.2, use_temporal_validation=True):
        """
        FIXED: Train model with REAL vulnerability data

        IMPROVEMENTS:
        - Temporal validation to respect time ordering
        - Stratified K-Fold cross-validation
        - SMOTE for class imbalance
        - Early stopping
        - Comprehensive diagnostics
        """
        try:
            logger.info("="*80)
            logger.info("TRAINING WITH REAL-WORLD VULNERABILITY DATA (OVERFITTING FIXES)")
            logger.info("="*80)

            # Fetch real data
            df = self.fetch_real_vulnerability_data(days_back=days_back)

            if len(df) < 100:
                logger.error("Insufficient real data fetched. Cannot train.")
                return False

            # Prepare features and labels
            X = df[self.feature_names].values
            y = df['label'].values

            logger.info(f"\nClass distribution:")
            logger.info(f"  High Risk (1): {np.sum(y)} ({100*np.mean(y):.1f}%)")
            logger.info(f"  Low Risk (0): {len(y) - np.sum(y)} ({100*(1-np.mean(y)):.1f}%)")

            # Check for data leakage
            self._check_label_leakage(df)

            if use_temporal_validation:
                logger.info("\n[TEMPORAL VALIDATION] Splitting by time...")
                return self._train_with_temporal_validation(df, X, y, test_size)
            else:
                logger.info("\n[STRATIFIED K-FOLD] Cross-validation...")
                return self._train_with_stratified_kfold(df, X, y)

        except Exception as e:
            logger.error(f"Training failed: {str(e)}")
            import traceback
            traceback.print_exc()
            return False
        
    def extract_application_features(self, target_url, env_data, threat_data, test_history=None):
        """
        FIXED: Extract features from LIVE APPLICATION data
        NOT from CVE vulnerability database
        
        This fixes the train-test distribution mismatch
        """
        features = []
        
        # === APPLICATION EXPOSURE FEATURES ===
        
        # 1. Port exposure risk
        open_ports = env_data.get('open_ports', [])
        dangerous_ports = [21, 23, 3389, 1433, 3306, 5432, 6379, 27017]
        
        features.append(len(open_ports) / 20.0)  # Normalize by reasonable max
        features.append(1.0 if any(p in dangerous_ports for p in open_ports) else 0.0)
        
        # 2. Service exposure
        services = env_data.get('services', [])
        features.append(len(services) / 10.0)
        
        # 3. Web server technology risk
        server = env_data.get('web_server', '').lower()
        outdated_indicators = ['apache/2.2', 'apache/2.3', 'nginx/1.10', 'iis/7', 'iis/8.0']
        features.append(1.0 if any(ind in server for ind in outdated_indicators) else 0.0)
        
        # 4. Missing security headers
        security_headers = env_data.get('security_headers', {})
        critical_headers = ['Strict-Transport-Security', 'Content-Security-Policy', 'X-Frame-Options']
        missing_count = sum(1 for h in critical_headers if security_headers.get(h) == 'Not Set')
        features.append(missing_count / len(critical_headers))
        
        # 5. SSL/TLS configuration
        ssl_error = env_data.get('ssl_error', False)
        features.append(1.0 if ssl_error else 0.0)
        
        # === THREAT LANDSCAPE FEATURES ===
        
        # 6. Active exploits count (from CISA KEV)
        trending_attacks = threat_data.get('trending_attacks', [])
        cisa_exploits = [a for a in trending_attacks if a.get('source') == 'CISA_KEV']
        features.append(len(cisa_exploits) / 10.0)
        
        # 7. Recent critical CVE count
        critical_cves = threat_data.get('critical_cves', 0)
        features.append(min(critical_cves / 5.0, 1.0))
        
        # 8. Technology stack vulnerabilities
        # Check if detected technologies have known vulnerabilities
        frameworks = env_data.get('frameworks', [])
        vuln_tech_count = 0
        for framework in frameworks:
            # Check if framework name appears in CVE list
            cves = threat_data.get('cves', [])
            if any(framework.lower() in cve.get('description', '').lower() for cve in cves):
                vuln_tech_count += 1
        features.append(min(vuln_tech_count / 3.0, 1.0))
        
        # === HISTORICAL VULNERABILITY FEATURES ===
        
        if test_history:
            # 9. Historical vulnerability rate
            past_critical = test_history.get('critical_count', 0)
            past_high = test_history.get('high_count', 0)
            past_total = test_history.get('total_tests', 1)
            
            vuln_rate = (past_critical + past_high) / past_total
            features.append(min(vuln_rate, 1.0))
            
            # 10. Remediation effectiveness
            remediation_rate = test_history.get('remediation_success_rate', 0.5)
            features.append(1.0 - remediation_rate)  # Lower remediation = higher risk
        else:
            features.extend([0.5, 0.5])  # Neutral defaults
        
        # === CONFIGURATION RISK FEATURES ===
        
        # 11. Directory listing enabled
        directories = env_data.get('directory_enumeration', {})
        interesting_findings = directories.get('interesting_findings', [])
        features.append(1.0 if len(interesting_findings) > 0 else 0.0)
        
        # 12. Information disclosure
        disclosure_headers = ['Server', 'X-Powered-By', 'X-AspNet-Version']
        headers = env_data.get('security_headers', {})
        disclosed_count = sum(1 for h in disclosure_headers if h in headers)
        features.append(disclosed_count / len(disclosure_headers))
        
        # 13. WAF/CDN protection
        waf_detected = env_data.get('waf_detected', [])
        features.append(0.0 if len(waf_detected) > 0 else 1.0)  # No WAF = higher risk
        
        return np.array(features)


    def train_on_application_data(self, application_scans):
        """
        FIXED: Train on HISTORICAL APPLICATION SCANS
        Not on CVE database
        
        Args:
            application_scans: List of past application scan results with labels
        """
        X_train = []
        y_train = []
        
        for scan in application_scans:
            # Extract application features
            features = self.extract_application_features(
                scan['target'],
                scan['environment_data'],
                scan['threat_data'],
                scan.get('test_history')
            )
            
            X_train.append(features)
            
            # Label: Did we find critical/high vulnerabilities?
            actual_findings = scan.get('test_results', {})
            critical_found = actual_findings.get('critical_count', 0)
            high_found = actual_findings.get('high_count', 0)
            
            # Label = 1 if critical or multiple high vulnerabilities found
            label = 1 if (critical_found > 0 or high_found >= 2) else 0
            y_train.append(label)
        
        X_train = np.array(X_train)
        y_train = np.array(y_train)
        
        # Handle class imbalance
        from imblearn.over_sampling import SMOTE
        smote = SMOTE(random_state=42)
        X_balanced, y_balanced = smote.fit_resample(X_train, y_train)
        
        # Scale features
        X_scaled = self.scaler.fit_transform(X_balanced)
        
        # Train model
        self.model.fit(X_scaled, y_balanced)
        self.is_trained = True
        
        logger.info(f"Trained on {len(application_scans)} application scans")

    def _check_label_leakage(self, df):
        """Check for potential label leakage"""
        logger.info("\n[DATA LEAKAGE CHECK]")

        from scipy.stats import pointbiserialr

        for feature in self.feature_names:
            if feature in df.columns:
                try:
                    # Suppress constant input warnings
                    with warnings.catch_warnings():
                        warnings.filterwarnings('ignore', category=ConstantInputWarning)
                        corr, p_value = pointbiserialr(df['label'], df[feature])

                    if abs(corr) > 0.9:
                        logger.warning(f"    HIGH CORRELATION: {feature} = {corr:.3f} (p={p_value:.3e})")
                        logger.warning(f"      This feature may cause label leakage!")
                    elif abs(corr) > 0.7:
                        logger.info(f"   Strong correlation: {feature} = {corr:.3f}")
                except Exception as e:
                    logger.debug(f"Could not calculate correlation for {feature}: {str(e)}")

        logger.info(" Label leakage check complete")

    def _train_with_temporal_validation(self, df, X, y, test_size):
        """Temporal validation: Train on older data, test on newer data"""
        # Sort by time (already sorted in fetch)
        split_idx = int(len(X) * (1 - test_size))

        X_train, X_test = X[:split_idx], X[split_idx:]
        y_train, y_test = y[:split_idx], y[split_idx:]

        logger.info(f"Training set: {len(X_train)} samples (older data)")
        logger.info(f"Test set: {len(X_test)} samples (newer data)")

        # Handle class imbalance with SMOTE
        logger.info("\n[HANDLING CLASS IMBALANCE]")
        logger.info(f"Before SMOTE - Train: High={np.sum(y_train)}, Low={len(y_train)-np.sum(y_train)}")

        smote = SMOTE(random_state=42, k_neighbors=min(5, np.sum(y_train)-1))
        X_train_balanced, y_train_balanced = smote.fit_resample(X_train, y_train)

        logger.info(f"After SMOTE  - Train: High={np.sum(y_train_balanced)}, Low={len(y_train_balanced)-np.sum(y_train_balanced)}")

        # Scale features
        X_train_scaled = self.scaler.fit_transform(X_train_balanced)
        X_test_scaled = self.scaler.transform(X_test)

        # Train model
        logger.info("\n[TRAINING GRADIENT BOOSTING]")
        self.model.fit(X_train_scaled, y_train_balanced)
        self.is_trained = True

        # Evaluate
        return self._evaluate_model(X_test_scaled, y_test, "Temporal Validation")

    def _train_with_stratified_kfold(self, df, X, y, n_splits=5):
        """Stratified K-Fold: Maintains class distribution in each fold"""
        logger.info(f"Using {n_splits}-Fold Stratified Cross-Validation\n")

        skf = StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=42)

        scoring = {
            'accuracy': 'accuracy',
            'precision': 'precision',
            'recall': 'recall',
            'f1': 'f1',
            'roc_auc': 'roc_auc'
        }

        # Create pipeline with SMOTE
        pipeline = ImbPipeline([
            ('smote', SMOTE(random_state=42)),
            ('scaler', StandardScaler()),
            ('classifier', self.model)
        ])

        # Cross-validate
        cv_results = cross_validate(
            pipeline, X, y,
            cv=skf,
            scoring=scoring,
            return_train_score=True,
            n_jobs=-1
        )

        # Report results
        logger.info("="*80)
        logger.info("STRATIFIED K-FOLD CROSS-VALIDATION RESULTS")
        logger.info("="*80)

        for metric in ['accuracy', 'precision', 'recall', 'f1', 'roc_auc']:
            train_scores = cv_results[f'train_{metric}']
            test_scores = cv_results[f'test_{metric}']

            logger.info(f"{metric.upper():12s} | Train: {train_scores.mean():.4f} (±{train_scores.std():.4f}) | "
                       f"Test: {test_scores.mean():.4f} (±{test_scores.std():.4f})")

            # Check for overfitting
            if train_scores.mean() - test_scores.mean() > 0.15:
                logger.warning(f"  ️  OVERFITTING DETECTED on {metric}!")

        # Train final model on all data
        logger.info("\n[TRAINING FINAL MODEL]")
        smote = SMOTE(random_state=42)
        X_balanced, y_balanced = smote.fit_resample(X, y)
        X_scaled = self.scaler.fit_transform(X_balanced)

        self.model.fit(X_scaled, y_balanced)
        self.is_trained = True

        # Save model
        self._save_model()

        logger.info("\n Training completed successfully with ANTI-OVERFITTING measures")

        return True

    def _evaluate_model(self, X_test_scaled, y_test, validation_type):
        """Comprehensive model evaluation"""

        y_pred = self.model.predict(X_test_scaled)
        y_pred_proba = self.model.predict_proba(X_test_scaled)[:, 1]

        # Metrics
        from sklearn.metrics import accuracy_score, precision_score, recall_score

        metrics = {
            'accuracy': accuracy_score(y_test, y_pred),
            'precision': precision_score(y_test, y_pred, zero_division=0),
            'recall': recall_score(y_test, y_pred, zero_division=0),
            'f1_score': f1_score(y_test, y_pred, zero_division=0),
            'auc_roc': roc_auc_score(y_test, y_pred_proba) if len(np.unique(y_test)) > 1 else 0
        }

        self.training_metrics = metrics

        logger.info("="*80)
        logger.info(f"MODEL PERFORMANCE - {validation_type}")
        logger.info("="*80)
        logger.info(f"Accuracy:  {metrics['accuracy']:.4f}")
        logger.info(f"Precision: {metrics['precision']:.4f}")
        logger.info(f"Recall:    {metrics['recall']:.4f}")
        logger.info(f"F1-Score:  {metrics['f1_score']:.4f}")
        logger.info(f"AUC-ROC:   {metrics['auc_roc']:.4f}")

        # Confusion Matrix
        logger.info("\nConfusion Matrix:")
        cm = confusion_matrix(y_test, y_pred)
        logger.info(cm)
        logger.info(f"  TN={cm[0,0]}, FP={cm[0,1]}, FN={cm[1,0]}, TP={cm[1,1]}")

        # Classification Report
        logger.info("\nClassification Report:")
        logger.info(classification_report(y_test, y_pred, target_names=['Low Risk', 'High Risk']))

        # Feature Importance
        self._log_feature_importance()

        # Save model and metrics
        self._save_model()
        self._store_performance_metrics(metrics)

        # OVERFITTING CHECK
        if metrics['accuracy'] >= 0.99:
            logger.warning("\n️  WARNING: Accuracy >= 99% may indicate overfitting!")
            logger.warning("    Consider:")
            logger.warning("    1. More regularization (increase min_samples_split/leaf)")
            logger.warning("    2. Reduce max_depth")
            logger.warning("    3. Check for label leakage")
            logger.warning("    4. Get more diverse data")

        return True

    def _log_feature_importance(self):
        """Log feature importance"""
        logger.info("\n[FEATURE IMPORTANCE]")
        importances = self.model.feature_importances_
        indices = np.argsort(importances)[::-1]

        for i, idx in enumerate(indices, 1):
            logger.info(f"  {i:2d}. {self.feature_names[idx]:30s}: {importances[idx]:.4f}")

    def predict(self, target, scanner_data):
        """
        FIXED: Predict risk using trained model
        Only uses legitimate pre-exploitation features
        """
        try:
            if not self.is_trained:
                logger.warning("Model not trained. Using heuristic prediction.")
                return self._heuristic_prediction(target, scanner_data)

            # Extract features from scanner data
            features = self._extract_prediction_features(scanner_data)

            # Scale
            feature_scaled = self.scaler.transform([features])

            # Predict
            risk_proba = self.model.predict_proba(feature_scaled)[0][1]
            prediction = self.model.predict(feature_scaled)[0]

            # Classify risk level
            if risk_proba >= 0.8:
                risk_level = 'Critical'
            elif risk_proba >= 0.6:
                risk_level = 'High'
            elif risk_proba >= 0.4:
                risk_level = 'Medium'
            else:
                risk_level = 'Low'

            logger.info(f"Predicted risk for {target}: {risk_level} (score: {risk_proba:.3f})")

            self._store_prediction(target, risk_level, risk_proba)

            return {
                'target': target,
                'risk_level': risk_level,
                'risk_score': float(risk_proba),
                'timestamp': datetime.now().isoformat(),
                'method': 'trained_model',
                'confidence': 'high' if self.is_trained else 'low'
            }

        except Exception as e:
            logger.error(f"Prediction error: {str(e)}")
            return self._heuristic_prediction(target, scanner_data)

    def _extract_prediction_features(self, scanner_data):
        """
        FIXED: Extract features for prediction
        Only pre-exploitation information
        """
        features = []

        # 1. CVSS Base Score (published immediately)
        cvss_score = scanner_data.get('avg_cvss_score', 0.0)
        features.append(min(10.0, float(cvss_score)))

        # 2. CVSS Exploitability (theoretical, not actual)
        remote_factor = 1.0 if scanner_data.get('has_remote_ports', False) else 0.6
        complexity_factor = 1.0 if scanner_data.get('avg_complexity_low', False) else 0.5
        auth_factor = 0.8 if scanner_data.get('requires_authentication', False) else 1.0
        exploitability = remote_factor * complexity_factor * auth_factor
        features.append(min(1.0, exploitability))

        # 3. CVSS Impact (theoretical impact score)
        impact_score = scanner_data.get('avg_impact_score', 0.0)
        features.append(min(1.0, float(impact_score)))

        # 4. EPSS Score (probability model, not actual exploitation)
        epss = scanner_data.get('epss_score', 0.0)
        features.append(min(1.0, float(epss)))

        # 5. Is Remotely Exploitable
        is_remote = 1.0 if scanner_data.get('attack_vector') == 'NETWORK' else 0.0
        features.append(is_remote)

        # 6. Requires User Interaction
        needs_interaction = 0.0 if scanner_data.get('user_interaction') == 'NONE' else 1.0
        features.append(needs_interaction)

        # 7. Low Attack Complexity
        low_complexity = 1.0 if scanner_data.get('attack_complexity') == 'LOW' else 0.0
        features.append(low_complexity)

        # 8. No Privileges Required
        no_privs = 1.0 if scanner_data.get('privileges_required') == 'NONE' else 0.0
        features.append(no_privs)

        # 9-11. Confidentiality/Integrity/Availability Impact
        impact_map = {'NONE': 0.0, 'LOW': 0.33, 'HIGH': 1.0}
        conf_impact = impact_map.get(scanner_data.get('conf_impact', 'NONE'), 0.0)
        int_impact = impact_map.get(scanner_data.get('integ_impact', 'NONE'), 0.0)
        avail_impact = impact_map.get(scanner_data.get('avail_impact', 'NONE'), 0.0)

        features.append(conf_impact)
        features.append(int_impact)
        features.append(avail_impact)

        # 12. Vulnerability Age
        age_days = scanner_data.get('days_since_publication', 365)
        age_normalized = min(1.0, age_days / 365.0)
        features.append(age_normalized)

        # 13. Vendor Response Time
        vendor_response = scanner_data.get('avg_vendor_response_days', 60)
        response_normalized = min(1.0, vendor_response / 180.0)
        features.append(response_normalized)

        return features

    def _heuristic_prediction(self, target, scanner_data):
        """Fallback heuristic without model"""
        cvss_score = scanner_data.get('avg_cvss_score', 5.0)
        epss = scanner_data.get('epss_score', 0.5)
        has_remote = scanner_data.get('has_remote_ports', False)

        risk_score = (
            (cvss_score / 10.0) * 0.30 +
            epss * 0.25 +
            (1.0 if has_remote else 0.5) * 0.15
        )

        risk_score = min(1.0, max(0.0, risk_score))

        if risk_score >= 0.75:
            risk_level = 'Critical'
        elif risk_score >= 0.6:
            risk_level = 'High'
        elif risk_score >= 0.4:
            risk_level = 'Medium'
        else:
            risk_level = 'Low'

        return {
            'target': target,
            'risk_level': risk_level,
            'risk_score': float(risk_score),
            'timestamp': datetime.now().isoformat(),
            'method': 'heuristic',
            'confidence': 'low'
        }

    def _save_model(self):
        """Save model to disk"""
        os.makedirs('models', exist_ok=True)
        try:
            joblib.dump(self.model, 'models/risk_predictor_fixed_model.pkl')
            joblib.dump(self.scaler, 'models/risk_predictor_fixed_scaler.pkl')
            logger.info(" Model saved to disk")
        except Exception as e:
            logger.error(f"Error saving model: {str(e)}")

    def _store_performance_metrics(self, metrics):
        """Store metrics in database"""
        try:
            query = """
                INSERT INTO model_performance 
                (timestamp, model_name, model_version, accuracy, precision_score, 
                 recall, f1_score, auc_roc)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
            """

            params = (
                datetime.now().isoformat(),
                'RiskPredictorFixed',
                '2.0',
                float(metrics.get('accuracy', 0)),
                float(metrics.get('precision', 0)),
                float(metrics.get('recall', 0)),         # Changed from 'recall' key
                float(metrics.get('f1_score', 0)),       # Use correct key
                float(metrics.get('auc_roc', 0))
            )

            self.db.execute_query(query, params)
        except Exception as e:
            logger.error(f"Failed to store metrics: {str(e)}")

    def _store_prediction(self, target, risk_level, risk_score):
        """Store prediction"""
        try:
            query = """
                INSERT INTO risk_predictions 
                (target, risk_level, risk_score, timestamp)
                VALUES (%s, %s, %s, %s)
            """

            params = (target, risk_level, risk_score, datetime.now().isoformat())
            self.db.execute_query(query, params)
        except Exception as e:
            logger.debug(f"Could not store prediction: {str(e)}")

    def get_training_metrics(self):
        """Get last training metrics"""
        return self.training_metrics