import numpy as np
import logging
from datetime import datetime
from config.database import get_db_manager
from scipy import stats
from collections import deque

logger = logging.getLogger(__name__)

class DriftDetector:
    """Fixed drift detector that tracks ACTUAL changes over time"""

    def __init__(self, window_size=20):
        self.db = get_db_manager()
        self.window_size = window_size

        # Separate windows for different metrics
        self.vulnerability_history = []
        self.service_history = []
        self.threat_history = []

        # Running averages (not full windows)
        self.vuln_running_avg = None
        self.service_running_avg = None
        self.threat_running_avg = None

        self.drift_history = []
        self.samples_processed = 0
        
        logger.info(f" DriftDetector initialized with window_size={window_size}")
        logger.info(f" Initial drift_history size: {len(self.drift_history)}")

    def compute_drift(self, current_state):
        """
        FIXED: Detect drift by tracking meaningful changes
        """
        try:
            logger.info(f"{'='*60}")
            logger.info(f" compute_drift CALLED - Attempt #{self.samples_processed + 1}")
            logger.info(f" Current drift_history size BEFORE adding: {len(self.drift_history)}")
            logger.info(f"{'='*60}")
            
            logger.debug(f"Current state type: {type(current_state)}")
            logger.debug(f"Current state keys: {current_state.keys() if isinstance(current_state, dict) else 'N/A'}")
            
            # Check if state is empty or None
            if not current_state:
                logger.error(f" EMPTY STATE received! Cannot extract metrics from: {current_state}")
                return {
                    'overall_drift': 0.0,
                    'severity': 'STABLE',
                    'drift_detected': False,
                    'reason': 'Empty state provided'
                }
            
            # Extract comprehensive metrics
            current_metrics = {
                'vulnerability_metrics': self._extract_vulnerability_metrics(current_state),
                'service_metrics': self._extract_service_metrics(current_state),
                'threat_metrics': self._extract_threat_metrics(current_state),
                'environment_metrics': self._extract_environment_metrics(current_state)
            }
            
            logger.info(f" Extracted metrics: {current_metrics}")
            
            # Add to history
            timestamp = datetime.now().isoformat()
            new_sample = {
                'timestamp': timestamp,
                'metrics': current_metrics
            }
            self.drift_history.append(new_sample)
            
            logger.info(f"Sample added to drift_history at {timestamp}")
            logger.info(f" drift_history length AFTER adding: {len(self.drift_history)} (max: {self.window_size})")
            
            if len(self.drift_history) > self.window_size:
                removed = self.drift_history.pop(0)
                logger.debug(f" Removed oldest sample from history: {removed['timestamp']}")
            
            self.samples_processed += 1
            logger.info(f" Total samples processed: {self.samples_processed}")
            
            # Need at least 2 samples to detect drift
            if len(self.drift_history) < 2:
                logger.warning(f" INSUFFICIENT SAMPLES for drift detection!")
                logger.warning(f"   Current: {len(self.drift_history)} samples")
                logger.warning(f"   Required: 2 samples minimum")
                logger.warning(f"   Action: Call compute_drift() again with new state data")
                logger.warning(f"   Tip: Make sure compute_drift() is called MULTIPLE times with DIFFERENT states")
                return {
                    'overall_drift': 0.0,
                    'severity': 'STABLE',
                    'drift_detected': False,
                    'reason': f'Insufficient samples: {len(self.drift_history)}/2'
                }
            
            logger.info(f" Computing drift from {len(self.drift_history)} samples")
            
            # Log historical comparison for debugging
            logger.info(f"{'='*60}")
            logger.info(f" DRIFT HISTORY SNAPSHOT:")
            for i, sample in enumerate(self.drift_history):
                logger.info(f"  Sample {i+1} [{sample['timestamp']}]:")
                for category, metrics in sample['metrics'].items():
                    logger.info(f"    {category}: {metrics}")
            logger.info(f"{'='*60}")
            
            # Calculate drift for each metric category
            vuln_drift = self._calculate_category_drift('vulnerability_metrics')
            logger.info(f" Vulnerability drift: {vuln_drift:.4f}")
            
            service_drift = self._calculate_category_drift('service_metrics')
            logger.info(f" Service drift: {service_drift:.4f}")
            
            threat_drift = self._calculate_category_drift('threat_metrics')
            logger.info(f" Threat drift: {threat_drift:.4f}")
            
            env_drift = self._calculate_category_drift('environment_metrics')
            logger.info(f" Environment drift: {env_drift:.4f}")
            
            # Weighted combination
            overall_drift = (
                0.35 * vuln_drift +
                0.25 * service_drift +
                0.30 * threat_drift +
                0.10 * env_drift
            )
            
            logger.info(f"{'='*60}")
            logger.info(f" OVERALL DRIFT CALCULATION:")
            logger.info(f"   (0.35 × {vuln_drift:.4f}) + (0.25 × {service_drift:.4f}) + (0.30 × {threat_drift:.4f}) + (0.10 × {env_drift:.4f})")
            logger.info(f"   = {0.35*vuln_drift:.4f} + {0.25*service_drift:.4f} + {0.30*threat_drift:.4f} + {0.10*env_drift:.4f}")
            logger.info(f"   = {overall_drift:.4f}")
            logger.info(f"{'='*60}")
            
            # Classify severity
            if overall_drift > 0.6:
                severity = 'CRITICAL'
            elif overall_drift > 0.4:
                severity = 'HIGH'
            elif overall_drift > 0.2:
                severity = 'MODERATE'
            else:
                severity = 'STABLE'
            
            logger.info(f"Severity classified as: {severity} (drift={overall_drift:.4f})")
            
            drift_analysis = {
                'timestamp': datetime.now().isoformat(),
                'overall_drift': float(overall_drift),
                'vulnerability_drift': float(vuln_drift),
                'service_drift': float(service_drift),
                'threat_drift': float(threat_drift),
                'environment_drift': float(env_drift),
                'severity': severity,
                'drift_detected': overall_drift > 0.3,
                'samples_processed': self.samples_processed
            }
            
            if overall_drift > 0.3:
                logger.warning(f" DRIFT DETECTED: {overall_drift:.3f} ({severity})")
            else:
                logger.debug(f"No drift detected: {overall_drift:.3f} < 0.3 threshold")
            
            return drift_analysis
            
        except Exception as e:
            logger.error(f"Drift detection error: {str(e)}", exc_info=True)
            return {'overall_drift': 0.0, 'severity': 'UNKNOWN', 'error': str(e)}


    def _calculate_category_drift(self, category_name):
        """
        Calculate drift for a specific metric category
        Compares recent window to older window
        """
        logger.debug(f"{'─'*60}")
        logger.debug(f" Calculating drift for: {category_name}")
        logger.debug(f"{'─'*60}")
        
        if len(self.drift_history) < 4:
            logger.warning(f" Not enough samples for {category_name} category drift")
            logger.warning(f"   Current: {len(self.drift_history)} samples")
            logger.warning(f"   Required: 4 samples minimum for category drift")
            logger.warning(f"   Returning: 0.0 drift (need more data)")
            return 0.0
        
        # Split history into older and recent
        mid = len(self.drift_history) // 2
        older_samples = self.drift_history[:mid]
        recent_samples = self.drift_history[mid:]
        
        logger.debug(f" {category_name}: Split {len(self.drift_history)} samples into:")
        logger.debug(f"   - Older half: {len(older_samples)} samples (indices 0-{mid-1})")
        logger.debug(f"   - Recent half: {len(recent_samples)} samples (indices {mid}-{len(self.drift_history)-1})")
        
        # Extract metrics
        older_metrics = [s['metrics'][category_name] for s in older_samples]
        recent_metrics = [s['metrics'][category_name] for s in recent_samples]
        
        logger.debug(f" {category_name} OLDER metrics:")
        for i, m in enumerate(older_metrics):
            logger.debug(f"   Sample {i+1}: {m}")
        
        logger.debug(f" {category_name} RECENT metrics:")
        for i, m in enumerate(recent_metrics):
            logger.debug(f"   Sample {i+1}: {m}")
        
        # Calculate drift for each sub-metric
        drift_scores = []
        
        # Get all metric keys
        all_keys = set()
        for m in older_metrics + recent_metrics:
            all_keys.update(m.keys())
        
        logger.debug(f"🔑 {category_name} analyzing keys: {sorted(all_keys)}")
        logger.debug(f"")
        
        for key in sorted(all_keys):  # Sort for consistent logging
            older_vals = [m.get(key, 0) for m in older_metrics]
            recent_vals = [m.get(key, 0) for m in recent_metrics]
            
            older_mean = np.mean(older_vals)
            recent_mean = np.mean(recent_vals)
            
            logger.debug(f"   '{key}':")
            logger.debug(f"     Older values:  {older_vals} to mean={older_mean:.4f}")
            logger.debug(f"     Recent values: {recent_vals} to mean={recent_mean:.4f}")
            
            # Normalized absolute difference
            if older_mean > 0:
                absolute_change = abs(recent_mean - older_mean)
                relative_change = absolute_change / (older_mean + 0.001)
                drift_score = min(1.0, relative_change)
                drift_scores.append(drift_score)
                
                change_direction = "↑" if recent_mean > older_mean else "↓"
                logger.debug(f"     Change: {change_direction} {absolute_change:.4f} (relative: {relative_change:.4f})")
                logger.debug(f"     Drift score: {drift_score:.4f}")
            else:
                if recent_mean > 0:
                    logger.debug(f"      Older mean is 0, recent={recent_mean:.4f} to NEW metric detected!")
                    logger.debug(f"     Skipping (cannot calculate relative change from 0)")
                else:
                    logger.debug(f"  Both means are 0 to NO CHANGE")
            logger.debug(f"")
        
        avg_drift = np.mean(drift_scores) if drift_scores else 0.0
        logger.debug(f"{'─'*60}")
        logger.debug(f" {category_name} SUMMARY:")
        logger.debug(f"   Individual drift scores: {[f'{s:.4f}' for s in drift_scores]}")
        logger.debug(f"   Average drift: {avg_drift:.4f}")
        logger.debug(f"{'─'*60}")
        logger.debug(f"")
        
        return avg_drift


    def _extract_environment_metrics(self, state):
        """Extract environment change metrics"""
        logger.debug("Extracting environment metrics...")
        
        open_ports = state.get('open_ports', [])
        services = state.get('services', [])
        frameworks = state.get('frameworks', [])
        security_headers = state.get('security_headers', {})
        waf_detected = state.get('waf_detected', False)
        
        missing_headers = sum(
            1 for v in security_headers.values()
            if v == 'Not Set'
        )
        
        metrics = {
            'open_ports_count': len(open_ports),
            'services_count': len(services),
            'frameworks_count': len(frameworks),
            'missing_headers_count': missing_headers,
            'waf_present': 1.0 if waf_detected else 0.0
        }
        
        logger.debug(f"Environment metrics: {metrics}")
        return metrics
        
    def _detect_drift_in_sequence(self, history):
        """
        FIX: Detect drift by comparing recent values to older values
        Works even with small sample sizes
        """
        logger.debug(f"_detect_drift_in_sequence called with {len(history)} samples")
        
        if len(history) < 2:
            logger.debug("Not enough history samples for drift detection")
            return 0.0

        try:
            # Split into two halves
            mid = len(history) // 2
            if mid < 1:
                logger.debug("Mid point < 1, returning 0.0")
                return 0.0

            older_half = history[:mid]
            recent_half = history[mid:]
            
            logger.debug(f"Split history: {len(older_half)} older, {len(recent_half)} recent")

            # Calculate mean vectors
            if len(older_half) == 0 or len(recent_half) == 0:
                logger.warning("Empty half detected")
                return 0.0

            # For each metric in the history dicts
            total_drift = 0.0
            metric_count = 0

            if isinstance(history[0], dict):
                metrics = list(history[0].keys())
                logger.debug(f"Metrics to analyze: {metrics}")
                
                for metric in metrics:
                    older_vals = [h.get(metric, 0) for h in older_half if isinstance(h, dict)]
                    recent_vals = [h.get(metric, 0) for h in recent_half if isinstance(h, dict)]

                    if len(older_vals) > 0 and len(recent_vals) > 0:
                        older_mean = np.mean(older_vals)
                        recent_mean = np.mean(recent_vals)
                        
                        logger.debug(f"  {metric}: older={older_mean:.4f}, recent={recent_mean:.4f}")

                        if older_mean > 0:
                            change = abs(recent_mean - older_mean) / (older_mean + 0.001)
                            drift_contrib = min(1.0, change)
                            total_drift += drift_contrib
                            metric_count += 1
                            logger.debug(f"    change={change:.4f}, drift_contrib={drift_contrib:.4f}")
                        else:
                            logger.debug(f"    older_mean is 0, skipping")
                    else:
                        logger.debug(f"  {metric}: insufficient values")

            final_drift = total_drift / max(metric_count, 1)
            logger.debug(f"Final drift: {total_drift:.4f} / {metric_count} = {final_drift:.4f}")
            return final_drift

        except Exception as e:
            logger.error(f"Drift calculation error: {str(e)}", exc_info=True)
            return 0.0

    def _extract_vulnerability_metrics(self, state):
        """Extract vulnerability metrics"""
        logger.debug("Extracting vulnerability metrics...")
        
        if isinstance(state, dict):
            critical = state.get('critical_count', 0)
            high = state.get('high_count', 0)
            medium = state.get('medium_count', 0)
            cves = state.get('recent_cves', 0)
            avg_cvss = self._calculate_avg_cvss(state)
            
            metrics = {
                'critical': critical,
                'high': high,
                'medium': medium,
                'cves_total': cves,
                'avg_cvss': avg_cvss
            }
            logger.debug(f"Vulnerability metrics: {metrics}")
            return metrics
        
        logger.warning("State is not a dict, returning zeros for vulnerability metrics")
        return {'critical': 0, 'high': 0, 'medium': 0, 'cves_total': 0, 'avg_cvss': 0}

    def _extract_service_metrics(self, state):
        """Extract service metrics"""
        logger.debug("Extracting service metrics...")
        
        if isinstance(state, dict):
            services = state.get('services', [])
            open_ports = state.get('open_ports', 0)
            
            web_services_count = sum(1 for s in services if 'http' in str(s).lower()) if isinstance(services, list) else 0
            
            metrics = {
                'service_count': len(services) if isinstance(services, list) else 0,
                'open_ports': open_ports if isinstance(open_ports, int) else 0,
                'web_services': web_services_count
            }
            logger.debug(f"Service metrics: {metrics}")
            return metrics
        
        logger.warning("State is not a dict, returning zeros for service metrics")
        return {'service_count': 0, 'open_ports': 0, 'web_services': 0}

    def _extract_threat_metrics(self, state):
        """Extract threat metrics"""
        logger.debug("Extracting threat metrics...")
        
        if isinstance(state, dict):
            high_count = state.get('high_count', 0)
            cves = state.get('recent_cves', 0)
            critical_count = state.get('critical_count', 0)
            
            threat_score = min(1.0, (critical_count * 0.3 + high_count * 0.15) / 10.0)
            
            metrics = {
                'high_severity': high_count,
                'cves': cves,
                'threat_score': threat_score
            }
            logger.debug(f"Threat metrics: {metrics}")
            return metrics
        
        logger.warning("State is not a dict, returning zeros for threat metrics")
        return {'high_severity': 0, 'cves': 0, 'threat_score': 0}

    def _calculate_avg_cvss(self, state):
        """Calculate average CVSS from vulnerability counts"""
        critical = state.get('critical_count', 0)
        high = state.get('high_count', 0)
        medium = state.get('medium_count', 0)
        total = critical + high + medium

        logger.debug(f"Calculating avg CVSS: critical={critical}, high={high}, medium={medium}, total={total}")

        if total == 0:
            logger.debug("Total vulnerabilities is 0, returning 0.0 CVSS")
            return 0.0

        # Rough CVSS average
        weighted_score = (critical * 9.0 + high * 7.0 + medium * 5.0) / total
        final_score = min(10.0, weighted_score)
        
        logger.debug(f"Weighted CVSS score: {weighted_score:.2f}, final: {final_score:.2f}")
        return final_score

    def _store_drift_event(self, drift_analysis):
        """Store drift event"""
        try:
            logger.debug(f"Storing drift event: {drift_analysis}")
            query = """
            INSERT INTO drift_events
            (timestamp, overall_drift, vulnerability_drift, service_drift,
             threat_drift, severity, drift_detected)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            """
            params = (
                drift_analysis['timestamp'],
                drift_analysis['overall_drift'],
                drift_analysis['vulnerability_drift'],
                drift_analysis['service_drift'],
                drift_analysis['threat_drift'],
                drift_analysis['severity'],
                drift_analysis['drift_detected']
            )
            self.db.execute_query(query, params)
            logger.info("Drift event stored successfully")
        except Exception as e:
            logger.warning(f"Could not store drift: {str(e)}")

    def get_last_drift(self):
        """Get most recent drift analysis"""
        if self.drift_history:
            last_drift = self.drift_history[-1]
            logger.debug(f"Returning last drift: {last_drift}")
            return last_drift
        logger.debug("No drift history available")
        return {'overall_drift': 0.0, 'severity': 'UNKNOWN'}

    def reset(self):
        """Reset detector"""
        logger.info("Resetting drift detector...")
        logger.debug(f"Before reset: {len(self.drift_history)} samples in history")
        
        self.vulnerability_history.clear()
        self.service_history.clear()
        self.threat_history.clear()
        self.drift_history.clear()
        self.samples_processed = 0
        
        logger.info("Drift detector reset complete")