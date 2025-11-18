import numpy as np
import logging
import asyncio
from datetime import datetime
from config.database import get_db_manager
from scipy import stats
from collections import deque
from typing import Dict, List, Optional
import json

logger = logging.getLogger(__name__)

class DriftDetector:
    """
    Enhanced drift detector with multi-sample collection and async support

    FIXES:
    - Collects multiple samples per target (not just 1)
    - Uses ALL detection methods (KS-test, ADWIN, DRIFTS, sequence analysis)
    - Async/await support for non-blocking operations
    - Per-target drift history tracking
    """

    def __init__(self, window_size=20):
        self.db = get_db_manager()
        self.window_size = window_size

        # Per-target drift history (FIX: track by target)
        self.drift_history_by_target = {}

        # Global drift history for cross-target analysis
        self.global_drift_history = []

        # Running statistics
        self.samples_processed = 0
        self._load_drift_history_from_db()

        logger.info(f" DriftDetector initialized with window_size={window_size}")
        logger.info(f" Multi-sample per-target tracking enabled")
        logger.info(f" Async support enabled")

    def _load_drift_history_from_db(self):
        """Load existing drift samples from database on startup"""
        try:
            query = """
                SELECT timestamp, target, metrics 
                FROM drift_history 
                ORDER BY timestamp DESC 
                LIMIT %s
            """
            # FIX: Fetch results from cursor
            cursor = self.db.execute_query(query, (self.window_size * 10,))
            results = cursor.fetchall() if cursor else []
            
            if results:
                for row in results:
                    timestamp, target, metrics_json = row
                    sample = {
                        'timestamp': timestamp.isoformat(),
                        'target': target,
                        'metrics': json.loads(metrics_json)
                    }
                    
                    # Add to target-specific history
                    if target not in self.drift_history_by_target:
                        self.drift_history_by_target[target] = []
                    self.drift_history_by_target[target].append(sample)
                    self.global_drift_history.append(sample)
                
                logger.info(f" Loaded {len(results)} historical drift samples")
                logger.info(f"   Targets: {list(self.drift_history_by_target.keys())}")
        except Exception as e:
            logger.warning(f"Could not load drift history: {str(e)}")

    async def compute_drift_async(self, current_state: Dict, target: Optional[str] = None) -> Dict:
        """Async version of drift computation"""
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(None, self.compute_drift, current_state, target)

    def compute_drift(self, current_state: Dict, target: Optional[str] = None) -> Dict:
        """
        FIXED: Detect drift with ALL detection methods and multi-sample support
        """
        try:
            target_key = target or 'global'

            logger.info(f"{'='*60}")
            logger.info(f"DRIFT DETECTION - Target: {target_key}")
            logger.info(f"   Sample #{self.samples_processed + 1}")
            logger.info(f"{'='*60}")

            # Initialize target history if needed
            if target_key not in self.drift_history_by_target:
                self.drift_history_by_target[target_key] = []
                logger.info(f" Initialized drift history for target: {target_key}")

            # Validate state
            if not current_state:
                logger.error(f" EMPTY STATE received for {target_key}")
                return self._empty_drift_result('Empty state provided')

            # Extract comprehensive metrics
            current_metrics = {
                'vulnerability_metrics': self._extract_vulnerability_metrics(current_state),
                'service_metrics': self._extract_service_metrics(current_state),
                'threat_metrics': self._extract_threat_metrics(current_state),
                'environment_metrics': self._extract_environment_metrics(current_state)
            }

            logger.info(f" Extracted metrics for {target_key}")

            # Create timestamped sample
            timestamp = datetime.now().isoformat()
            new_sample = {
                'timestamp': timestamp,
                'target': target_key,
                'metrics': current_metrics
            }

            # Add to target-specific history
            target_history = self.drift_history_by_target[target_key]
            target_history.append(new_sample)
            self.global_drift_history.append(new_sample)

            logger.info(f" Sample added: Target '{target_key}' now has {len(target_history)} samples")

            # Maintain window size
            if len(target_history) > self.window_size:
                target_history.pop(0)
            if len(self.global_drift_history) > self.window_size * 10:
                self.global_drift_history.pop(0)

            self.samples_processed += 1

            # Store sample to database (synchronously, avoid async mixing)
            self._store_drift_sample_sync(new_sample)

            # Check if enough samples
            if len(target_history) < 2:
                logger.warning(f" INSUFFICIENT SAMPLES: {len(target_history)}/2")
                return self._empty_drift_result(f'Insufficient samples: {len(target_history)}/2')

            logger.info(f"Running ALL 5 detection methods on {len(target_history)} samples")

            # Run ALL drift detection methods
            vuln_drift = self._calculate_category_drift('vulnerability_metrics', target_history)
            service_drift = self._calculate_category_drift('service_metrics', target_history)
            threat_drift = self._calculate_category_drift('threat_metrics', target_history)
            env_drift = self._calculate_category_drift('environment_metrics', target_history)

            category_drift = 0.35*vuln_drift + 0.25*service_drift + 0.30*threat_drift + 0.10*env_drift
            ks_drift = self._kolmogorov_smirnov_drift(target_history)
            adwin_drift = self._adwin_drift(target_history)
            drifts_drift = self._drifts_magnitude(target_history)
            sequence_drift = self._sequence_based_drift(target_history)

            # Ensemble
            overall_drift = (
                0.30 * category_drift +
                0.20 * ks_drift +
                0.20 * adwin_drift +
                0.15 * drifts_drift +
                0.15 * sequence_drift
            )

            logger.info(f" DRIFT ENSEMBLE:")
            logger.info(f"   Category: {category_drift:.4f}, KS: {ks_drift:.4f}, ADWIN: {adwin_drift:.4f}")
            logger.info(f"   DRIFTS: {drifts_drift:.4f}, Sequence: {sequence_drift:.4f}")
            logger.info(f"   OVERALL: {overall_drift:.4f}")

            severity = self._classify_severity(float(overall_drift))

            drift_analysis = {
                'timestamp': datetime.now().isoformat(),
                'target': target_key,
                'overall_drift': float(overall_drift),
                'category_drift': float(category_drift),
                'ks_drift': float(ks_drift),
                'adwin_drift': float(adwin_drift),
                'drifts_drift': float(drifts_drift),
                'sequence_drift': float(sequence_drift),
                'vulnerability_drift': float(vuln_drift),
                'service_drift': float(service_drift),
                'threat_drift': float(threat_drift),
                'environment_drift': float(env_drift),
                'severity': severity,
                'drift_detected': bool(overall_drift > 0.3),  # FIX: Convert to Python bool
                'samples_processed': self.samples_processed,
                'samples_in_window': len(target_history),
                'detection_methods_used': 5
            }

            self._store_drift_event(drift_analysis)

            if overall_drift > 0.3:
                logger.warning(f" DRIFT DETECTED: {overall_drift:.3f} ({severity})")
            else:
                logger.info(f" Stable: {overall_drift:.3f}")

            return drift_analysis

        except Exception as e:
            logger.error(f" Drift detection error: {str(e)}", exc_info=True)
            return {'overall_drift': 0.0, 'severity': 'UNKNOWN', 'error': str(e)}

    def _empty_drift_result(self, reason: str) -> Dict:
        return {
            'overall_drift': 0.0,
            'severity': 'STABLE',
            'drift_detected': False,
            'reason': reason,
            'samples_processed': self.samples_processed
        }

    def _classify_severity(self, drift_score: float) -> str:
        if drift_score > 0.7: return 'CRITICAL'
        elif drift_score > 0.5: return 'HIGH'
        elif drift_score > 0.3: return 'MODERATE'
        else: return 'STABLE'

    # ALL drift detection methods
    def _kolmogorov_smirnov_drift(self, history):
        if len(history) < 4: return 0.0
        mid = len(history) // 2
        older = np.array([self._flatten_metrics(h['metrics']) for h in history[:mid]])
        recent = np.array([self._flatten_metrics(h['metrics']) for h in history[mid:]])
        ks_scores = []
        for dim in range(older.shape[1]):
            try:
                ks_stat, _ = stats.ks_2samp(older[:, dim], recent[:, dim])
                ks_scores.append(ks_stat)
            except: pass
        return np.mean(ks_scores) if ks_scores else 0.0

    def _adwin_drift(self, history):
        if len(history) < 4: return 0.0
        series = [np.mean(self._flatten_metrics(h['metrics'])) for h in history]
        mid = len(series) // 2
        old_var, new_var = np.var(series[:mid]), np.var(series[mid:])
        return min(1.0, abs(new_var - old_var) / (old_var + 0.01))

    def _drifts_magnitude(self, history):
        if len(history) < 2: return 0.0
        first = np.array(self._flatten_metrics(history[0]['metrics']))
        last = np.array(self._flatten_metrics(history[-1]['metrics']))
        magnitude = np.linalg.norm(last - first)
        initial_mag = np.linalg.norm(first) + 0.01
        return min(1.0, magnitude / initial_mag)

    def _sequence_based_drift(self, history):
        if len(history) < 3: return 0.0
        vuln_series, svc_series, threat_series = [], [], []
        for h in history:
            m = h['metrics']
            vuln = m.get('vulnerability_metrics', {})
            vuln_series.append(vuln.get('critical',0)*3 + vuln.get('high',0)*2 + vuln.get('medium',0))
            svc_series.append(m.get('service_metrics', {}).get('service_count', 0))
            threat_series.append(m.get('threat_metrics', {}).get('threat_score', 0))

        drifts = []
        for series in [vuln_series, svc_series, threat_series]:
            if len(series) >= 3:
                x = np.arange(len(series))
                try:
                    slope, _ = np.polyfit(x, series, 1)
                    mean_val = np.mean(series) + 0.01
                    drifts.append(min(1.0, abs(slope) / mean_val))
                except: pass
        return np.mean(drifts) if drifts else 0.0

    def _flatten_metrics(self, metrics_dict):
        vector = []
        for cat in ['vulnerability_metrics', 'service_metrics', 'threat_metrics', 'environment_metrics']:
            if cat in metrics_dict:
                for val in metrics_dict[cat].values():
                    vector.append(float(val))
        return vector

    def _calculate_category_drift(self, category_name, history):
        if len(history) < 4: return 0.0
        mid = len(history) // 2
        older = [h['metrics'][category_name] for h in history[:mid]]
        recent = [h['metrics'][category_name] for h in history[mid:]]
        scores = []
        all_keys = set()
        for m in older + recent: all_keys.update(m.keys())
        for key in all_keys:
            old_vals = [m.get(key,0) for m in older]
            new_vals = [m.get(key,0) for m in recent]
            old_mean, new_mean = np.mean(old_vals), np.mean(new_vals)
            if old_mean > 0:
                scores.append(min(1.0, abs(new_mean - old_mean) / (old_mean + 0.001)))
        return np.mean(scores) if scores else 0.0

    # Metric extraction (unchanged from original)
    def _extract_vulnerability_metrics(self, state):
        if not isinstance(state, dict):
            return {'critical': 0, 'high': 0, 'medium': 0, 'cves_total': 0, 'avg_cvss': 0}
        return {
            'critical': state.get('critical_count', 0),
            'high': state.get('high_count', 0),
            'medium': state.get('medium_count', 0),
            'cves_total': state.get('recent_cves', 0),
            'avg_cvss': self._calculate_avg_cvss(state)
        }

    def _extract_service_metrics(self, state):
        if not isinstance(state, dict):
            return {'service_count': 0, 'open_ports': 0, 'web_services': 0}
        services = state.get('services', [])
        return {
            'service_count': len(services) if isinstance(services, list) else 0,
            'open_ports': len(state.get('open_ports', [])) if isinstance(state.get('open_ports'), list) else 0,
            'web_services': sum(1 for s in services if 'http' in str(s).lower()) if isinstance(services, list) else 0
        }

    def _extract_threat_metrics(self, state):
        if not isinstance(state, dict):
            return {'high_severity': 0, 'cves': 0, 'threat_score': 0}
        h, c, cr = state.get('high_count',0), state.get('recent_cves',0), state.get('critical_count',0)
        return {
            'high_severity': h,
            'cves': c,
            'threat_score': min(1.0, (cr*0.3 + h*0.15)/10.0)
        }

    def _extract_environment_metrics(self, state):
        if not isinstance(state, dict):
            return {'open_ports_count': 0, 'services_count': 0, 'frameworks_count': 0, 'missing_headers_count': 0, 'waf_present': 0.0}
        ports = state.get('open_ports', [])
        svcs = state.get('services', [])
        fws = state.get('frameworks', [])
        hdrs = state.get('security_headers', {})
        return {
            'open_ports_count': len(ports) if isinstance(ports, list) else 0,
            'services_count': len(svcs) if isinstance(svcs, list) else 0,
            'frameworks_count': len(fws) if isinstance(fws, list) else 0,
            'missing_headers_count': sum(1 for v in hdrs.values() if v == 'Not Set'),
            'waf_present': 1.0 if state.get('waf_detected', False) else 0.0
        }

    def _calculate_avg_cvss(self, state):
        c, h, m = state.get('critical_count',0), state.get('high_count',0), state.get('medium_count',0)
        total = c + h + m
        return min(10.0, (c*9.0 + h*7.0 + m*5.0)/total) if total > 0 else 0.0

    # Database persistence
    def _store_drift_sample_sync(self, sample):
        """Store drift sample synchronously"""
        try:
            # Create table if not exists
            cursor = self.db.connection.cursor()
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS drift_history (
                    id SERIAL PRIMARY KEY,
                    timestamp TIMESTAMP,
                    target VARCHAR(255),
                    metrics JSONB
                )
            """)
            self.db.connection.commit()
            
            # Insert sample
            query = "INSERT INTO drift_history (timestamp, target, metrics) VALUES (%s, %s, %s)"
            self.db.execute_query(query, (sample['timestamp'], sample['target'], json.dumps(sample['metrics'])))
            self.db.connection.commit()
            
        except Exception as e:
            logger.debug(f"Sample storage skipped: {str(e)}")

    def _store_drift_event(self, drift):
        """Store drift event with proper type conversion"""
        try:
            cursor = self.db.connection.cursor()
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS drift_events (
                    id SERIAL PRIMARY KEY, 
                    timestamp TIMESTAMP, 
                    target VARCHAR(255),
                    overall_drift FLOAT, 
                    category_drift FLOAT, 
                    ks_drift FLOAT, 
                    adwin_drift FLOAT,
                    drifts_drift FLOAT, 
                    sequence_drift FLOAT, 
                    vulnerability_drift FLOAT, 
                    service_drift FLOAT,
                    threat_drift FLOAT, 
                    environment_drift FLOAT, 
                    severity VARCHAR(20), 
                    drift_detected BOOLEAN, 
                    samples_in_window INT
                )
            """)
            self.db.connection.commit()
            
            query = """INSERT INTO drift_events 
            (timestamp, target, overall_drift, category_drift, ks_drift, adwin_drift, drifts_drift, sequence_drift,
             vulnerability_drift, service_drift, threat_drift, environment_drift, severity, drift_detected, samples_in_window)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)"""
            
            # FIX: Ensure drift_detected is Python bool, not numpy.bool_
            self.db.execute_query(query, (
                drift['timestamp'], 
                drift.get('target','global'), 
                float(drift['overall_drift']),
                float(drift.get('category_drift',0)), 
                float(drift.get('ks_drift',0)), 
                float(drift.get('adwin_drift',0)), 
                float(drift.get('drifts_drift',0)),
                float(drift.get('sequence_drift',0)), 
                float(drift['vulnerability_drift']), 
                float(drift['service_drift']), 
                float(drift['threat_drift']),
                float(drift['environment_drift']), 
                drift['severity'], 
                bool(drift['drift_detected']),  # Convert to Python bool
                int(drift.get('samples_in_window',0))
            ))
            self.db.connection.commit()
            
        except Exception as e:
            logger.debug(f"Event storage skipped: {str(e)}")

    def get_target_history(self, target):
        return self.drift_history_by_target.get(target, [])

    def get_last_drift(self, target=None):
        tkey = target or 'global'
        if tkey in self.drift_history_by_target and self.drift_history_by_target[tkey]:
            return self.drift_history_by_target[tkey][-1]
        return {'overall_drift': 0.0, 'severity': 'UNKNOWN'}

    def reset(self, target=None):
        if target:
            self.drift_history_by_target.get(target, []).clear()
        else:
            self.drift_history_by_target.clear()
            self.global_drift_history.clear()
            self.samples_processed = 0