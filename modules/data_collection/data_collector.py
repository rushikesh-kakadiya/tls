# modules/data_collection/test_collector.py
import json
import logging
from datetime import datetime
from config.database import get_db_manager

logger = logging.getLogger(__name__)

class TestResultCollector:
    """Collects and normalizes test execution results"""
    
    def __init__(self):
        self.db = get_db_manager()
        self.severity_mapping = {
            'critical': 5,
            'high': 4,
            'medium': 3,
            'low': 2,
            'info': 1
        }
    
    def collect_from_zap(self, scan_id, results):
        """
        Fetches and processes results from OWASP ZAP
        
        Args:
            scan_id: ZAP scan identifier
            results: Raw ZAP results JSON
        
        Returns:
            List of normalized vulnerability findings
        """
        normalized_results = []
        try:
            for alert in results.get('alerts', []):
                normalized = self.normalize_zap_result(alert, scan_id)
                normalized_results.append(normalized)
                self.store_result(normalized)
            
            logger.info(f"Collected {len(normalized_results)} findings from ZAP scan {scan_id}")
            return normalized_results
        except Exception as e:
            logger.error(f"Error collecting ZAP results: {str(e)}")
            raise
    
    def collect_from_nikto(self, scan_id, results):
        """
        Fetches and processes results from Nikto
        
        Args:
            scan_id: Nikto scan identifier
            results: Raw Nikto results JSON
        
        Returns:
            List of normalized vulnerability findings
        """
        normalized_results = []
        try:
            for item in results.get('vulnerabilities', []):
                normalized = self.normalize_nikto_result(item, scan_id)
                normalized_results.append(normalized)
                self.store_result(normalized)
            
            logger.info(f"Collected {len(normalized_results)} findings from Nikto scan {scan_id}")
            return normalized_results
        except Exception as e:
            logger.error(f"Error collecting Nikto results: {str(e)}")
            raise
    
    def normalize_zap_result(self, alert, scan_id):
        """Normalize ZAP-specific alert format"""
        severity_num = self.severity_mapping.get(alert.get('riskcode', 'info').lower(), 1)
        
        return {
            'test_id': f"ZAP_{scan_id}_{alert.get('alertid')}",
            'timestamp': datetime.now().isoformat(),
            'target': alert.get('url', 'unknown'),
            'tool': 'OWASP_ZAP',
            'vulnerability_type': alert.get('alert', 'Unknown'),
            'severity': alert.get('riskcode', 'Low').capitalize(),
            'confidence': float(alert.get('confidence', 0)) / 100.0,
            'exploitability': self._estimate_exploitability(alert.get('alert')),
            'description': alert.get('description', ''),
            'false_positive': False
        }
    
    def normalize_nikto_result(self, item, scan_id):
        """Normalize Nikto-specific result format"""
        severity = item.get('severity', 'Low')
        severity_num = self.severity_mapping.get(severity.lower(), 1)
        
        return {
            'test_id': f"NIKTO_{scan_id}_{item.get('id')}",
            'timestamp': datetime.now().isoformat(),
            'target': item.get('url', 'unknown'),
            'tool': 'Nikto',
            'vulnerability_type': item.get('description', 'Unknown'),
            'severity': severity,
            'confidence': 0.8,  # Nikto doesn't provide confidence
            'exploitability': self._estimate_exploitability(item.get('description', '')),
            'description': item.get('message', ''),
            'false_positive': False
        }
    
    def _estimate_exploitability(self, vulnerability_type):
        """Estimate exploitability based on vulnerability type"""
        high_exploit_keywords = [
            'injection', 'rce', 'remote code', 'buffer overflow',
            'authentication', 'cross-site', 'csrf', 'xxe'
        ]
        
        vulnerability_lower = vulnerability_type.lower()
        
        if any(keyword in vulnerability_lower for keyword in high_exploit_keywords):
            return 0.8
        elif 'weak' in vulnerability_lower or 'outdated' in vulnerability_lower:
            return 0.6
        else:
            return 0.4
    
    def store_result(self, normalized_result):
        """Store normalized result in database"""
        try:
            query = """
                INSERT INTO test_results 
                (test_id, timestamp, target, tool, vulnerability_type, 
                 severity, confidence, exploitability, description, false_positive)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (test_id) DO NOTHING
            """
            
            params = (
                normalized_result['test_id'],
                normalized_result['timestamp'],
                normalized_result['target'],
                normalized_result['tool'],
                normalized_result['vulnerability_type'],
                normalized_result['severity'],
                normalized_result['confidence'],
                normalized_result['exploitability'],
                normalized_result['description'],
                normalized_result['false_positive']
            )
            
            self.db.execute_query(query, params)
            logger.debug(f"Stored result: {normalized_result['test_id']}")
        except Exception as e:
            logger.error(f"Error storing result: {str(e)}")
            raise
    
    def get_recent_results(self, hours=24):
        """Retrieve recent test results"""
        query = """
            SELECT * FROM test_results 
            WHERE timestamp > NOW() - INTERVAL '%s hours'
            ORDER BY timestamp DESC
        """
        results = self.db.fetch_query(query, (hours,))
        return results
    
    def mark_false_positive(self, test_id):
        """Mark a result as false positive"""
        query = "UPDATE test_results SET false_positive = TRUE WHERE test_id = %s"
        self.db.execute_query(query, (test_id,))
        logger.info(f"Marked {test_id} as false positive")
