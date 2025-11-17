import logging
import json
from datetime import datetime, timedelta
from config.database import get_db_manager

logger = logging.getLogger(__name__)

class RemediationTracker:
    """
    Tracks remediation actions and measures their effectiveness
    Critical for feedback loop - Paper 3 requirement
    """
    
    def __init__(self):
        self.db = get_db_manager()
        self._initialize_tables()
    
    def _initialize_tables(self):
        """Create remediation tracking tables"""
        try:
            cursor = self.db.connection.cursor()
            
            # Remediation actions table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS remediation_actions (
                    id SERIAL PRIMARY KEY,
                    vulnerability_id VARCHAR(100),
                    target VARCHAR(255),
                    severity VARCHAR(20),
                    recommended_fix TEXT,
                    applied_fix TEXT,
                    applied_at TIMESTAMP,
                    applied_by VARCHAR(100),
                    status VARCHAR(20) DEFAULT 'PENDING',
                    effectiveness FLOAT DEFAULT 0.0,
                    verified_at TIMESTAMP,
                    time_to_fix_hours FLOAT,
                    notes TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            
            # Verification history
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS remediation_verification (
                    id SERIAL PRIMARY KEY,
                    remediation_id INTEGER REFERENCES remediation_actions(id),
                    verified_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    vulnerability_still_present BOOLEAN,
                    test_method VARCHAR(50),
                    verification_details JSONB
                )
            """)
            
            self.db.connection.commit()
            logger.info("Remediation tracking tables initialized")
            
        except Exception as e:
            logger.error(f"Failed to initialize remediation tables: {str(e)}")
    
    def record_vulnerability_fix(self, vulnerability_id, target, severity, 
                                 recommended_fix, applied_fix, applied_by):
        """
        Record when a remediation action is applied
        
        Args:
            vulnerability_id: ID from test results
            target: Target system
            severity: Critical/High/Medium/Low
            recommended_fix: What was suggested
            applied_fix: What was actually done
            applied_by: Who applied the fix
        
        Returns:
            Remediation record ID
        """
        try:
            query = """
                INSERT INTO remediation_actions 
                (vulnerability_id, target, severity, recommended_fix, 
                 applied_fix, applied_at, applied_by, status)
                VALUES (%s, %s, %s, %s, %s, %s, %s, 'APPLIED')
                RETURNING id
            """
            
            cursor = self.db.execute_query(
                query,
                (vulnerability_id, target, severity, recommended_fix, 
                 applied_fix, datetime.now(), applied_by)
            )
            
            remediation_id = cursor.fetchone()[0]
            
            logger.info(f"Recorded remediation {remediation_id} for {vulnerability_id}")
            return remediation_id
            
        except Exception as e:
            logger.error(f"Failed to record remediation: {str(e)}")
            return None
    
    def verify_fix_effectiveness(self, remediation_id, retest_results, test_method='automated'):
        """
        Verify if the fix actually worked by retesting
        
        Args:
            remediation_id: ID of remediation action
            retest_results: Results from retesting the target
            test_method: How verification was done
        
        Returns:
            Effectiveness score (0.0 to 1.0)
        """
        try:
            # Get original vulnerability
            query = """
                SELECT vulnerability_id, target, applied_at
                FROM remediation_actions
                WHERE id = %s
            """
            result = self.db.fetch_query(query, (remediation_id,))
            
            if not result:
                logger.error(f"Remediation {remediation_id} not found")
                return 0.0
            
            vuln_id, target, applied_at = result[0]
            
            # Check if vulnerability still exists in retest results
            vulnerability_still_present = self._check_vulnerability_present(
                vuln_id, retest_results
            )
            
            # Calculate effectiveness
            if vulnerability_still_present:
                effectiveness = 0.0
                status = 'FAILED'
                logger.warning(f"Fix failed: {vuln_id} still present")
            else:
                effectiveness = 1.0
                status = 'VERIFIED'
                logger.info(f"Fix successful: {vuln_id} resolved")
            
            # Calculate time to fix
            time_to_fix = (datetime.now() - applied_at).total_seconds() / 3600.0
            
            # Update remediation record
            update_query = """
                UPDATE remediation_actions
                SET status = %s, effectiveness = %s, 
                    verified_at = %s, time_to_fix_hours = %s
                WHERE id = %s
            """
            self.db.execute_query(
                update_query,
                (status, effectiveness, datetime.now(), time_to_fix, remediation_id)
            )
            
            # Store verification details
            verification_query = """
                INSERT INTO remediation_verification
                (remediation_id, vulnerability_still_present, test_method, verification_details)
                VALUES (%s, %s, %s, %s)
            """
            self.db.execute_query(
                verification_query,
                (remediation_id, vulnerability_still_present, test_method, 
                 json.dumps(retest_results))
            )
            
            return effectiveness
            
        except Exception as e:
            logger.error(f"Failed to verify fix: {str(e)}")
            return 0.0
    
    def _check_vulnerability_present(self, vuln_id, test_results):
        """Check if vulnerability ID appears in test results"""
        # Check in test results structure
        if isinstance(test_results, dict):
            findings = test_results.get('findings', [])
            if isinstance(findings, list):
                for finding in findings:
                    if finding.get('id') == vuln_id or finding.get('test_id') == vuln_id:
                        return True
        
        return False
    
    def get_remediation_feedback(self, hours=720):
        """
        Get remediation effectiveness data for feedback loop
        
        Args:
            hours: Look back period (default 30 days)
        
        Returns:
            Aggregated remediation feedback
        """
        try:
            query = """
                SELECT 
                    COUNT(*) as total_remediations,
                    AVG(effectiveness) as avg_effectiveness,
                    AVG(time_to_fix_hours) as avg_time_to_fix,
                    SUM(CASE WHEN status = 'VERIFIED' THEN 1 ELSE 0 END) as successful_fixes,
                    SUM(CASE WHEN status = 'FAILED' THEN 1 ELSE 0 END) as failed_fixes
                FROM remediation_actions
                WHERE created_at > NOW() - INTERVAL '%s hours'
            """
            
            result = self.db.fetch_query(query, (hours,))
            
            if result and result[0][0] > 0:
                total, avg_eff, avg_time, successful, failed = result[0]
                
                return {
                    'total_remediations': total,
                    'effectiveness': float(avg_eff) if avg_eff else 0.0,
                    'avg_time_to_fix_hours': float(avg_time) if avg_time else 0.0,
                    'success_rate': successful / total if total > 0 else 0.0,
                    'failure_rate': failed / total if total > 0 else 0.0,
                    'timestamp': datetime.now().isoformat()
                }
            else:
                # No remediation data yet - return neutral feedback
                return {
                    'total_remediations': 0,
                    'effectiveness': 0.5,
                    'avg_time_to_fix_hours': 0.0,
                    'success_rate': 0.5,
                    'failure_rate': 0.5,
                    'timestamp': datetime.now().isoformat()
                }
        
        except Exception as e:
            logger.error(f"Failed to get remediation feedback: {str(e)}")
            return {'effectiveness': 0.5, 'success_rate': 0.5}
    
    def get_remediation_trends(self, days=30):
        """Get remediation effectiveness trends over time"""
        try:
            query = """
                SELECT 
                    DATE(verified_at) as date,
                    AVG(effectiveness) as avg_effectiveness,
                    COUNT(*) as count
                FROM remediation_actions
                WHERE verified_at > NOW() - INTERVAL '%s days'
                GROUP BY DATE(verified_at)
                ORDER BY date DESC
            """
            
            results = self.db.fetch_query(query, (days,))
            
            trends = []
            for row in results:
                trends.append({
                    'date': row[0].isoformat() if row[0] else None,
                    'effectiveness': float(row[1]) if row[1] else 0.0,
                    'count': int(row[2]) if row[2] else 0
                })
            
            return trends
            
        except Exception as e:
            logger.error(f"Failed to get remediation trends: {str(e)}")
            return []