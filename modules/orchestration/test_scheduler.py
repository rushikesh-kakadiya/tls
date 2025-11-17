import logging
from datetime import datetime, timedelta
from config.database import get_db_manager

logger = logging.getLogger(__name__)

class TestScheduler:
    """
    Optimizes testing frequency based on risk and drift
    Paper 3 requirement: "optimized testing frequency"
    """
    
    def __init__(self):
        self.db = get_db_manager()
        self.schedule_cache = {}
    
    def optimize_test_frequency(self, target, risk_score, drift_score, last_scan_time=None):
        """
        Determine optimal testing frequency for a target
        
        Decision factors:
        - Risk level: Higher risk = more frequent testing
        - Drift score: Higher change rate = more frequent testing
        - Historical vulnerability patterns
        - Resource constraints
        
        Args:
            target: Target system
            risk_score: Current risk score (0-1)
            drift_score: Environment drift score (0-1)
            last_scan_time: When last scan occurred
        
        Returns:
            Schedule recommendation with next scan time
        """
        try:
            # Calculate base frequency from risk
            if risk_score >= 0.8:
                base_frequency = 'daily'
                base_hours = 24
            elif risk_score >= 0.6:
                base_frequency = 'every_3_days'
                base_hours = 72
            elif risk_score >= 0.4:
                base_frequency = 'weekly'
                base_hours = 168
            else:
                base_frequency = 'biweekly'
                base_hours = 336
            
            # Adjust for drift (high change = more frequent)
            if drift_score > 0.7:
                base_hours = base_hours / 2  # Double frequency
                adjusted_frequency = f"{base_frequency}_high_drift"
            elif drift_score > 0.4:
                base_hours = base_hours * 0.75  # 25% more frequent
                adjusted_frequency = f"{base_frequency}_moderate_drift"
            else:
                adjusted_frequency = base_frequency
            
            # Check historical patterns
            historical_adjustment = self._get_historical_adjustment(target)
            base_hours = base_hours * historical_adjustment
            
            # Calculate next scan time
            if last_scan_time:
                if isinstance(last_scan_time, str):
                    last_scan_time = datetime.fromisoformat(last_scan_time)
                next_scan = last_scan_time + timedelta(hours=base_hours)
            else:
                next_scan = datetime.now()
            
            schedule = {
                'target': target,
                'frequency': adjusted_frequency,
                'hours_between_scans': base_hours,
                'next_scan_time': next_scan.isoformat(),
                'risk_score': risk_score,
                'drift_score': drift_score,
                'priority': self._calculate_priority(risk_score, drift_score),
                'reason': self._get_schedule_reason(risk_score, drift_score)
            }
            
            # Cache schedule
            self.schedule_cache[target] = schedule
            
            # Store in database
            self._store_schedule(schedule)
            
            logger.info(f"Optimized schedule for {target}: {adjusted_frequency} "
                       f"(next scan: {next_scan.strftime('%Y-%m-%d %H:%M')})")
            
            return schedule
            
        except Exception as e:
            logger.error(f"Failed to optimize test frequency: {str(e)}")
            return {
                'target': target,
                'frequency': 'weekly',
                'hours_between_scans': 168,
                'next_scan_time': (datetime.now() + timedelta(days=7)).isoformat()
            }
    
    def _get_historical_adjustment(self, target):
        """
        Adjust frequency based on historical vulnerability patterns
        More vulnerabilities found = more frequent testing
        """
        try:
            query = """
                SELECT COUNT(*) as vuln_count,
                       AVG(CASE WHEN severity = 'Critical' THEN 1 ELSE 0 END) as critical_rate
                FROM test_results
                WHERE target = %s
                AND timestamp > NOW() - INTERVAL '90 days'
            """
            result = self.db.fetch_query(query, (target,))
            
            if result and result[0][0] > 0:
                vuln_count = result[0][0]
                critical_rate = float(result[0][1]) if result[0][1] else 0.0
                
                # More vulnerabilities = more frequent (lower multiplier)
                if vuln_count > 50 or critical_rate > 0.1:
                    return 0.5  # Double frequency
                elif vuln_count > 20:
                    return 0.75  # 33% more frequent
                else:
                    return 1.0  # No adjustment
            
            return 1.0
            
        except Exception as e:
            logger.error(f"Historical adjustment failed: {str(e)}")
            return 1.0
    
    def _calculate_priority(self, risk_score, drift_score):
        """Calculate scanning priority (1-10)"""
        # Combine risk and drift
        priority_score = (risk_score * 0.7 + drift_score * 0.3) * 10
        return int(min(10, max(1, priority_score)))
    
    def _get_schedule_reason(self, risk_score, drift_score):
        """Get human-readable reason for schedule"""
        reasons = []
        
        if risk_score >= 0.8:
            reasons.append("Critical risk level")
        elif risk_score >= 0.6:
            reasons.append("High risk level")
        
        if drift_score > 0.7:
            reasons.append("High environment drift")
        elif drift_score > 0.4:
            reasons.append("Moderate environment drift")
        
        return ", ".join(reasons) if reasons else "Standard schedule"
    
    def _store_schedule(self, schedule):
        """Store schedule in database"""
        try:
            query = """
                INSERT INTO test_schedules 
                (target, frequency, hours_between_scans, next_scan_time, 
                 risk_score, drift_score, priority, reason, created_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, NOW())
            """
            
            self.db.execute_query(query, (
                schedule['target'],
                schedule['frequency'],
                schedule['hours_between_scans'],
                schedule['next_scan_time'],
                schedule['risk_score'],
                schedule['drift_score'],
                schedule['priority'],
                schedule['reason']
            ))
            
        except Exception as e:
            logger.error(f"Failed to store schedule: {str(e)}")
    
    def get_pending_scans(self):
        """Get targets that are due for scanning"""
        try:
            query = """
                SELECT target, frequency, next_scan_time, priority
                FROM test_schedules
                WHERE next_scan_time <= NOW()
                ORDER BY priority DESC, next_scan_time ASC
            """
            results = self.db.fetch_query(query)
            
            pending = []
            for row in results:
                pending.append({
                    'target': row[0],
                    'frequency': row[1],
                    'scheduled_time': row[2].isoformat() if row[2] else None,
                    'priority': row[3]
                })
            
            return pending
            
        except Exception as e:
            logger.error(f"Failed to get pending scans: {str(e)}")
            return []
    
    def update_schedule_after_scan(self, target, scan_results):
        """Update schedule based on scan results"""
        try:
            # Extract risk from scan results
            risk_score = scan_results.get('risk_score', 0.5)
            drift_score = scan_results.get('drift_score', 0.5)
            
            # Recalculate optimal frequency
            new_schedule = self.optimize_test_frequency(
                target, risk_score, drift_score, datetime.now()
            )
            
            logger.info(f"Updated schedule for {target} after scan")
            return new_schedule
            
        except Exception as e:
            logger.error(f"Failed to update schedule: {str(e)}")
            return None
