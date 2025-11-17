# config/database.py
import psycopg2
from psycopg2 import sql
from config.settings import DATABASE_CONFIG
import logging

logger = logging.getLogger(__name__)


class DatabaseManager:
    """Manages database connections and schema initialization"""

    def __init__(self):
        self.config = DATABASE_CONFIG
        self.connection = None

    def connect(self):
        """Establish database connection"""
        try:
            self.connection = psycopg2.connect(
                host=self.config["host"],
                port=self.config["port"],
                database=self.config["database"],
                user=self.config["user"],
                password=self.config["password"],
            )
            logger.info("Database connection established")
            return self.connection
        except Exception as e:
            logger.error(f"Database connection failed: {str(e)}")
            raise

    def disconnect(self):
        """Close database connection"""
        if self.connection:
            self.connection.close()
            logger.info("Database connection closed")

    def execute_query(self, query, params=None):
        """Execute a query"""
        try:
            cursor = self.connection.cursor()
            cursor.execute(query, params or ())
            self.connection.commit()
            return cursor
        except Exception as e:
            self.connection.rollback()
            logger.error(f"Query execution failed: {str(e)}")
            raise

    def fetch_query(self, query, params=None):
        """Execute a query and fetch results"""
        try:
            cursor = self.connection.cursor()
            cursor.execute(query, params or ())
            return cursor.fetchall()
        except Exception as e:
            logger.error(f"Query fetch failed: {str(e)}")
            raise

    def initialize_schema(self):
        """Initialize database schema with all required tables and views"""
        try:
            cursor = self.connection.cursor()

            # -------------------------
            # EXISTING CORE TABLES
            # -------------------------
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS test_results (
                    id SERIAL PRIMARY KEY,
                    test_id VARCHAR(255) UNIQUE,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    target VARCHAR(255),
                    tool VARCHAR(100),
                    vulnerability_type VARCHAR(255),
                    severity VARCHAR(50),
                    confidence FLOAT,
                    exploitability FLOAT,
                    description TEXT,
                    false_positive BOOLEAN DEFAULT FALSE,
                    remediation_status VARCHAR(50) DEFAULT 'PENDING'
                );
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS threat_intelligence (
                    id SERIAL PRIMARY KEY,
                    cve_id VARCHAR(50) UNIQUE,
                    published_date TIMESTAMP,
                    cvss_score FLOAT,
                    affected_products JSONB,
                    exploit_available BOOLEAN DEFAULT FALSE,
                    description TEXT,
                    relevant_tests JSONB,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS environment_snapshots (
                    id SERIAL PRIMARY KEY,
                    target VARCHAR(255),
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    technology_stack JSONB,
                    services JSONB,
                    configuration JSONB
                );
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS risk_predictions (
                    id SERIAL PRIMARY KEY,
                    target VARCHAR(255),
                    risk_level VARCHAR(50),
                    risk_score FLOAT,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    prediction_method VARCHAR(50)
                );
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS learning_history (
                    id SERIAL PRIMARY KEY,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    model_version VARCHAR(50),
                    feedback_weights TEXT,
                    learning_rate FLOAT,
                    performance_metrics TEXT,
                    drift_score FLOAT
                );
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS feedback_samples (
                    id SERIAL PRIMARY KEY,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    source VARCHAR(50),
                    data JSONB,
                    weight FLOAT,
                    confidence FLOAT,
                    outcome_quality FLOAT
                );
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS model_performance (
                    id SERIAL PRIMARY KEY,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    model_name VARCHAR(100),
                    model_version VARCHAR(50),
                    accuracy FLOAT,
                    precision_score FLOAT,
                    recall FLOAT,
                    f1_score FLOAT,
                    auc_roc FLOAT,
                    samples_tested INTEGER
                );
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS test_execution_log (
                    id SERIAL PRIMARY KEY,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    test_name VARCHAR(255),
                    target VARCHAR(255),
                    status VARCHAR(50),
                    duration_seconds FLOAT,
                    results JSONB
                );
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS test_schedules (
                    id SERIAL PRIMARY KEY,
                    target VARCHAR(255),
                    frequency VARCHAR(50),
                    hours_between_scans FLOAT,
                    next_scan_time TIMESTAMP,
                    risk_score FLOAT,
                    drift_score FLOAT,
                    priority INTEGER,
                    reason TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
            """)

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
                );
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS remediation_verification (
                    id SERIAL PRIMARY KEY,
                    remediation_id INTEGER REFERENCES remediation_actions(id),
                    verified_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    vulnerability_still_present BOOLEAN,
                    test_method VARCHAR(50),
                    verification_details JSONB
                );
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS pipeline_executions (
                    id SERIAL PRIMARY KEY,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    execution_duration_seconds FLOAT,
                    models_updated JSONB,
                    performance_improved BOOLEAN,
                    drift_score FLOAT,
                    retraining_reason TEXT,
                    status VARCHAR(20)
                );
            """)

            # -------------------------
            # NEW ENHANCED TABLES
            # -------------------------
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS vulnerability_training_data (
                    id SERIAL PRIMARY KEY,
                    cve_id VARCHAR(50) UNIQUE NOT NULL,
                    features JSONB NOT NULL,
                    label INTEGER NOT NULL CHECK (label IN (0, 1)),
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    data_source VARCHAR(50) DEFAULT 'NVD'
                );
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS drift_events (
                    id SERIAL PRIMARY KEY,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    overall_drift FLOAT NOT NULL,
                    vulnerability_drift FLOAT,
                    service_drift FLOAT,
                    threat_drift FLOAT,
                    performance_drift FLOAT,
                    severity VARCHAR(20),
                    drift_detected BOOLEAN DEFAULT FALSE
                );
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS model_performance_enhanced (
                    id SERIAL PRIMARY KEY,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    model_name VARCHAR(100),
                    model_version VARCHAR(50),
                    accuracy FLOAT,
                    precision_score FLOAT,
                    recall FLOAT,
                    f1_score FLOAT,
                    auc_roc FLOAT,
                    samples_tested INTEGER,
                    training_samples INTEGER,
                    data_source VARCHAR(50),
                    notes TEXT
                );
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS epss_scores (
                    id SERIAL PRIMARY KEY,
                    cve_id VARCHAR(50) UNIQUE NOT NULL,
                    epss_score FLOAT NOT NULL,
                    percentile FLOAT,
                    last_updated TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS kev_catalog (
                    id SERIAL PRIMARY KEY,
                    cve_id VARCHAR(50) UNIQUE NOT NULL,
                    vendor_project VARCHAR(200),
                    product VARCHAR(200),
                    vulnerability_name TEXT,
                    date_added DATE,
                    short_description TEXT,
                    required_action TEXT,
                    due_date DATE,
                    notes TEXT
                );
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS threat_intelligence_enhanced (
                    id SERIAL PRIMARY KEY,
                    cve_id VARCHAR(50) NOT NULL,
                    cvss_v3_score FLOAT,
                    cvss_v2_score FLOAT,
                    attack_vector VARCHAR(50),
                    attack_complexity VARCHAR(50),
                    privileges_required VARCHAR(50),
                    user_interaction VARCHAR(50),
                    confidentiality_impact VARCHAR(50),
                    integrity_impact VARCHAR(50),
                    availability_impact VARCHAR(50),
                    exploit_available BOOLEAN DEFAULT FALSE,
                    exploit_maturity VARCHAR(50),
                    published_date TIMESTAMP,
                    last_modified TIMESTAMP,
                    data_source VARCHAR(50) DEFAULT 'NVD',
                    raw_data JSONB
                );
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS environment_state_history (
                    id SERIAL PRIMARY KEY,
                    target VARCHAR(500),
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    vulnerability_metrics JSONB,
                    service_metrics JSONB,
                    threat_metrics JSONB,
                    performance_metrics JSONB,
                    state_hash VARCHAR(64)
                );
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS pipeline_executions_enhanced (
                    id SERIAL PRIMARY KEY,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    execution_duration_seconds FLOAT,
                    models_updated TEXT[],
                    performance_improved BOOLEAN,
                    drift_score FLOAT,
                    retraining_reason VARCHAR(200),
                    status VARCHAR(50),
                    training_samples_used INTEGER,
                    notes TEXT
                );
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS feature_importance_history (
                    id SERIAL PRIMARY KEY,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    model_name VARCHAR(100),
                    feature_name VARCHAR(100),
                    importance_score FLOAT,
                    rank INTEGER
                );
            """)

            # -------------------------
            # VIEWS AND INDEXES
            # -------------------------
            cursor.execute("""
                CREATE OR REPLACE VIEW high_risk_vulnerabilities AS
                SELECT 
                    v.cve_id,
                    v.cvss_v3_score,
                    v.attack_vector,
                    v.exploit_available,
                    e.epss_score,
                    e.percentile,
                    k.date_added as kev_date,
                    CASE 
                        WHEN k.cve_id IS NOT NULL THEN 'CRITICAL'
                        WHEN v.cvss_v3_score >= 9.0 THEN 'CRITICAL'
                        WHEN v.cvss_v3_score >= 7.0 AND v.exploit_available THEN 'HIGH'
                        WHEN v.cvss_v3_score >= 7.0 THEN 'HIGH'
                        ELSE 'MEDIUM'
                    END as risk_level,
                    v.published_date
                FROM threat_intelligence_enhanced v
                LEFT JOIN epss_scores e ON v.cve_id = e.cve_id
                LEFT JOIN kev_catalog k ON v.cve_id = k.cve_id
                WHERE v.cvss_v3_score >= 7.0 OR k.cve_id IS NOT NULL
                ORDER BY 
                    CASE 
                        WHEN k.cve_id IS NOT NULL THEN 1
                        WHEN v.exploit_available THEN 2
                        ELSE 3
                    END,
                    v.cvss_v3_score DESC;
            """)

            cursor.execute("""
                CREATE OR REPLACE VIEW drift_analysis_summary AS
                SELECT 
                    DATE_TRUNC('hour', timestamp) as hour,
                    AVG(overall_drift) as avg_drift,
                    MAX(overall_drift) as max_drift,
                    COUNT(*) FILTER (WHERE drift_detected = TRUE) as drift_events,
                    AVG(vulnerability_drift) as avg_vuln_drift,
                    AVG(service_drift) as avg_service_drift,
                    AVG(threat_drift) as avg_threat_drift,
                    AVG(performance_drift) as avg_performance_drift
                FROM drift_events
                GROUP BY DATE_TRUNC('hour', timestamp)
                ORDER BY hour DESC
                LIMIT 168;
            """)

            cursor.execute("""
                CREATE OR REPLACE VIEW model_performance_trends AS
                SELECT 
                    model_name,
                    DATE_TRUNC('day', timestamp) as day,
                    AVG(accuracy) as avg_accuracy,
                    AVG(precision_score) as avg_precision,
                    AVG(recall) as avg_recall,
                    AVG(f1_score) as avg_f1,
                    AVG(auc_roc) as avg_auc,
                    COUNT(*) as evaluations
                FROM model_performance_enhanced
                GROUP BY model_name, DATE_TRUNC('day', timestamp)
                ORDER BY day DESC, model_name;
            """)

            # Indexes for performance
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_vuln_training_features ON vulnerability_training_data USING GIN (features);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_threat_intel_raw_data ON threat_intelligence_enhanced USING GIN (raw_data);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_env_state_vuln_metrics ON environment_state_history USING GIN (vulnerability_metrics);")

            self.connection.commit()
            logger.info(" Database schema initialized successfully")

        except Exception as e:
            self.connection.rollback()
            logger.error(f" Schema initialization failed: {str(e)}")
            raise


# Global instance
db_manager = None


def get_db_manager():
    """Get or create database manager instance"""
    global db_manager
    if db_manager is None:
        db_manager = DatabaseManager()
    return db_manager
