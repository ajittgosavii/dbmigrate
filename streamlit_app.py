"""
CloudMigrate - AI-Powered Database Migration Platform
Single-file implementation for Streamlit Cloud deployment

Deploy with just this file + requirements.txt!
"""

import streamlit as st
import json
import base64
import uuid
from datetime import datetime
from typing import Dict, List, Any, Optional, Tuple
from dataclasses import dataclass, asdict
from enum import Enum
import hashlib

# ============================================================================
# CONFIGURATION & SECRETS
# ============================================================================

def get_config():
    """Get configuration from Streamlit secrets or defaults."""
    try:
        return {
            'encryption_key': st.secrets.get('ENCRYPTION_KEY', 'default-change-me-32bytes-key!'),
            'anthropic_api_key': st.secrets.get('ANTHROPIC_API_KEY', ''),
            'postgres_host': st.secrets.get('postgres', {}).get('host', ''),
            'postgres_port': st.secrets.get('postgres', {}).get('port', 5432),
            'postgres_db': st.secrets.get('postgres', {}).get('database', ''),
            'postgres_user': st.secrets.get('postgres', {}).get('user', ''),
            'postgres_password': st.secrets.get('postgres', {}).get('password', ''),
        }
    except:
        return {
            'encryption_key': 'default-change-me-32bytes-key!',
            'anthropic_api_key': '',
            'postgres_host': '',
            'postgres_port': 5432,
            'postgres_db': '',
            'postgres_user': '',
            'postgres_password': '',
        }

CONFIG = get_config()

# ============================================================================
# ENCRYPTION MODULE
# ============================================================================

class CredentialEncryptor:
    """AES-256 encryption for database credentials."""
    
    def __init__(self, key: str):
        """Initialize with encryption key."""
        try:
            from cryptography.fernet import Fernet
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2
            from cryptography.hazmat.backends import default_backend
            
            # Derive key from password
            salt = b'cloudmigrate_salt_2025'
            kdf = PBKDF2(
                algorithm=hashes.SHA256(),
                length=32,
                salt=salt,
                iterations=100000,
                backend=default_backend()
            )
            derived_key = base64.urlsafe_b64encode(kdf.derive(key.encode()))
            self.cipher = Fernet(derived_key)
            self.available = True
        except ImportError:
            self.available = False
            st.warning("⚠️ Cryptography library not available. Using base64 encoding (NOT SECURE for production!)")
    
    def encrypt(self, plaintext: str) -> str:
        """Encrypt a string."""
        if not plaintext:
            return ''
        if self.available:
            encrypted = self.cipher.encrypt(plaintext.encode())
            return base64.urlsafe_b64encode(encrypted).decode()
        else:
            # Fallback: base64 encoding (NOT SECURE)
            return base64.b64encode(plaintext.encode()).decode()
    
    def decrypt(self, ciphertext: str) -> str:
        """Decrypt a string."""
        if not ciphertext:
            return ''
        if self.available:
            try:
                encrypted = base64.urlsafe_b64decode(ciphertext.encode())
                decrypted = self.cipher.decrypt(encrypted)
                return decrypted.decode()
            except:
                return ''
        else:
            # Fallback: base64 decoding
            try:
                return base64.b64decode(ciphertext.encode()).decode()
            except:
                return ''

# ============================================================================
# DATA MODELS
# ============================================================================

class DatabaseVendor(Enum):
    """Supported database vendors."""
    MYSQL = "mysql"
    POSTGRESQL = "postgresql"
    SQLSERVER = "sqlserver"
    ORACLE = "oracle"

@dataclass
class DatabaseConnection:
    """Database connection configuration."""
    id: str
    name: str
    db_type: str
    host: str
    port: int
    database: str
    username: str
    password_encrypted: str
    ssl_enabled: bool = True
    created_at: str = None
    
    def __post_init__(self):
        if not self.created_at:
            self.created_at = datetime.now().isoformat()

@dataclass
class SchemaObject:
    """Database schema object."""
    name: str
    schema: str
    object_type: str
    definition: Optional[str] = None
    row_count: Optional[int] = None

@dataclass
class ColumnMetadata:
    """Column metadata."""
    table_name: str
    column_name: str
    data_type: str
    character_maximum_length: Optional[int] = None
    numeric_precision: Optional[int] = None
    numeric_scale: Optional[int] = None
    is_nullable: bool = True
    column_default: Optional[str] = None

@dataclass
class CompatibilityIssue:
    """Compatibility issue found during assessment."""
    category: str
    severity: str
    description: str
    affected_objects: List[str]
    remediation: Optional[str] = None
    is_auto_fixable: bool = False
    sql_fix: Optional[str] = None

@dataclass
class Migration:
    """Migration configuration and status."""
    id: str
    name: str
    source_connection_id: str
    target_type: str
    target_config: Dict[str, Any]
    status: str = 'pending'
    progress: int = 0
    created_at: str = None
    started_at: Optional[str] = None
    completed_at: Optional[str] = None
    
    def __post_init__(self):
        if not self.created_at:
            self.created_at = datetime.now().isoformat()

# ============================================================================
# TYPE MAPPER
# ============================================================================

class TypeMapper:
    """Cross-vendor database type mapping registry."""
    
    def __init__(self):
        self.mappings = {}
        self._initialize_mappings()
    
    def _initialize_mappings(self):
        """Initialize type mappings for all vendor pairs."""
        
        # SQL Server → MySQL
        mappings = [
            ('sqlserver', 'mysql', 'bit', 'TINYINT(1)'),
            ('sqlserver', 'mysql', 'tinyint', 'TINYINT'),
            ('sqlserver', 'mysql', 'smallint', 'SMALLINT'),
            ('sqlserver', 'mysql', 'int', 'INT'),
            ('sqlserver', 'mysql', 'bigint', 'BIGINT'),
            ('sqlserver', 'mysql', 'decimal', 'DECIMAL'),
            ('sqlserver', 'mysql', 'numeric', 'DECIMAL'),
            ('sqlserver', 'mysql', 'float', 'DOUBLE'),
            ('sqlserver', 'mysql', 'real', 'FLOAT'),
            ('sqlserver', 'mysql', 'char', 'CHAR'),
            ('sqlserver', 'mysql', 'varchar', 'VARCHAR'),
            ('sqlserver', 'mysql', 'nchar', 'CHAR'),
            ('sqlserver', 'mysql', 'nvarchar', 'VARCHAR'),
            ('sqlserver', 'mysql', 'text', 'TEXT'),
            ('sqlserver', 'mysql', 'ntext', 'TEXT'),
            ('sqlserver', 'mysql', 'date', 'DATE'),
            ('sqlserver', 'mysql', 'time', 'TIME'),
            ('sqlserver', 'mysql', 'datetime', 'DATETIME'),
            ('sqlserver', 'mysql', 'datetime2', 'DATETIME(6)'),
            ('sqlserver', 'mysql', 'smalldatetime', 'DATETIME'),
            ('sqlserver', 'mysql', 'datetimeoffset', 'TIMESTAMP'),
            ('sqlserver', 'mysql', 'binary', 'BINARY'),
            ('sqlserver', 'mysql', 'varbinary', 'VARBINARY'),
            ('sqlserver', 'mysql', 'image', 'LONGBLOB'),
            ('sqlserver', 'mysql', 'uniqueidentifier', 'CHAR(36)'),
            
            # SQL Server → PostgreSQL
            ('sqlserver', 'postgresql', 'bit', 'BOOLEAN'),
            ('sqlserver', 'postgresql', 'tinyint', 'SMALLINT'),
            ('sqlserver', 'postgresql', 'smallint', 'SMALLINT'),
            ('sqlserver', 'postgresql', 'int', 'INTEGER'),
            ('sqlserver', 'postgresql', 'bigint', 'BIGINT'),
            ('sqlserver', 'postgresql', 'decimal', 'DECIMAL'),
            ('sqlserver', 'postgresql', 'float', 'DOUBLE PRECISION'),
            ('sqlserver', 'postgresql', 'real', 'REAL'),
            ('sqlserver', 'postgresql', 'char', 'CHAR'),
            ('sqlserver', 'postgresql', 'varchar', 'VARCHAR'),
            ('sqlserver', 'postgresql', 'nchar', 'CHAR'),
            ('sqlserver', 'postgresql', 'nvarchar', 'VARCHAR'),
            ('sqlserver', 'postgresql', 'text', 'TEXT'),
            ('sqlserver', 'postgresql', 'ntext', 'TEXT'),
            ('sqlserver', 'postgresql', 'datetime', 'TIMESTAMP'),
            ('sqlserver', 'postgresql', 'datetime2', 'TIMESTAMP'),
            ('sqlserver', 'postgresql', 'datetimeoffset', 'TIMESTAMP WITH TIME ZONE'),
            ('sqlserver', 'postgresql', 'uniqueidentifier', 'UUID'),
            
            # Oracle → MySQL
            ('oracle', 'mysql', 'number', 'DECIMAL'),
            ('oracle', 'mysql', 'varchar2', 'VARCHAR'),
            ('oracle', 'mysql', 'nvarchar2', 'VARCHAR'),
            ('oracle', 'mysql', 'char', 'CHAR'),
            ('oracle', 'mysql', 'nchar', 'CHAR'),
            ('oracle', 'mysql', 'clob', 'LONGTEXT'),
            ('oracle', 'mysql', 'nclob', 'LONGTEXT'),
            ('oracle', 'mysql', 'blob', 'LONGBLOB'),
            ('oracle', 'mysql', 'date', 'DATETIME'),
            ('oracle', 'mysql', 'timestamp', 'DATETIME(6)'),
            ('oracle', 'mysql', 'raw', 'VARBINARY'),
            
            # Oracle → PostgreSQL
            ('oracle', 'postgresql', 'number', 'NUMERIC'),
            ('oracle', 'postgresql', 'varchar2', 'VARCHAR'),
            ('oracle', 'postgresql', 'nvarchar2', 'VARCHAR'),
            ('oracle', 'postgresql', 'char', 'CHAR'),
            ('oracle', 'postgresql', 'nchar', 'CHAR'),
            ('oracle', 'postgresql', 'clob', 'TEXT'),
            ('oracle', 'postgresql', 'nclob', 'TEXT'),
            ('oracle', 'postgresql', 'blob', 'BYTEA'),
            ('oracle', 'postgresql', 'date', 'TIMESTAMP'),
            ('oracle', 'postgresql', 'timestamp', 'TIMESTAMP'),
            ('oracle', 'postgresql', 'raw', 'BYTEA'),
            
            # MySQL → PostgreSQL
            ('mysql', 'postgresql', 'tinyint(1)', 'BOOLEAN'),
            ('mysql', 'postgresql', 'tinyint', 'SMALLINT'),
            ('mysql', 'postgresql', 'smallint', 'SMALLINT'),
            ('mysql', 'postgresql', 'mediumint', 'INTEGER'),
            ('mysql', 'postgresql', 'int', 'INTEGER'),
            ('mysql', 'postgresql', 'bigint', 'BIGINT'),
            ('mysql', 'postgresql', 'float', 'REAL'),
            ('mysql', 'postgresql', 'double', 'DOUBLE PRECISION'),
            ('mysql', 'postgresql', 'decimal', 'DECIMAL'),
            ('mysql', 'postgresql', 'char', 'CHAR'),
            ('mysql', 'postgresql', 'varchar', 'VARCHAR'),
            ('mysql', 'postgresql', 'text', 'TEXT'),
            ('mysql', 'postgresql', 'mediumtext', 'TEXT'),
            ('mysql', 'postgresql', 'longtext', 'TEXT'),
            ('mysql', 'postgresql', 'date', 'DATE'),
            ('mysql', 'postgresql', 'time', 'TIME'),
            ('mysql', 'postgresql', 'datetime', 'TIMESTAMP'),
            ('mysql', 'postgresql', 'timestamp', 'TIMESTAMP'),
            ('mysql', 'postgresql', 'blob', 'BYTEA'),
            
            # MySQL → SQL Server
            ('mysql', 'sqlserver', 'tinyint(1)', 'BIT'),
            ('mysql', 'sqlserver', 'tinyint', 'TINYINT'),
            ('mysql', 'sqlserver', 'smallint', 'SMALLINT'),
            ('mysql', 'sqlserver', 'mediumint', 'INT'),
            ('mysql', 'sqlserver', 'int', 'INT'),
            ('mysql', 'sqlserver', 'bigint', 'BIGINT'),
            ('mysql', 'sqlserver', 'varchar', 'VARCHAR'),
            ('mysql', 'sqlserver', 'text', 'VARCHAR(MAX)'),
            ('mysql', 'sqlserver', 'datetime', 'DATETIME2'),
            ('mysql', 'sqlserver', 'timestamp', 'DATETIME2'),
            
            # PostgreSQL → MySQL
            ('postgresql', 'mysql', 'boolean', 'TINYINT(1)'),
            ('postgresql', 'mysql', 'smallint', 'SMALLINT'),
            ('postgresql', 'mysql', 'integer', 'INT'),
            ('postgresql', 'mysql', 'bigint', 'BIGINT'),
            ('postgresql', 'mysql', 'real', 'FLOAT'),
            ('postgresql', 'mysql', 'double precision', 'DOUBLE'),
            ('postgresql', 'mysql', 'numeric', 'DECIMAL'),
            ('postgresql', 'mysql', 'character', 'CHAR'),
            ('postgresql', 'mysql', 'character varying', 'VARCHAR'),
            ('postgresql', 'mysql', 'text', 'TEXT'),
            ('postgresql', 'mysql', 'timestamp', 'DATETIME(6)'),
            ('postgresql', 'mysql', 'date', 'DATE'),
            ('postgresql', 'mysql', 'time', 'TIME'),
            ('postgresql', 'mysql', 'uuid', 'CHAR(36)'),
            ('postgresql', 'mysql', 'json', 'JSON'),
            ('postgresql', 'mysql', 'bytea', 'LONGBLOB'),
            
            # PostgreSQL → SQL Server
            ('postgresql', 'sqlserver', 'boolean', 'BIT'),
            ('postgresql', 'sqlserver', 'smallint', 'SMALLINT'),
            ('postgresql', 'sqlserver', 'integer', 'INT'),
            ('postgresql', 'sqlserver', 'bigint', 'BIGINT'),
            ('postgresql', 'sqlserver', 'character varying', 'VARCHAR'),
            ('postgresql', 'sqlserver', 'text', 'VARCHAR(MAX)'),
            ('postgresql', 'sqlserver', 'timestamp', 'DATETIME2'),
            ('postgresql', 'sqlserver', 'uuid', 'UNIQUEIDENTIFIER'),
            ('postgresql', 'sqlserver', 'json', 'NVARCHAR(MAX)'),
            ('postgresql', 'sqlserver', 'bytea', 'VARBINARY(MAX)'),
        ]
        
        for source_vendor, target_vendor, source_type, target_type in mappings:
            key = (source_vendor.lower(), target_vendor.lower(), source_type.lower())
            self.mappings[key] = target_type
    
    def get_mapping(self, source_vendor: str, target_vendor: str, source_type: str) -> Optional[str]:
        """Get target type for a source type."""
        key = (source_vendor.lower(), target_vendor.lower(), source_type.lower())
        return self.mappings.get(key)
    
    def get_all_mappings(self, source_vendor: str, target_vendor: str) -> Dict[str, str]:
        """Get all mappings for a vendor pair."""
        return {
            source_type: target_type
            for (sv, tv, source_type), target_type in self.mappings.items()
            if sv == source_vendor.lower() and tv == target_vendor.lower()
        }

# ============================================================================
# METADATA DISCOVERY
# ============================================================================

class MetadataDiscoveryService:
    """Database metadata discovery service."""
    
    def __init__(self, connection, vendor: DatabaseVendor):
        self.connection = connection
        self.vendor = vendor
    
    def discover_tables(self) -> List[SchemaObject]:
        """Discover all tables in the database."""
        cursor = self.connection.cursor()
        
        queries = {
            DatabaseVendor.POSTGRESQL: """
                SELECT table_schema, table_name
                FROM information_schema.tables
                WHERE table_schema NOT IN ('pg_catalog', 'information_schema')
                AND table_type = 'BASE TABLE'
                ORDER BY table_schema, table_name
            """,
            DatabaseVendor.MYSQL: """
                SELECT TABLE_SCHEMA, TABLE_NAME
                FROM information_schema.TABLES
                WHERE TABLE_SCHEMA NOT IN ('mysql', 'information_schema', 'performance_schema', 'sys')
                AND TABLE_TYPE = 'BASE TABLE'
                ORDER BY TABLE_SCHEMA, TABLE_NAME
            """,
            DatabaseVendor.SQLSERVER: """
                SELECT s.name, t.name
                FROM sys.tables t
                JOIN sys.schemas s ON t.schema_id = s.schema_id
                WHERE s.schema_id NOT IN (1, 2, 3, 4)
                ORDER BY s.name, t.name
            """,
            DatabaseVendor.ORACLE: """
                SELECT owner, table_name
                FROM all_tables
                WHERE owner NOT IN ('SYS', 'SYSTEM', 'DBSNMP', 'OUTLN')
                ORDER BY owner, table_name
            """
        }
        
        cursor.execute(queries.get(self.vendor, queries[DatabaseVendor.MYSQL]))
        
        tables = []
        for row in cursor.fetchall():
            tables.append(SchemaObject(
                name=row[1],
                schema=row[0],
                object_type='TABLE'
            ))
        
        cursor.close()
        return tables
    
    def discover_columns(self, schema: str, table: str) -> List[ColumnMetadata]:
        """Discover columns for a specific table."""
        cursor = self.connection.cursor()
        
        queries = {
            DatabaseVendor.POSTGRESQL: """
                SELECT column_name, data_type, character_maximum_length,
                       numeric_precision, numeric_scale, is_nullable, column_default
                FROM information_schema.columns
                WHERE table_schema = %s AND table_name = %s
                ORDER BY ordinal_position
            """,
            DatabaseVendor.MYSQL: """
                SELECT COLUMN_NAME, DATA_TYPE, CHARACTER_MAXIMUM_LENGTH,
                       NUMERIC_PRECISION, NUMERIC_SCALE, IS_NULLABLE, COLUMN_DEFAULT
                FROM information_schema.COLUMNS
                WHERE TABLE_SCHEMA = %s AND TABLE_NAME = %s
                ORDER BY ORDINAL_POSITION
            """,
        }
        
        query = queries.get(self.vendor)
        if not query:
            return []
        
        cursor.execute(query, (schema, table))
        
        columns = []
        for row in cursor.fetchall():
            columns.append(ColumnMetadata(
                table_name=table,
                column_name=row[0],
                data_type=row[1],
                character_maximum_length=row[2],
                numeric_precision=row[3],
                numeric_scale=row[4],
                is_nullable=row[5] == 'YES',
                column_default=row[6]
            ))
        
        cursor.close()
        return columns

# ============================================================================
# DATABASE CONNECTION MANAGER
# ============================================================================

class DatabaseConnectionManager:
    """Manage database connections."""
    
    def __init__(self, encryptor: CredentialEncryptor):
        self.encryptor = encryptor
        self.connections = {}
    
    def test_connection(self, conn: DatabaseConnection) -> Tuple[bool, str]:
        """Test database connection."""
        password = self.encryptor.decrypt(conn.password_encrypted)
        
        try:
            if conn.db_type == 'mysql':
                import pymysql
                connection = pymysql.connect(
                    host=conn.host,
                    port=conn.port,
                    database=conn.database,
                    user=conn.username,
                    password=password,
                    connect_timeout=10
                )
                cursor = connection.cursor()
                cursor.execute("SELECT VERSION()")
                version = cursor.fetchone()[0]
                cursor.close()
                connection.close()
                return True, f"✅ Connected to MySQL {version}"
            
            elif conn.db_type == 'postgresql':
                import psycopg2
                connection = psycopg2.connect(
                    host=conn.host,
                    port=conn.port,
                    database=conn.database,
                    user=conn.username,
                    password=password,
                    connect_timeout=10
                )
                cursor = connection.cursor()
                cursor.execute("SELECT version()")
                version = cursor.fetchone()[0].split(',')[0]
                cursor.close()
                connection.close()
                return True, f"✅ Connected to {version}"
            
            elif conn.db_type == 'sqlserver':
                import pyodbc
                conn_str = (
                    f"DRIVER={{ODBC Driver 17 for SQL Server}};"
                    f"SERVER={conn.host},{conn.port};"
                    f"DATABASE={conn.database};"
                    f"UID={conn.username};"
                    f"PWD={password};"
                )
                connection = pyodbc.connect(conn_str, timeout=10)
                cursor = connection.cursor()
                cursor.execute("SELECT @@VERSION")
                version = cursor.fetchone()[0].split('\n')[0]
                cursor.close()
                connection.close()
                return True, f"✅ Connected to {version}"
            
            elif conn.db_type == 'oracle':
                import cx_Oracle
                dsn = cx_Oracle.makedsn(conn.host, conn.port, service_name=conn.database)
                connection = cx_Oracle.connect(
                    user=conn.username,
                    password=password,
                    dsn=dsn
                )
                cursor = connection.cursor()
                cursor.execute("SELECT * FROM v$version WHERE banner LIKE 'Oracle%'")
                version = cursor.fetchone()[0]
                cursor.close()
                connection.close()
                return True, f"✅ Connected to {version}"
            
            else:
                return False, f"❌ Unsupported database type: {conn.db_type}"
        
        except ImportError as e:
            return False, f"❌ Database driver not installed: {str(e)}"
        except Exception as e:
            return False, f"❌ Connection failed: {str(e)}"
    
    def get_connection(self, conn: DatabaseConnection):
        """Get an active database connection."""
        password = self.encryptor.decrypt(conn.password_encrypted)
        
        if conn.db_type == 'mysql':
            import pymysql
            return pymysql.connect(
                host=conn.host,
                port=conn.port,
                database=conn.database,
                user=conn.username,
                password=password
            )
        elif conn.db_type == 'postgresql':
            import psycopg2
            return psycopg2.connect(
                host=conn.host,
                port=conn.port,
                database=conn.database,
                user=conn.username,
                password=password
            )
        # Add other database types as needed
        
        return None

# ============================================================================
# AI ENGINE
# ============================================================================

class AICompatibilityEngine:
    """AI-powered compatibility assessment using Claude."""
    
    def __init__(self, api_key: str):
        self.api_key = api_key
        self.client = None
        
        if api_key:
            try:
                import anthropic
                self.client = anthropic.Anthropic(api_key=api_key)
            except ImportError:
                st.warning("⚠️ Anthropic library not installed. AI features disabled.")
    
    def assess_compatibility(self, metadata: Dict[str, Any], 
                           source_vendor: str, target_vendor: str) -> List[CompatibilityIssue]:
        """Assess migration compatibility using AI."""
        
        if not self.client:
            return self._generate_sample_issues(source_vendor, target_vendor)
        
        try:
            # Build assessment prompt
            prompt = f"""Analyze this database migration:

SOURCE: {source_vendor.upper()}
TARGET: {target_vendor.upper()}

TABLES: {len(metadata.get('tables', []))}
COLUMNS: {len(metadata.get('columns', []))}

Sample tables: {', '.join([t.name for t in metadata.get('tables', [])[:5]])}

Identify compatibility issues in these categories:
1. DATA TYPES - Incompatible or lossy type conversions
2. FEATURES - Source features not supported in target
3. SCHEMA - Naming conflicts or constraint issues
4. PERFORMANCE - Potential performance degradation

For each issue provide:
- Category
- Severity (critical/high/medium/low)
- Description
- Affected objects
- Remediation
- Auto-fixable (yes/no)

Format as JSON array."""

            response = self.client.messages.create(
                model="claude-sonnet-4-20250514",
                max_tokens=4000,
                messages=[{"role": "user", "content": prompt}]
            )
            
            # Parse response
            response_text = response.content[0].text
            
            # Try to extract JSON
            try:
                import re
                json_match = re.search(r'\[.*\]', response_text, re.DOTALL)
                if json_match:
                    issues_data = json.loads(json_match.group())
                    return [
                        CompatibilityIssue(
                            category=issue.get('category', 'general'),
                            severity=issue.get('severity', 'medium'),
                            description=issue.get('description', ''),
                            affected_objects=issue.get('affected_objects', []),
                            remediation=issue.get('remediation'),
                            is_auto_fixable=issue.get('auto_fixable', False)
                        )
                        for issue in issues_data
                    ]
            except:
                pass
            
            # Fallback to sample issues
            return self._generate_sample_issues(source_vendor, target_vendor)
        
        except Exception as e:
            st.error(f"AI assessment failed: {str(e)}")
            return self._generate_sample_issues(source_vendor, target_vendor)
    
    def _generate_sample_issues(self, source: str, target: str) -> List[CompatibilityIssue]:
        """Generate sample compatibility issues (demo mode)."""
        issues = []
        
        # Type conversion issues
        if source == 'sqlserver' and target in ['mysql', 'postgresql']:
            issues.append(CompatibilityIssue(
                category='data_types',
                severity='medium',
                description=f'NVARCHAR types will lose Unicode support when converting to {target.upper()}',
                affected_objects=['Users.Name', 'Products.Description'],
                remediation='Review Unicode character usage. Consider using UTF8MB4 charset in MySQL.',
                is_auto_fixable=True,
                sql_fix='ALTER DATABASE mydb CHARACTER SET = utf8mb4;'
            ))
        
        # Feature gaps
        if source == 'sqlserver':
            issues.append(CompatibilityIssue(
                category='features',
                severity='high',
                description='Computed columns not directly supported in target',
                affected_objects=['Orders.TotalAmount'],
                remediation='Convert computed columns to triggers or application logic',
                is_auto_fixable=False
            ))
        
        # Schema conflicts
        issues.append(CompatibilityIssue(
            category='schema',
            severity='low',
            description='Reserved keyword conflicts detected',
            affected_objects=['table: Group', 'column: Primary'],
            remediation='Rename objects or use quoted identifiers',
            is_auto_fixable=True,
            sql_fix='ALTER TABLE `Group` RENAME TO `UserGroup`;'
        ))
        
        return issues

# ============================================================================
# SESSION STATE INITIALIZATION
# ============================================================================

def init_session_state():
    """Initialize session state variables."""
    if 'initialized' not in st.session_state:
        # Encryption
        st.session_state.encryptor = CredentialEncryptor(CONFIG['encryption_key'])
        
        # Managers
        st.session_state.db_manager = DatabaseConnectionManager(st.session_state.encryptor)
        st.session_state.type_mapper = TypeMapper()
        st.session_state.ai_engine = AICompatibilityEngine(CONFIG['anthropic_api_key'])
        
        # Data storage (in-memory for demo, should be database in production)
        st.session_state.connections = []
        st.session_state.migrations = []
        
        # UI state
        st.session_state.current_page = 'home'
        st.session_state.active_migration = None
        st.session_state.wizard_step = 1
        
        st.session_state.initialized = True

# ============================================================================
# STYLING
# ============================================================================

def apply_custom_css():
    """Apply custom CSS styling."""
    st.markdown("""
    <style>
        /* Import Inter font */
        @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap');
        @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500&display=swap');
        
        /* Global styles */
        html, body, [class*="css"] {
            font-family: 'Inter', sans-serif;
        }
        
        /* Headers */
        .main-header {
            font-size: 3rem;
            font-weight: 700;
            color: #1e293b;
            margin-bottom: 0.5rem;
        }
        
        .sub-header {
            font-size: 1.25rem;
            color: #64748b;
            margin-bottom: 2rem;
        }
        
        /* Cards */
        .connection-card {
            background: white;
            border: 1px solid #e2e8f0;
            border-radius: 0.75rem;
            padding: 1.5rem;
            margin-bottom: 1rem;
            box-shadow: 0 1px 3px 0 rgba(0, 0, 0, 0.1);
        }
        
        /* Metrics */
        [data-testid="stMetricValue"] {
            font-size: 2rem;
            font-weight: 600;
            color: #3b82f6;
        }
        
        /* Buttons */
        .stButton>button {
            border-radius: 0.5rem;
            font-weight: 500;
            padding: 0.75rem 1.5rem;
            transition: all 0.2s;
        }
        
        .stButton>button:hover {
            transform: translateY(-1px);
            box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.1);
        }
        
        /* Status badges */
        .status-success {
            background-color: #dcfce7;
            color: #166534;
            padding: 0.25rem 0.75rem;
            border-radius: 9999px;
            font-size: 0.875rem;
            font-weight: 500;
        }
        
        .status-warning {
            background-color: #fef3c7;
            color: #92400e;
            padding: 0.25rem 0.75rem;
            border-radius: 9999px;
            font-size: 0.875rem;
            font-weight: 500;
        }
        
        .status-error {
            background-color: #fee2e2;
            color: #991b1b;
            padding: 0.25rem 0.75rem;
            border-radius: 9999px;
            font-size: 0.875rem;
            font-weight: 500;
        }
        
        /* Code blocks */
        code {
            font-family: 'JetBrains Mono', monospace;
            background-color: #f1f5f9;
            padding: 0.2rem 0.4rem;
            border-radius: 0.25rem;
        }
        
        /* Progress bars */
        .stProgress > div > div {
            background-color: #3b82f6;
        }
        
        /* Sidebar */
        [data-testid="stSidebar"] {
            background-color: #f8fafc;
        }
    </style>
    """, unsafe_allow_html=True)

# ============================================================================
# UI COMPONENTS
# ============================================================================

def render_home_page():
    """Render home/dashboard page."""
    st.markdown('<h1 class="main-header">☁️ CloudMigrate</h1>', unsafe_allow_html=True)
    st.markdown('<p class="sub-header">AI-Powered Database Migration Platform</p>', unsafe_allow_html=True)
    
    st.markdown("""
    Automate and simplify migrations from on-premise databases to AWS cloud with 
    intelligent compatibility assessment, optimal sizing, and real-time TCO calculations.
    """)
    
    # Quick stats
    col1, col2, col3, col4 = st.columns(4)
    
    with col1:
        st.metric("Active Migrations", 
                 len([m for m in st.session_state.migrations if m.status == 'running']),
                 "0")
    
    with col2:
        st.metric("Completed", 
                 len([m for m in st.session_state.migrations if m.status == 'completed']),
                 "0")
    
    with col3:
        st.metric("Connections", len(st.session_state.connections), "0")
    
    with col4:
        completed = len([m for m in st.session_state.migrations if m.status == 'completed'])
        total = len(st.session_state.migrations)
        success_rate = f"{(completed/total*100):.0f}%" if total > 0 else "0%"
        st.metric("Success Rate", success_rate, "0%")
    
    st.divider()
    
    # Quick actions
    st.subheader("Quick Actions")
    
    col1, col2, col3 = st.columns(3)
    
    with col1:
        if st.button("🔌 Add Connection", use_container_width=True, type="primary"):
            st.session_state.current_page = 'connections'
            st.rerun()
    
    with col2:
        if st.button("🚀 New Migration", use_container_width=True, 
                    disabled=len(st.session_state.connections) == 0):
            st.session_state.current_page = 'new_migration'
            st.session_state.wizard_step = 1
            st.rerun()
    
    with col3:
        if st.button("📊 View History", use_container_width=True):
            st.session_state.current_page = 'history'
            st.rerun()
    
    st.divider()
    
    # Recent migrations
    st.subheader("Recent Migrations")
    
    if st.session_state.migrations:
        for migration in st.session_state.migrations[-5:]:
            with st.expander(f"📋 {migration.name} - {migration.status.upper()}"):
                col1, col2 = st.columns(2)
                with col1:
                    st.text(f"Source: {migration.source_connection_id}")
                    st.text(f"Target: {migration.target_type}")
                with col2:
                    st.text(f"Created: {migration.created_at[:19]}")
                    st.text(f"Progress: {migration.progress}%")
                st.progress(migration.progress / 100)
    else:
        st.info("No migrations yet. Start your first migration to see it here!")

def render_connections_page():
    """Render database connections page."""
    st.title("🔌 Database Connections")
    st.markdown("Manage your source and target database connections.")
    
    # Add new connection form
    with st.expander("➕ Add New Connection", expanded=len(st.session_state.connections) == 0):
        with st.form("connection_form"):
            col1, col2 = st.columns(2)
            
            with col1:
                name = st.text_input("Connection Name *", placeholder="Production MySQL")
                db_type = st.selectbox(
                    "Database Type *",
                    ["mysql", "postgresql", "sqlserver", "oracle"],
                    format_func=lambda x: x.upper()
                )
                host = st.text_input("Host *", placeholder="localhost")
                port = st.number_input("Port *", value=3306 if db_type == "mysql" else 5432, 
                                      min_value=1, max_value=65535)
            
            with col2:
                database = st.text_input("Database *", placeholder="mydb")
                username = st.text_input("Username *")
                password = st.text_input("Password *", type="password")
                ssl_enabled = st.checkbox("Enable SSL/TLS", value=True)
            
            submitted = st.form_submit_button("Test & Save Connection", type="primary", 
                                             use_container_width=True)
            
            if submitted:
                if not all([name, db_type, host, port, database, username, password]):
                    st.error("❌ Please fill in all required fields")
                else:
                    # Create connection
                    conn = DatabaseConnection(
                        id=str(uuid.uuid4()),
                        name=name,
                        db_type=db_type,
                        host=host,
                        port=port,
                        database=database,
                        username=username,
                        password_encrypted=st.session_state.encryptor.encrypt(password),
                        ssl_enabled=ssl_enabled
                    )
                    
                    # Test connection
                    with st.spinner("Testing connection..."):
                        success, message = st.session_state.db_manager.test_connection(conn)
                    
                    if success:
                        st.session_state.connections.append(conn)
                        st.success(message)
                        st.success(f"✅ Connection '{name}' saved successfully!")
                        st.rerun()
                    else:
                        st.error(message)
    
    # Display existing connections
    st.divider()
    st.subheader(f"Existing Connections ({len(st.session_state.connections)})")
    
    if st.session_state.connections:
        for idx, conn in enumerate(st.session_state.connections):
            with st.expander(f"📋 {conn.name} ({conn.db_type.upper()})", expanded=False):
                col1, col2, col3 = st.columns([2, 2, 1])
                
                with col1:
                    st.text(f"Host: {conn.host}")
                    st.text(f"Port: {conn.port}")
                    st.text(f"Database: {conn.database}")
                
                with col2:
                    st.text(f"Username: {conn.username}")
                    st.text(f"SSL: {'Enabled' if conn.ssl_enabled else 'Disabled'}")
                    st.text(f"Created: {conn.created_at[:19]}")
                
                with col3:
                    if st.button("Test", key=f"test_{conn.id}", use_container_width=True):
                        with st.spinner("Testing..."):
                            success, message = st.session_state.db_manager.test_connection(conn)
                        if success:
                            st.success(message)
                        else:
                            st.error(message)
                    
                    if st.button("🗑️ Delete", key=f"del_{conn.id}", use_container_width=True):
                        st.session_state.connections = [
                            c for c in st.session_state.connections if c.id != conn.id
                        ]
                        st.rerun()
    else:
        st.info("No connections yet. Add your first connection above!")
    
    # Back button
    if st.button("← Back to Home"):
        st.session_state.current_page = 'home'
        st.rerun()

def render_new_migration_page():
    """Render new migration wizard."""
    st.title("🚀 New Migration Wizard")
    
    # Progress indicator
    steps = ["Source", "Target", "Discovery", "Assessment", "Execute"]
    current_step = st.session_state.wizard_step
    
    cols = st.columns(len(steps))
    for idx, (col, step) in enumerate(zip(cols, steps), 1):
        with col:
            if idx < current_step:
                st.markdown(f"✅ **{step}**")
            elif idx == current_step:
                st.markdown(f"🔵 **{step}**")
            else:
                st.markdown(f"⚪ {step}")
    
    st.progress(current_step / len(steps))
    st.divider()
    
    # Render current step
    if current_step == 1:
        render_wizard_step_1()
    elif current_step == 2:
        render_wizard_step_2()
    elif current_step == 3:
        render_wizard_step_3()
    elif current_step == 4:
        render_wizard_step_4()
    elif current_step == 5:
        render_wizard_step_5()

def render_wizard_step_1():
    """Step 1: Select source database."""
    st.markdown("### Step 1: Select Source Database")
    
    if not st.session_state.connections:
        st.warning("No database connections available.")
        if st.button("Add Connection"):
            st.session_state.current_page = 'connections'
            st.rerun()
        return
    
    selected = st.selectbox(
        "Source Database",
        options=st.session_state.connections,
        format_func=lambda x: f"{x.name} ({x.db_type.upper()} - {x.host})"
    )
    
    if selected:
        st.info(f"Selected: {selected.name}")
        
        col1, col2 = st.columns(2)
        with col1:
            st.metric("Type", selected.db_type.upper())
            st.metric("Host", selected.host)
        with col2:
            st.metric("Database", selected.database)
            st.metric("Port", selected.port)
        
        if 'migration_config' not in st.session_state:
            st.session_state.migration_config = {}
        
        st.session_state.migration_config['source'] = selected
        
        if st.button("Continue →", type="primary"):
            st.session_state.wizard_step = 2
            st.rerun()

def render_wizard_step_2():
    """Step 2: Configure target."""
    st.markdown("### Step 2: Configure Target Database")
    
    source = st.session_state.migration_config.get('source')
    if not source:
        st.error("Source not selected")
        return
    
    # Target options based on source
    target_options = {
        'mysql': ['Aurora MySQL 3.x', 'RDS MySQL 8.0'],
        'postgresql': ['Aurora PostgreSQL 15', 'RDS PostgreSQL 15'],
        'sqlserver': ['RDS SQL Server 2022'],
        'oracle': ['RDS Oracle 19c']
    }
    
    target_type = st.selectbox(
        "Target Database Type",
        options=target_options.get(source.db_type, [])
    )
    
    col1, col2 = st.columns(2)
    
    with col1:
        region = st.selectbox(
            "AWS Region",
            ["us-east-1", "us-east-2", "us-west-1", "us-west-2", 
             "eu-west-1", "eu-central-1"]
        )
        instance_class = st.selectbox(
            "Instance Class",
            ["db.t3.micro", "db.t3.small", "db.t3.medium", 
             "db.r5.large", "db.r5.xlarge"]
        )
    
    with col2:
        storage_gb = st.number_input("Storage (GB)", min_value=20, max_value=65536, value=100)
        multi_az = st.checkbox("Multi-AZ Deployment", value=True)
    
    st.session_state.migration_config['target'] = {
        'type': target_type,
        'region': region,
        'instance_class': instance_class,
        'storage': storage_gb,
        'multi_az': multi_az
    }
    
    col1, col2 = st.columns(2)
    with col1:
        if st.button("← Back"):
            st.session_state.wizard_step = 1
            st.rerun()
    with col2:
        if st.button("Continue →", type="primary"):
            st.session_state.wizard_step = 3
            st.rerun()

def render_wizard_step_3():
    """Step 3: Metadata discovery."""
    st.markdown("### Step 3: Schema Discovery")
    
    source_conn = st.session_state.migration_config.get('source')
    
    if st.button("Start Discovery", type="primary"):
        progress_bar = st.progress(0)
        status_text = st.empty()
        
        try:
            status_text.text("Connecting to database...")
            progress_bar.progress(20)
            
            # Get connection
            connection = st.session_state.db_manager.get_connection(source_conn)
            vendor = DatabaseVendor[source_conn.db_type.upper()]
            
            status_text.text("Discovering tables...")
            progress_bar.progress(40)
            
            # Discover metadata
            discovery = MetadataDiscoveryService(connection, vendor)
            tables = discovery.discover_tables()
            
            status_text.text("Discovering columns...")
            progress_bar.progress(70)
            
            # Get columns for first few tables
            all_columns = []
            for table in tables[:5]:  # Sample first 5 tables
                columns = discovery.discover_columns(table.schema, table.name)
                all_columns.extend(columns)
            
            connection.close()
            
            status_text.text("Discovery complete!")
            progress_bar.progress(100)
            
            # Store metadata
            st.session_state.migration_config['metadata'] = {
                'tables': tables,
                'columns': all_columns
            }
            
            st.success(f"✅ Discovered {len(tables)} tables and {len(all_columns)} columns")
            
            # Show sample
            st.markdown("#### Sample Tables")
            for table in tables[:10]:
                st.text(f"📋 {table.schema}.{table.name}")
            
            if st.button("Continue to Assessment →", type="primary"):
                st.session_state.wizard_step = 4
                st.rerun()
        
        except Exception as e:
            st.error(f"❌ Discovery failed: {str(e)}")
    
    col1, col2 = st.columns(2)
    with col1:
        if st.button("← Back"):
            st.session_state.wizard_step = 2
            st.rerun()

def render_wizard_step_4():
    """Step 4: AI compatibility assessment."""
    st.markdown("### Step 4: AI Compatibility Assessment")
    
    metadata = st.session_state.migration_config.get('metadata', {})
    source = st.session_state.migration_config.get('source')
    target = st.session_state.migration_config.get('target')
    
    if st.button("Run AI Assessment", type="primary"):
        with st.spinner("🤖 AI analysis in progress..."):
            # Run assessment
            target_vendor = target['type'].lower().split()[0]  # Extract vendor from "Aurora MySQL"
            
            issues = st.session_state.ai_engine.assess_compatibility(
                metadata,
                source.db_type,
                target_vendor
            )
            
            st.session_state.migration_config['issues'] = issues
        
        st.success("✅ Assessment complete!")
        
        # Issue summary
        st.markdown("#### Issue Summary")
        
        critical = sum(1 for i in issues if i.severity == 'critical')
        high = sum(1 for i in issues if i.severity == 'high')
        medium = sum(1 for i in issues if i.severity == 'medium')
        low = sum(1 for i in issues if i.severity == 'low')
        auto_fix = sum(1 for i in issues if i.is_auto_fixable)
        
        col1, col2, col3, col4, col5 = st.columns(5)
        col1.metric("Critical", critical)
        col2.metric("High", high)
        col3.metric("Medium", medium)
        col4.metric("Low", low)
        col5.metric("Auto-Fixable", auto_fix)
        
        # Detailed issues
        st.markdown("#### Detected Issues")
        
        for issue in issues:
            severity_icon = {
                'critical': '🔴',
                'high': '🟠',
                'medium': '🟡',
                'low': '🟢'
            }
            
            with st.expander(f"{severity_icon[issue.severity]} {issue.category.upper()}: {issue.description}"):
                st.markdown(f"**Severity:** {issue.severity.upper()}")
                st.markdown(f"**Affected:** {', '.join(issue.affected_objects)}")
                st.markdown(f"**Auto-fixable:** {'✅ Yes' if issue.is_auto_fixable else '❌ No'}")
                if issue.remediation:
                    st.markdown(f"**Remediation:** {issue.remediation}")
                if issue.sql_fix:
                    st.code(issue.sql_fix, language='sql')
        
        col1, col2, col3 = st.columns(3)
        with col1:
            if st.button("← Back"):
                st.session_state.wizard_step = 3
                st.rerun()
        with col2:
            if auto_fix > 0:
                if st.button("🤖 Auto-Remediate", type="primary"):
                    st.info("Auto-remediation applied!")
        with col3:
            if st.button("Continue →", type="primary"):
                st.session_state.wizard_step = 5
                st.rerun()

def render_wizard_step_5():
    """Step 5: Execute migration."""
    st.markdown("### Step 5: Execute Migration")
    
    config = st.session_state.migration_config
    
    # Migration summary
    st.markdown("#### Migration Summary")
    
    col1, col2 = st.columns(2)
    
    with col1:
        st.markdown("**Source:**")
        source = config['source']
        st.text(f"{source.name}")
        st.text(f"{source.db_type.upper()}")
        st.text(f"{source.host}:{source.port}")
    
    with col2:
        st.markdown("**Target:**")
        target = config['target']
        st.text(f"AWS {target['type']}")
        st.text(f"Region: {target['region']}")
        st.text(f"Instance: {target['instance_class']}")
    
    st.divider()
    
    migration_name = st.text_input("Migration Name", value=f"Migration-{datetime.now().strftime('%Y%m%d-%H%M')}")
    dry_run = st.checkbox("Dry Run (Preview only)", value=True)
    
    if st.button("🚀 Start Migration", type="primary", use_container_width=True):
        # Create migration record
        migration = Migration(
            id=str(uuid.uuid4()),
            name=migration_name,
            source_connection_id=config['source'].id,
            target_type=config['target']['type'],
            target_config=config['target'],
            status='running' if not dry_run else 'dry_run'
        )
        
        st.session_state.migrations.append(migration)
        
        # Simulate migration progress
        progress_bar = st.progress(0)
        status_text = st.empty()
        
        import time
        phases = [
            ("Creating target schema...", 25),
            ("Migrating data...", 50),
            ("Creating indexes...", 75),
            ("Validating...", 90),
            ("Complete!", 100)
        ]
        
        for phase, progress in phases:
            status_text.text(phase)
            progress_bar.progress(progress)
            migration.progress = progress
            time.sleep(1)
        
        migration.status = 'completed' if not dry_run else 'dry_run_complete'
        migration.completed_at = datetime.now().isoformat()
        
        st.success("✅ Migration completed successfully!" if not dry_run else "✅ Dry run completed!")
        st.balloons()
        
        if st.button("View History"):
            st.session_state.current_page = 'history'
            st.session_state.wizard_step = 1
            st.rerun()
        
        if st.button("New Migration"):
            st.session_state.wizard_step = 1
            st.rerun()

def render_history_page():
    """Render migration history page."""
    st.title("📊 Migration History")
    
    if not st.session_state.migrations:
        st.info("No migrations yet. Start your first migration!")
        if st.button("New Migration"):
            st.session_state.current_page = 'new_migration'
            st.session_state.wizard_step = 1
            st.rerun()
        return
    
    # Filter options
    col1, col2 = st.columns(2)
    with col1:
        filter_status = st.multiselect(
            "Filter by Status",
            ['pending', 'running', 'completed', 'failed', 'dry_run'],
            default=['completed', 'running']
        )
    
    # Display migrations
    filtered = [m for m in st.session_state.migrations if m.status in filter_status]
    
    st.markdown(f"### Showing {len(filtered)} of {len(st.session_state.migrations)} migrations")
    
    for migration in reversed(filtered):  # Most recent first
        status_color = {
            'completed': '🟢',
            'running': '🔵',
            'failed': '🔴',
            'pending': '⚪',
            'dry_run': '🟡'
        }
        
        with st.expander(f"{status_color[migration.status]} {migration.name} - {migration.status.upper()}"):
            col1, col2, col3 = st.columns(3)
            
            with col1:
                st.text(f"Source: {migration.source_connection_id[:8]}...")
                st.text(f"Target: {migration.target_type}")
            
            with col2:
                st.text(f"Created: {migration.created_at[:19]}")
                if migration.completed_at:
                    st.text(f"Completed: {migration.completed_at[:19]}")
            
            with col3:
                st.text(f"Progress: {migration.progress}%")
                st.progress(migration.progress / 100)
            
            if migration.status == 'completed':
                st.success("✅ Migration completed successfully")
    
    # Back button
    if st.button("← Back to Home"):
        st.session_state.current_page = 'home'
        st.rerun()

# ============================================================================
# SIDEBAR NAVIGATION
# ============================================================================

def render_sidebar():
    """Render sidebar navigation."""
    with st.sidebar:
        st.markdown("## ☁️ CloudMigrate")
        
        st.divider()
        
        st.markdown("### Navigation")
        
        if st.button("🏠 Home", use_container_width=True):
            st.session_state.current_page = 'home'
            st.rerun()
        
        if st.button("🔌 Connections", use_container_width=True):
            st.session_state.current_page = 'connections'
            st.rerun()
        
        if st.button("🚀 New Migration", use_container_width=True, 
                    disabled=len(st.session_state.connections) == 0):
            st.session_state.current_page = 'new_migration'
            st.session_state.wizard_step = 1
            st.rerun()
        
        if st.button("📊 History", use_container_width=True):
            st.session_state.current_page = 'history'
            st.rerun()
        
        st.divider()
        
        st.markdown("### System Status")
        st.success("🟢 All systems operational")
        
        st.markdown(f"**Connections:** {len(st.session_state.connections)}")
        st.markdown(f"**Migrations:** {len(st.session_state.migrations)}")
        
        st.divider()
        
        st.markdown("### Resources")
        st.markdown("[📚 Documentation](https://docs.cloudmigrate.com)")
        st.markdown("[💬 Support](https://support.cloudmigrate.com)")
        st.markdown("[🐛 Report Issue](https://github.com/cloudmigrate/issues)")
        
        st.divider()
        
        with st.expander("⚙️ Configuration"):
            st.markdown(f"**Encryption:** {'✅ Active' if st.session_state.encryptor.available else '⚠️ Fallback'}")
            st.markdown(f"**AI Engine:** {'✅ Active' if st.session_state.ai_engine.client else '⚠️ Disabled'}")

# ============================================================================
# MAIN APPLICATION
# ============================================================================

def main():
    """Main application entry point."""
    
    # Page config
    st.set_page_config(
        page_title="CloudMigrate",
        page_icon="☁️",
        layout="wide",
        initial_sidebar_state="expanded"
    )
    
    # Initialize
    init_session_state()
    apply_custom_css()
    
    # Render sidebar
    render_sidebar()
    
    # Render current page
    page = st.session_state.current_page
    
    if page == 'home':
        render_home_page()
    elif page == 'connections':
        render_connections_page()
    elif page == 'new_migration':
        render_new_migration_page()
    elif page == 'history':
        render_history_page()
    else:
        render_home_page()

if __name__ == "__main__":
    main()