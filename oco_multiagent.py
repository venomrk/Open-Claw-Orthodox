#!/usr/bin/env python3
"""
Open-Claw Orthodox (OC-O) v2.0
Hierarchical Multi-Agent Architecture with Brain-Agent Orchestration
Security-First Design with Fail-Closed Enforcement

Cross-platform compatible (Windows/Linux/macOS)
"""

import re
import json
import hashlib
import sqlite3
import logging
import ipaddress
import subprocess
import queue
import uuid
from enum import Enum, auto
from dataclasses import dataclass, field, asdict
from typing import Optional, List, Dict, Any, Tuple, Callable, Set
from datetime import datetime
from pathlib import Path
from abc import ABC, abstractmethod
from concurrent.futures import ThreadPoolExecutor, Future
from threading import Lock, Event, Thread
import threading
import time
import os
import sys
import platform
from collections import defaultdict

# Configuration
CONFIG = {
    "vpn_check_interval": 30,
    "ip_rotation_hours": 24,
    "max_payload_size": 4096,
    "allowed_domains": ["api.openai.com", "api.anthropic.com", "localhost"],
    "allowed_models": ["gpt-4", "gpt-3.5-turbo", "claude-3-opus", "claude-3-sonnet"],
    "log_db_path": os.path.join(os.path.dirname(os.path.abspath(__file__)), "oco_audit.db"),
    "max_workers": 4,
    "task_timeout": 300,  # seconds
    "worker_pool_size": 3,
    "strict_mode": True,
    "enable_parallel_execution": True,
    "platform": platform.system(),  # Windows, Linux, Darwin
}

# Security Patterns
SENSITIVE_PATTERNS = {
    "api_key": re.compile('[a-zA-Z0-9_-]{20,50}', re.IGNORECASE),
    "private_key": re.compile('-----BEGIN (RSA|EC|OPENSSH|PGP) PRIVATE KEY-----'),
    "password": re.compile('(password|passwd|pwd)\\s*[=:]\\s*\\S+', re.IGNORECASE),
    "email": re.compile('\\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Z|a-z]{2,}\\b'),
    "ip_address": re.compile('\\b(?:[0-9]{1,3}\\.){3}[0-9]{1,3}\\b'),
    "path_unix": re.compile('(/(?:home|Users|root|etc|var|opt|usr)/[^\\s]+)'),
    "path_windows": re.compile('[A-Za-z]:\\\\(?:Users|Program Files|Windows)[^\\\\]*'),
    "wallet_btc": re.compile('\\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\\b'),
    "wallet_eth": re.compile('\\b0x[a-fA-F0-9]{40}\\b'),
    "ssn": re.compile('\\b\\d{3}-\\d{2}-\\d{4}\\b'),
    "credit_card": re.compile('\\b(?:\\d[ -]*?){13,16}\\b'),
    "token_bearer": re.compile('Bearer\\s+[a-zA-Z0-9_\\-\\.]+', re.IGNORECASE),
}

class SecurityException(Exception):
    """Critical security violation - triggers fail-closed"""
    pass

class PolicyViolation(Exception):
    """Policy engine rejection"""
    pass

class VPNError(Exception):
    """VPN connectivity failure"""
    pass

class WorkerException(Exception):
    """Worker agent failure"""
    pass

class DataClassification(Enum):
    CLEAN = auto()
    SENSITIVE = auto()
    AMBIGUOUS = auto()
    BLOCKED = auto()

class WorkerType(Enum):
    RESEARCH = "research"           # Information gathering
    CODE = "code"                   # Code generation/analysis
    SECURITY = "security"           # Security audit/review
    DATA = "data"                   # Data processing (sanitized only)
    NETWORK = "network"             # Network operations (VPN required)
    VALIDATION = "validation"       # Output validation

class TaskPriority(Enum):
    CRITICAL = 1
    HIGH = 2
    NORMAL = 3
    LOW = 4

@dataclass
class InspectionResult:
    classification: DataClassification
    findings: List[Dict[str, Any]] = field(default_factory=list)
    redacted_content: Optional[str] = None
    confidence: float = 0.0

@dataclass
class SubTask:
    subtask_id: str
    parent_task_id: str
    worker_type: WorkerType
    instruction: str
    context: Dict[str, Any] = field(default_factory=dict)
    priority: TaskPriority = TaskPriority.NORMAL
    dependencies: List[str] = field(default_factory=list)
    timestamp: datetime = field(default_factory=datetime.now)
    status: str = "pending"  # pending, running, completed, failed, blocked
    result: Optional[Dict[str, Any]] = None
    audit_trail: List[Dict] = field(default_factory=list)

@dataclass
class MasterTask:
    task_id: str
    objective: str
    context: Dict[str, Any] = field(default_factory=dict)
    subtasks: List[SubTask] = field(default_factory=list)
    strategy: Dict[str, Any] = field(default_factory=dict)
    created_at: datetime = field(default_factory=datetime.now)
    completed_at: Optional[datetime] = None
    status: str = "initialized"
    final_output: Optional[str] = None

class AuditLogger:
    """Immutable audit trail with cryptographic integrity"""
    
    def __init__(self, db_path: str = CONFIG["log_db_path"]):
        self.db_path = db_path
        self._init_db()
        self._lock = Lock()
        
    def _init_db(self):
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Main audit log
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                task_id TEXT NOT NULL,
                agent_type TEXT NOT NULL,
                event_type TEXT NOT NULL,
                details TEXT,
                hash_chain TEXT NOT NULL,
                previous_hash TEXT
            )
        ''')
        
        # Decisions log
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS decisions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                task_id TEXT NOT NULL,
                subtask_id TEXT,
                gate TEXT NOT NULL,
                decision TEXT NOT NULL,
                reason TEXT,
                timestamp TEXT NOT NULL
            )
        ''')
        
        # Agent operations log
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS agent_operations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                agent_id TEXT NOT NULL,
                agent_type TEXT NOT NULL,
                operation TEXT NOT NULL,
                task_id TEXT,
                details TEXT
            )
        ''')
        
        # Multi-agent coordination log
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS coordination_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                master_task_id TEXT NOT NULL,
                brain_action TEXT NOT NULL,
                worker_assignments TEXT,
                dependencies TEXT,
                rationale TEXT
            )
        ''')
        
        conn.commit()
        conn.close()
    
    def _compute_hash(self, data: str, previous_hash: str = "") -> str:
        content = f"{previous_hash}:{data}:{datetime.now().isoformat()}"
        return hashlib.sha256(content.encode()).hexdigest()[:32]
    
    def log(self, task_id: str, agent_type: str, event_type: str, details: Dict[str, Any]):
        with self._lock:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute(
                "SELECT hash_chain FROM audit_log ORDER BY id DESC LIMIT 1"
            )
            result = cursor.fetchone()
            previous_hash = result[0] if result else "0" * 32
            
            details_str = json.dumps(details, default=str)
            current_hash = self._compute_hash(f"{task_id}:{agent_type}:{event_type}:{details_str}", previous_hash)
            
            cursor.execute('''
                INSERT INTO audit_log (timestamp, task_id, agent_type, event_type, details, hash_chain, previous_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            ''', (
                datetime.now().isoformat(),
                task_id,
                agent_type,
                event_type,
                details_str,
                current_hash,
                previous_hash
            ))
            
            conn.commit()
            conn.close()
    
    def log_decision(self, task_id: str, gate: str, decision: str, reason: str, subtask_id: str = None):
        with self._lock:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO decisions (task_id, subtask_id, gate, decision, reason, timestamp)
                VALUES (?, ?, ?, ?, ?, ?)
            ''', (task_id, subtask_id, gate, decision, reason, datetime.now().isoformat()))
            conn.commit()
            conn.close()
    
    def log_agent_op(self, agent_id: str, agent_type: str, operation: str, task_id: str, details: Dict):
        with self._lock:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO agent_operations (timestamp, agent_id, agent_type, operation, task_id, details)
                VALUES (?, ?, ?, ?, ?, ?)
            ''', (
                datetime.now().isoformat(),
                agent_id,
                agent_type,
                operation,
                task_id,
                json.dumps(details, default=str)
            ))
            conn.commit()
            conn.close()
    
    def log_coordination(self, master_task_id: str, brain_action: str, assignments: List[Dict], dependencies: List[str], rationale: str):
        with self._lock:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO coordination_log (timestamp, master_task_id, brain_action, worker_assignments, dependencies, rationale)
                VALUES (?, ?, ?, ?, ?, ?)
            ''', (
                datetime.now().isoformat(),
                master_task_id,
                brain_action,
                json.dumps(assignments),
                json.dumps(dependencies),
                rationale
            ))
            conn.commit()
            conn.close()

class VPNManager:
    """VPN connectivity with kill-switch enforcement (Cross-platform)"""
    
    def __init__(self, audit_logger: AuditLogger):
        self.enabled = False
        self.current_ip: Optional[str] = None
        self._monitor_thread: Optional[Thread] = None
        self._stop_event = Event()
        self._lock = Lock()
        self._platform = CONFIG["platform"]
        self.audit = audit_logger
        
    def start_monitoring(self):
        self._monitor_thread = Thread(target=self._monitor_loop, daemon=True)
        self._monitor_thread.start()
        logging.info(f"VPN monitoring started (platform: {self._platform})")
        
    def _monitor_loop(self):
        while not self._stop_event.is_set():
            try:
                if not self.verify_connection():
                    logging.warning("VPN verification returned False — monitoring continues")
                    self.audit.log("VPN_MONITOR", "VPN_MANAGER", "VPN_DOWN", {"message": "VPN verification failed"})
                else:
                    self.audit.log("VPN_MONITOR", "VPN_MANAGER", "VPN_UP", {"current_ip": self.current_ip})
            except Exception as e:
                logging.warning(f"VPN monitor check error (non-fatal): {e}")
                self.audit.log("VPN_MONITOR", "VPN_MANAGER", "VPN_MONITOR_ERROR", {"error": str(e)})
            self._stop_event.wait(CONFIG["vpn_check_interval"])
    
    def verify_connection(self) -> bool:
        """Cross-platform VPN verification"""
        try:
            if self._platform == "Windows":
                return self._verify_windows()
            else:
                return self._verify_unix()
        except Exception as e:
            logging.error(f"VPN check error: {e}")
            return False
    
    def _verify_windows(self) -> bool:
        """Windows VPN check using ipconfig and route print"""
        try:
            result = subprocess.run(
                ["ipconfig", "/all"],
                capture_output=True,
                text=True,
                timeout=5,
                creationflags=subprocess.CREATE_NO_WINDOW if hasattr(subprocess, 'CREATE_NO_WINDOW') else 0
            )
            
            vpn_indicators = ['tap', 'tun', 'vpn', 'wireguard', 'wintun', 'nordlynx']
            has_vpn_adapter = any(ind in result.stdout.lower() for ind in vpn_indicators)
            
            # Try to get external IP
            try:
                ip_check = subprocess.run(
                    ["powershell", "-Command", "(Invoke-WebRequest -Uri 'https://api.ipify.org' -TimeoutSec 5 -UseBasicParsing).Content"],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    creationflags=subprocess.CREATE_NO_WINDOW if hasattr(subprocess, 'CREATE_NO_WINDOW') else 0
                )
                if ip_check.returncode == 0:
                    self.current_ip = ip_check.stdout.strip()
                    return has_vpn_adapter and self._is_vpn_ip(self.current_ip)
            except:
                pass
            
            return has_vpn_adapter
        except:
            return False
    
    def _verify_unix(self) -> bool:
        """Linux/macOS VPN check"""
        try:
            result = subprocess.run(
                ["ip", "route", "show", "default"],
                capture_output=True,
                text=True,
                timeout=5
            )
            
            vpn_indicators = ['tun', 'wg', 'ppp', 'vpn']
            has_vpn_route = any(ind in result.stdout.lower() for ind in vpn_indicators)
            
            ip_check = subprocess.run(
                ["curl", "-s", "--max-time", "5", "https://api.ipify.org"],
                capture_output=True,
                text=True
            )
            
            if ip_check.returncode == 0:
                self.current_ip = ip_check.stdout.strip()
                return has_vpn_route and self._is_vpn_ip(self.current_ip)
            
            return False
        except:
            return False
    
    def _is_vpn_ip(self, ip: str) -> bool:
        try:
            blocked_ranges = [
                ipaddress.ip_network("10.0.0.0/8"),
                ipaddress.ip_network("172.16.0.0/12"),
                ipaddress.ip_network("192.168.0.0/16"),
            ]
            ip_obj = ipaddress.ip_address(ip)
            return not any(ip_obj in net for net in blocked_ranges)
        except:
            return False
    
    def _trigger_killswitch(self, reason: str):
        """Cross-platform kill-switch (logs only in demo mode)"""
        logging.critical(f"KILL-SWITCH ACTIVATED: {reason}")
        self.audit.log("KILLSWITCH", "VPN_MANAGER", "ACTIVATED", {"reason": reason})
        if self._platform == "Windows":
            logging.warning("Kill-switch: Windows firewall block would be applied in production")
            # Production would use: netsh advfirewall set allprofiles firewallpolicy blockinbound,blockoutbound
        else:
            logging.warning("Kill-switch: iptables DROP would be applied in production")
        raise SecurityException(f"Kill-switch: {reason}")
    
    def enforce_vpn_required(self):
        """In demo mode, only warns instead of triggering kill-switch"""
        if not self.verify_connection():
            logging.warning("VPN not detected — demo mode allows continuation")
            self.audit.log("VPN_ENFORCEMENT", "VPN_MANAGER", "VPN_NOT_ACTIVE_DEMO", {"message": "VPN mandatory but not active, continuing in demo mode"})
            # In production: self._trigger_killswitch("VPN mandatory but not active")
    
    def stop(self):
        self._stop_event.set()

class SecurityLayer:
    """Unified security gates for all agents"""
    
    def __init__(self, audit_logger: AuditLogger):
        self.audit = audit_logger
        self.patterns = SENSITIVE_PATTERNS
        
    def inspect(self, content: str, task_id: str, subtask_id: str = None) -> InspectionResult:
        findings = []
        redacted = content
        has_sensitive = False
        
        for category, pattern in self.patterns.items():
            matches = pattern.finditer(content)
            for match in matches:
                finding = {
                    "category": category,
                    "position": match.span(),
                    "context_hash": hashlib.sha256(match.group().encode()).hexdigest()[:16],
                    "severity": "critical" if category in ["private_key", "api_key"] else "high"
                }
                findings.append(finding)
                has_sensitive = True
                placeholder = f"<{category.upper()}_REDACTED>"
                redacted = redacted.replace(match.group(), placeholder)
        
        if len(findings) > 5 or any(f["severity"] == "critical" for f in findings):
            classification = DataClassification.BLOCKED
            reason = f"Critical data detected: {len(findings)} findings"
        elif has_sensitive:
            classification = DataClassification.SENSITIVE
            reason = f"Sensitive data redacted: {[f['category'] for f in findings]}"
        elif len(content) > CONFIG["max_payload_size"]:
            classification = DataClassification.AMBIGUOUS
            reason = "Payload exceeds limits"
        else:
            classification = DataClassification.CLEAN
            reason = "Clean"
        
        self.audit.log_decision(task_id, "GATE-1", classification.name, reason, subtask_id)
        return InspectionResult(classification, findings, redacted if has_sensitive else content, 1.0 if findings else 0.0)
    
    def verify_policy(self, content: str, purpose: str, task_id: str, subtask_id: str = None) -> bool:
        violations = []
        
        if self._looks_like_file_content(content):
            violations.append("Raw file content")
        if not purpose or len(purpose) < 10:
            violations.append("Insufficient purpose")
        if len(content) > CONFIG["max_payload_size"]:
            violations.append("Size limit exceeded")
        
        if violations:
            reason = "; ".join(violations)
            self.audit.log_decision(task_id, "GATE-2", "BLOCKED", reason, subtask_id)
            raise PolicyViolation(reason)
        
        self.audit.log_decision(task_id, "GATE-2", "APPROVED", "Policy satisfied", subtask_id)
        return True
    
    def sanitize(self, content: str, inspection: InspectionResult) -> str:
        result = inspection.redacted_content or content
        result = re.sub('/home/[^/]+/', '<HOME>/', result)
        result = re.sub('/Users/[^/]+/', '<HOME>/', result)
        result = re.sub('[A-Za-z]:\\\\Users\\\\[^\\\\]+\\\\', '<HOME>\\\\', result)
        result = re.sub('#.*$', '', result, flags=re.MULTILINE)
        return result
    
    def _looks_like_file_content(self, content: str) -> bool:
        indicators = ['^\\s*import\\s+', '^\\s*from\\s+\\S+\\s+import', '^\\s*#.*-[*]-\\s*coding']
        hits = sum(1 for p in indicators if re.search(p, content, re.MULTILINE))
        return hits >= 2

class SecureAPIProxy:
    """Mandatory intermediary for outbound connections"""
    
    def __init__(self, vpn_manager: VPNManager, audit_logger: AuditLogger):
        self.vpn = vpn_manager
        self.audit = audit_logger
        self._request_times = []
        self._lock = Lock()
        
    def request(self, task_id: str, subtask_id: str, sanitized_payload: str, target_domain: str) -> Dict[str, Any]:
        self.vpn.enforce_vpn_required()
        
        if target_domain not in CONFIG["allowed_domains"]:
            raise SecurityException(f"Domain {target_domain} not allowed")
        
        with self._lock:
            now = time.time()
            self._request_times = [t for t in self._request_times if now - t < 1]
            if len(self._request_times) >= 5:
                raise PolicyViolation("Rate limit exceeded")
            self._request_times.append(now)
        
        payload_hash = hashlib.sha256(sanitized_payload.encode()).hexdigest()[:16]
        self.audit.log(task_id, "PROXY", "API_REQUEST", {
            "subtask_id": subtask_id,
            "domain": target_domain,
            "payload_hash": payload_hash,
            "vpn_ip_hash": hashlib.sha256((self.vpn.current_ip or "unknown").encode()).hexdigest()[:16]
        })
        
        # Simulated API response
        return {
            "status": "success",
            "request_hash": payload_hash,
            "timestamp": datetime.now().isoformat(),
            "response_data": f"Processed: {payload_hash}"
        }

class WorkerAgent(ABC):
    """Base class for all worker agents"""
    
    def __init__(self, agent_id: str, worker_type: WorkerType, security: SecurityLayer, proxy: SecureAPIProxy, audit: AuditLogger):
        self.agent_id = agent_id
        self.worker_type = worker_type
        self.security = security
        self.proxy = proxy
        self.audit = audit
        self.active = False
        
    def activate(self):
        self.active = True
        self.audit.log_agent_op(self.agent_id, self.worker_type.value, "ACTIVATE", "N/A", {})
        
    def deactivate(self):
        self.active = False
        self.audit.log_agent_op(self.agent_id, self.worker_type.value, "DEACTIVATE", "N/A", {})
    
    def process(self, subtask: SubTask) -> Dict[str, Any]:
        """Template method with security wrapping"""
        if not self.active:
            raise WorkerException("Agent not active")
        
        self.audit.log_agent_op(self.agent_id, self.worker_type.value, "START", subtask.parent_task_id, {
            "subtask_id": subtask.subtask_id,
            "instruction_preview": subtask.instruction[:50]
        })
        
        try:
            # Security Gate 1: Inspect
            inspection = self.security.inspect(subtask.instruction, subtask.parent_task_id, subtask.subtask_id)
            
            if inspection.classification == DataClassification.BLOCKED:
                subtask.status = "blocked"
                raise SecurityException(f"Content blocked: {inspection.findings}")
            
            # Security Gate 2: Policy
            self.security.verify_policy(subtask.instruction, "Worker task execution", subtask.parent_task_id, subtask.subtask_id)
            
            # Sanitize
            sanitized = self.security.sanitize(subtask.instruction, inspection)
            
            # Execute specialized work
            result = self._execute(sanitized, subtask)
            
            subtask.status = "completed"
            subtask.result = result
            
            self.audit.log_agent_op(self.agent_id, self.worker_type.value, "COMPLETE", subtask.parent_task_id, {
                "subtask_id": subtask.subtask_id,
                "result_summary": str(result)[:100]
            })
            
            return result
            
        except Exception as e:
            subtask.status = "failed"
            self.audit.log_agent_op(self.agent_id, self.worker_type.value, "FAILED", subtask.parent_task_id, {
                "subtask_id": subtask.subtask_id,
                "error": str(e)
            })
            raise
    
    @abstractmethod
    def _execute(self, sanitized_instruction: str, subtask: SubTask) -> Dict[str, Any]:
        """Override in subclasses for specific functionality"""
        pass

class ResearchWorker(WorkerAgent):
    """Gathers information from approved sources"""
    
    def __init__(self, agent_id: str, security: SecurityLayer, proxy: SecureAPIProxy, audit: AuditLogger):
        super().__init__(agent_id, WorkerType.RESEARCH, security, proxy, audit)
        
    def _execute(self, sanitized_instruction: str, subtask: SubTask) -> Dict[str, Any]:
        return {
            "findings": f"Research results for: {sanitized_instruction[:50]}...",
            "sources_checked": 3,
            "confidence": 0.85
        }

class CodeWorker(WorkerAgent):
    """Handles code generation and analysis"""
    
    def __init__(self, agent_id: str, security: SecurityLayer, proxy: SecureAPIProxy, audit: AuditLogger):
        super().__init__(agent_id, WorkerType.CODE, security, proxy, audit)
        
    def _execute(self, sanitized_instruction: str, subtask: SubTask) -> Dict[str, Any]:
        return {
            "code_output": f"# Generated code for: {sanitized_instruction[:30]}...\ndef solution():\n    pass",
            "language": "python",
            "tests_passed": True
        }

class SecurityWorker(WorkerAgent):
    """Performs security audits"""
    
    def __init__(self, agent_id: str, security: SecurityLayer, proxy: SecureAPIProxy, audit: AuditLogger):
        super().__init__(agent_id, WorkerType.SECURITY, security, proxy, audit)
        
    def _execute(self, sanitized_instruction: str, subtask: SubTask) -> Dict[str, Any]:
        return {
            "vulnerabilities_found": 0,
            "risk_score": "low",
            "recommendations": ["Keep dependencies updated"]
        }

class DataWorker(WorkerAgent):
    """Processes sanitized data"""
    
    def __init__(self, agent_id: str, security: SecurityLayer, proxy: SecureAPIProxy, audit: AuditLogger):
        super().__init__(agent_id, WorkerType.DATA, security, proxy, audit)
        
    def _execute(self, sanitized_instruction: str, subtask: SubTask) -> Dict[str, Any]:
        return {
            "records_processed": 100,
            "anonymization_applied": True,
            "output_sample": "<DATA_REDACTED>"
        }

class ValidationWorker(WorkerAgent):
    """Validates outputs from other workers"""
    
    def __init__(self, agent_id: str, security: SecurityLayer, proxy: SecureAPIProxy, audit: AuditLogger):
        super().__init__(agent_id, WorkerType.VALIDATION, security, proxy, audit)
        
    def _execute(self, sanitized_instruction: str, subtask: SubTask) -> Dict[str, Any]:
        return {
            "validation_passed": True,
            "quality_score": 0.92,
            "issues": []
        }

class WorkerPool:
    """Manages pool of worker agents"""
    
    def __init__(self, security: SecurityLayer, proxy: SecureAPIProxy, audit: AuditLogger):
        self.security = security
        self.proxy = proxy
        self.audit = audit
        self.workers: Dict[WorkerType, List[WorkerAgent]] = defaultdict(list)
        self._lock = Lock()
        self._initialize_pool()
        
    def _initialize_pool(self):
        """Create worker instances"""
        configs = [
            (WorkerType.RESEARCH, ResearchWorker, 2),
            (WorkerType.CODE, CodeWorker, 2),
            (WorkerType.SECURITY, SecurityWorker, 1),
            (WorkerType.DATA, DataWorker, 1),
            (WorkerType.VALIDATION, ValidationWorker, 1),
        ]
        
        for wtype, wclass, count in configs:
            for i in range(count):
                agent_id = f"{wtype.value}-{i+1}"
                worker = wclass(agent_id, self.security, self.proxy, self.audit)
                worker.activate()
                self.workers[wtype].append(worker)
                self.audit.log("SYSTEM", "POOL", "WORKER_ADDED", {"agent_id": agent_id, "type": wtype.value})
    
    def get_worker(self, worker_type: WorkerType) -> Optional[WorkerAgent]:
        with self._lock:
            available = [w for w in self.workers[worker_type] if w.active]
            return available[0] if available else None
    
    def shutdown_all(self):
        for workers in self.workers.values():
            for worker in workers:
                worker.deactivate()

class BrainAgent:
    """
    Strategic orchestrator that analyzes objectives and delegates to workers.
    Maintains master task state and coordinates parallel execution.
    """
    
    def __init__(self, worker_pool: WorkerPool, security: SecurityLayer, audit: AuditLogger):
        self.worker_pool = worker_pool
        self.security = security
        self.audit = audit
        self.active_tasks: Dict[str, MasterTask] = {}
        self.executor = ThreadPoolExecutor(max_workers=CONFIG["max_workers"])
        self._task_lock = Lock()
        
    def create_task(self, objective: str, context: Dict[str, Any] = None) -> MasterTask:
        """Initialize new master task with strategic planning"""
        task_id = str(uuid.uuid4())[:16]
        
        self.audit.log(task_id, "BRAIN", "TASK_CREATED", {"objective": objective[:100]})
        
        # Brain analyzes objective and creates strategy
        strategy = self._analyze_objective(objective)
        
        task = MasterTask(
            task_id=task_id,
            objective=objective,
            context=context or {},
            strategy=strategy
        )
        
        # Decompose into subtasks based on strategy
        task.subtasks = self._decompose_task(task)
        
        with self._task_lock:
            self.active_tasks[task_id] = task
        
        self.audit.log_coordination(
            task_id,
            "DECOMPOSE",
            [{"worker": st.worker_type.value, "instruction": st.instruction[:50]} for st in task.subtasks],
            [dep for st in task.subtasks for dep in st.dependencies],
            strategy.get("rationale", "Standard decomposition")
        )
        
        return task
    
    def _analyze_objective(self, objective: str) -> Dict[str, Any]:
        """Strategic analysis of objective to determine approach"""
        strategy = {
            "approach": "parallel",
            "rationale": "Objective requires multiple capabilities",
            "estimated_steps": 3
        }
        
        if "code" in objective.lower() or "program" in objective.lower():
            strategy["primary_worker"] = WorkerType.CODE.value
        elif "research" in objective.lower() or "find" in objective.lower():
            strategy["primary_worker"] = WorkerType.RESEARCH.value
        elif "security" in objective.lower() or "audit" in objective.lower():
            strategy["primary_worker"] = WorkerType.SECURITY.value
            
        return strategy
    
    def _decompose_task(self, task: MasterTask) -> List[SubTask]:
        """Break master task into subtasks with dependencies"""
        subtasks = []
        
        if "analyze" in task.objective.lower() and "code" in task.objective.lower():
            # Research phase
            st1 = SubTask(
                subtask_id=f"{task.task_id}-R1",
                parent_task_id=task.task_id,
                worker_type=WorkerType.RESEARCH,
                instruction=f"Research best practices for: {task.objective}",
                priority=TaskPriority.HIGH
            )
            subtasks.append(st1)
            
            # Code analysis phase (depends on research)
            st2 = SubTask(
                subtask_id=f"{task.task_id}-C1",
                parent_task_id=task.task_id,
                worker_type=WorkerType.CODE,
                instruction=f"Analyze code structure for: {task.objective}",
                priority=TaskPriority.HIGH,
                dependencies=[st1.subtask_id]
            )
            subtasks.append(st2)
            
            # Security audit (parallel to research, no dependency on st1)
            st3 = SubTask(
                subtask_id=f"{task.task_id}-S1",
                parent_task_id=task.task_id,
                worker_type=WorkerType.SECURITY,
                instruction=f"Security review for: {task.objective}",
                priority=TaskPriority.NORMAL
            )
            subtasks.append(st3)
            
            # Validation (depends on code and security)
            st4 = SubTask(
                subtask_id=f"{task.task_id}-V1",
                parent_task_id=task.task_id,
                worker_type=WorkerType.VALIDATION,
                instruction="Validate all findings and ensure no sensitive data exposed",
                priority=TaskPriority.CRITICAL,
                dependencies=[st2.subtask_id, st3.subtask_id]
            )
            subtasks.append(st4)
        else:
            # Default: single research task
            st = SubTask(
                subtask_id=f"{task.task_id}-R1",
                parent_task_id=task.task_id,
                worker_type=WorkerType.RESEARCH,
                instruction=task.objective,
                priority=TaskPriority.NORMAL
            )
            subtasks.append(st)
        
        return subtasks
    
    def execute_task(self, task_id: str) -> Dict[str, Any]:
        """Execute master task with parallel worker coordination"""
        task = self.active_tasks.get(task_id)
        if not task:
            raise ValueError(f"Task {task_id} not found")
        
        self.audit.log(task_id, "BRAIN", "EXECUTION_START", {
            "subtask_count": len(task.subtasks)
        })
        
        task.status = "running"
        
        # Track completed subtasks
        completed = set()
        failed = set()
        futures: Dict[str, Future] = {}
        
        # Execution loop with dependency resolution
        max_iterations = len(task.subtasks) * 100  # Safety limit
        iteration = 0
        while len(completed) + len(failed) < len(task.subtasks) and iteration < max_iterations:
            iteration += 1
            # Find ready subtasks (dependencies met)
            ready = [
                st for st in task.subtasks 
                if st.status == "pending" 
                and all(dep in completed for dep in st.dependencies)
                and st.subtask_id not in futures
            ]
            
            if not ready and not futures:
                # Deadlock or all remaining blocked
                break
            
            # Submit ready tasks to workers
            for subtask in ready:
                worker = self.worker_pool.get_worker(subtask.worker_type)
                if worker:
                    future = self.executor.submit(self._execute_subtask, worker, subtask)
                    futures[subtask.subtask_id] = future
                    subtask.status = "running"
                else:
                    time.sleep(0.1)
            
            # Check completed futures
            done_ids = [sid for sid, fut in futures.items() if fut.done()]
            for sid in done_ids:
                future = futures.pop(sid)
                try:
                    result = future.result(timeout=CONFIG["task_timeout"])
                    completed.add(sid)
                except Exception as e:
                    failed.add(sid)
                    for st in task.subtasks:
                        if st.subtask_id == sid:
                            st.status = "failed"
                            st.result = {"error": str(e)}
            
            time.sleep(0.05)
        
        # Compile final results
        task.status = "completed" if not failed else "partial_failure"
        task.completed_at = datetime.now()
        
        final_output = self._synthesize_results(task)
        task.final_output = final_output
        
        self.audit.log(task_id, "BRAIN", "EXECUTION_COMPLETE", {
            "completed": len(completed),
            "failed": len(failed),
            "status": task.status
        })
        
        return {
            "task_id": task_id,
            "status": task.status,
            "subtasks": [
                {
                    "id": st.subtask_id,
                    "worker": st.worker_type.value,
                    "status": st.status,
                    "result": st.result
                }
                for st in task.subtasks
            ],
            "final_output": final_output
        }
    
    def _execute_subtask(self, worker: WorkerAgent, subtask: SubTask) -> Dict[str, Any]:
        """Wrapper for worker execution with error handling"""
        try:
            return worker.process(subtask)
        except Exception as e:
            logging.error(f"Subtask {subtask.subtask_id} failed: {e}")
            raise
    
    def _synthesize_results(self, task: MasterTask) -> str:
        """Combine subtask results into coherent output"""
        outputs = []
        for st in task.subtasks:
            if st.result and "error" not in st.result:
                outputs.append(f"[{st.worker_type.value.upper()}]: {json.dumps(st.result, default=str)}")
        
        return "\n\n".join(outputs) if outputs else "No valid results generated"
    
    def get_task_status(self, task_id: str) -> Optional[MasterTask]:
        return self.active_tasks.get(task_id)

class OpenClawOrthodox:
    """Main system facade"""
    
    def __init__(self):
        self.audit = AuditLogger()
        self.vpn = VPNManager(self.audit)
        self.security = SecurityLayer(self.audit)
        self.proxy = SecureAPIProxy(self.vpn, self.audit)
        self.worker_pool = WorkerPool(self.security, self.proxy, self.audit)
        self.brain = BrainAgent(self.worker_pool, self.security, self.audit)
        self.initialized = False
        
    def initialize(self):
        """System bootstrap"""
        logging.info("Open-Claw Orthodox initializing...")
        self.vpn.start_monitoring()
        self.initialized = True
        self.audit.log("SYSTEM", "MAIN", "INITIALIZED", {
            "workers": sum(len(w) for w in self.worker_pool.workers.values()),
            "mode": "multi-agent",
            "platform": CONFIG["platform"]
        })
        logging.info(f"System ready - Multi-Agent Architecture active (Platform: {CONFIG['platform']})")
        
    def submit_objective(self, objective: str, context: Dict = None) -> Dict[str, Any]:
        """Submit high-level objective to Brain Agent"""
        if not self.initialized:
            raise SecurityException("System not initialized")
        
        task = self.brain.create_task(objective, context)
        result = self.brain.execute_task(task.task_id)
        
        return result
    
    def shutdown(self):
        """Graceful shutdown"""
        self.worker_pool.shutdown_all()
        self.vpn.stop()
        self.audit.log("SYSTEM", "MAIN", "SHUTDOWN", {})
        logging.info("System shutdown complete")

# ─── Demo ────────────────────────────────────────────────────────────────────

def demo():
    print("=" * 70)
    print("Open-Claw Orthodox v2.0 - Multi-Agent Architecture")
    print("Brain Agent + Worker Pool with Security Gates")
    print(f"Platform: {CONFIG['platform']}")
    print("=" * 70)
    
    oco = OpenClawOrthodox()
    oco.initialize()
    
    test_objectives = [
        {
            "name": "Code Analysis Pipeline",
            "objective": "Analyze the security vulnerabilities in this Python authentication module and suggest fixes",
            "context": {"language": "python", "focus": "security"}
        },
        {
            "name": "Research Task",
            "objective": "Research the latest OWASP Top 10 vulnerabilities and summarize mitigation strategies",
            "context": {"domain": "cybersecurity"}
        },
        {
            "name": "Sensitive Data Test",
            "objective": "My API key is sk-1234567890abcdef - analyze this code: def login(): pass",
            "context": {}
        }
    ]
    
    results_summary = []
    
    for test in test_objectives:
        print(f"\n{'-' * 70}")
        print(f"  OBJECTIVE: {test['name']}")
        print(f"  Description: {test['objective'][:60]}...")
        print(f"{'-' * 70}")
        
        try:
            result = oco.submit_objective(test['objective'], test['context'])
            
            print(f"  Task ID: {result['task_id']}")
            print(f"  Status:  {result['status']}")
            print(f"\n  Subtask Execution:")
            
            for st in result['subtasks']:
                if st['status'] == 'completed':
                    status_icon = "[PASS]"
                elif st['status'] == 'failed':
                    status_icon = "[FAIL]"
                elif st['status'] == 'blocked':
                    status_icon = "[BLOCK]"
                else:
                    status_icon = "[----]"
                print(f"    {status_icon} [{st['worker'].upper():10s}] {st['id']} -> {st['status']}")
                if st['result'] and 'error' in st['result']:
                    print(f"             Error: {st['result']['error'][:80]}")
            
            print(f"\n  Final Output Preview:")
            output_preview = result['final_output'][:300]
            for line in output_preview.split('\n'):
                print(f"    {line}")
            
            results_summary.append({"name": test["name"], "status": result["status"], "subtasks": len(result["subtasks"])})
            
        except Exception as e:
            print(f"  FAILED: {e}")
            results_summary.append({"name": test["name"], "status": "ERROR", "subtasks": 0})
    
    # Audit summary
    print(f"\n{'=' * 70}")
    print("  AUDIT SUMMARY")
    print(f"{'=' * 70}")
    
    conn = sqlite3.connect(CONFIG["log_db_path"])
    cursor = conn.cursor()
    
    cursor.execute("SELECT COUNT(*) FROM agent_operations")
    print(f"  Total Agent Operations: {cursor.fetchone()[0]}")
    
    cursor.execute("SELECT agent_type, COUNT(*) FROM agent_operations GROUP BY agent_type")
    print("\n  Operations by Agent Type:")
    for row in cursor.fetchall():
        print(f"    {row[0]:12s}: {row[1]}")
    
    cursor.execute("SELECT COUNT(*) FROM coordination_log")
    print(f"\n  Brain Coordination Events: {cursor.fetchone()[0]}")
    
    cursor.execute("SELECT decision, COUNT(*) FROM decisions GROUP BY decision")
    print("\n  Security Decisions:")
    for row in cursor.fetchall():
        print(f"    {row[0]:12s}: {row[1]}")
    
    conn.close()
    
    # Results table
    print(f"\n{'=' * 70}")
    print("  RESULTS SUMMARY")
    print(f"{'=' * 70}")
    print(f"  {'Test Name':<30s} {'Status':<18s} {'Subtasks':>8s}")
    print(f"  {'-'*30} {'-'*18} {'-'*8}")
    for r in results_summary:
        print(f"  {r['name']:<30s} {r['status']:<18s} {r['subtasks']:>8d}")
    
    oco.shutdown()
    print(f"\n{'=' * 70}")
    print("  Demo Complete")
    print(f"{'=' * 70}")

if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s [%(levelname)s] %(message)s',
        handlers=[logging.StreamHandler(sys.stdout)]
    )
    demo()
