"""
Response Monitoring System
Real-time monitoring and analysis of ECU responses
"""

import logging
import time
import threading
from typing import Dict, List, Optional, Set
from dataclasses import dataclass
from collections import deque, defaultdict

from .can_interface import CANInterface, CANMessage

@dataclass
class ResponseStats:
    """Statistics for ECU responses"""
    total_messages: int = 0
    unique_ids: Set[int] = None
    avg_response_time: float = 0.0
    min_response_time: float = float('inf')
    max_response_time: float = 0.0
    error_count: int = 0
    last_seen: float = 0.0
    
    def __post_init__(self):
        if self.unique_ids is None:
            self.unique_ids = set()

@dataclass
class AnomalyEvent:
    """Detected anomaly event"""
    timestamp: float
    message: CANMessage
    anomaly_type: str
    severity: str  # low, medium, high, critical
    description: str
    related_messages: List[CANMessage] = None
    
    def __post_init__(self):
        if self.related_messages is None:
            self.related_messages = []

class ResponseMonitor:
    """
    Real-time monitoring system for ECU responses
    Detects anomalies, crashes, and performance issues
    """
    
    def __init__(self, can_interface: CANInterface, buffer_size: int = 10000):
        self.can_interface = can_interface
        self.buffer_size = buffer_size
        self.logger = logging.getLogger(__name__)
        
        # Monitoring state
        self.is_monitoring = False
        self.monitor_thread: Optional[threading.Thread] = None
        self.stop_event = threading.Event()
        
        # Message storage
        self.message_buffer = deque(maxlen=buffer_size)
        self.buffer_lock = threading.Lock()
        
        # Statistics tracking
        self.response_stats: Dict[int, ResponseStats] = defaultdict(ResponseStats)
        self.global_stats = ResponseStats()
        
        # Anomaly detection
        self.anomalies: List[AnomalyEvent] = []
        self.anomaly_thresholds = {
            'max_response_time': 5.0,      # seconds
            'min_data_length': 0,
            'max_data_length': 8,
            'unusual_service_ids': set(range(0x80, 0xFF)),
            'rapid_message_threshold': 100,  # messages per second
            'silence_threshold': 10.0,      # seconds without response
        }
        
        # Pattern detection
        self.message_patterns = defaultdict(int)
        self.response_times = deque(maxlen=1000)
        self.last_message_time = defaultdict(float)
        
        # Performance monitoring
        self.performance_metrics = {
            'messages_per_second': 0.0,
            'cpu_usage': 0.0,
            'memory_usage': 0.0,
            'processing_delay': 0.0
        }
        
        # Alert system
        self.alert_callbacks: List[callable] = []
        
    def start(self):
        """Start monitoring"""
        if self.is_monitoring:
            self.logger.warning("Monitor already running")
            return
        
        self.logger.info("Starting response monitor")
        self.is_monitoring = True
        self.stop_event.clear()
        
        # Add listener to CAN interface
        self.can_interface.add_listener(self._process_message)
        
        # Start monitoring thread
        self.monitor_thread = threading.Thread(target=self._monitoring_loop)
        self.monitor_thread.daemon = True
        self.monitor_thread.start()
        
    def stop(self):
        """Stop monitoring"""
        if not self.is_monitoring:
            return
        
        self.logger.info("Stopping response monitor")
        self.stop_event.set()
        
        # Remove listener
        self.can_interface.remove_listener(self._process_message)
        
        # Wait for thread to stop
        if self.monitor_thread:
            self.monitor_thread.join(timeout=2.0)
        
        self.is_monitoring = False
        self._generate_summary()
        
    def _monitoring_loop(self):
        """Main monitoring loop"""
        last_stats_update = time.time()
        
        while not self.stop_event.is_set():
            try:
                # Update performance metrics every second
                if time.time() - last_stats_update >= 1.0:
                    self._update_performance_metrics()
                    self._detect_silence_anomalies()
                    last_stats_update = time.time()
                
                # Check for pattern anomalies
                self._detect_pattern_anomalies()
                
                time.sleep(0.1)  # 10Hz monitoring rate
                
            except Exception as e:
                self.logger.error(f"Monitoring loop error: {e}")
                time.sleep(1.0)
    
    def _process_message(self, message: CANMessage):
        """Process incoming CAN message"""
        process_start = time.time()
        
        try:
            # Add to buffer
            with self.buffer_lock:
                self.message_buffer.append(message)
            
            # Update statistics
            self._update_message_stats(message)
            
            # Detect anomalies
            self._detect_message_anomalies(message)
            
            # Update patterns
            self._update_patterns(message)
            
            # Calculate processing delay
            process_time = time.time() - process_start
            self.performance_metrics['processing_delay'] = process_time
            
        except Exception as e:
            self.logger.error(f"Message processing error: {e}")
    
    def _update_message_stats(self, message: CANMessage):
        """Update statistics for message"""
        msg_id = message.arbitration_id
        current_time = time.time()
        
        # Update per-ID stats
        stats = self.response_stats[msg_id]
        stats.total_messages += 1
        stats.unique_ids.add(msg_id)
        stats.last_seen = current_time
        
        # Calculate response time if we have previous message
        if msg_id in self.last_message_time:
            response_time = current_time - self.last_message_time[msg_id]
            
            # Update response time statistics
            if stats.total_messages == 1:
                stats.avg_response_time = response_time
                stats.min_response_time = response_time
                stats.max_response_time = response_time
            else:
                stats.avg_response_time = ((stats.avg_response_time * (stats.total_messages - 1)) + response_time) / stats.total_messages
                stats.min_response_time = min(stats.min_response_time, response_time)
                stats.max_response_time = max(stats.max_response_time, response_time)
            
            self.response_times.append(response_time)
        
        self.last_message_time[msg_id] = current_time
        
        # Update global stats
        self.global_stats.total_messages += 1
        self.global_stats.unique_ids.add(msg_id)
        self.global_stats.last_seen = current_time
    
    def _detect_message_anomalies(self, message: CANMessage):
        """Detect anomalies in individual messages"""
        
        # Check data length anomalies
        data_len = len(message.data)
        if data_len < self.anomaly_thresholds['min_data_length'] or data_len > self.anomaly_thresholds['max_data_length']:
            self._create_anomaly(
                message,
                "data_length",
                "medium",
                f"Unusual data length: {data_len} bytes"
            )
        
        # Check for unusual service IDs (first byte)
        if message.data and message.data[0] in self.anomaly_thresholds['unusual_service_ids']:
            self._create_anomaly(
                message,
                "unusual_service",
                "high", 
                f"Unusual service ID: 0x{message.data[0]:02X}"
            )
        
        # Check for negative response codes
        if len(message.data) >= 3 and message.data[0] == 0x7F:
            nrc = message.data[2]
            severity = "high" if nrc in [0x22, 0x72, 0x73, 0x78, 0x7E, 0x7F] else "medium"
            self._create_anomaly(
                message,
                "negative_response",
                severity,
                f"Negative Response Code: 0x{nrc:02X}"
            )
        
        # Check for response time anomalies
        msg_id = message.arbitration_id
        if msg_id in self.last_message_time:
            response_time = time.time() - self.last_message_time[msg_id]
            if response_time > self.anomaly_thresholds['max_response_time']:
                self._create_anomaly(
                    message,
                    "slow_response",
                    "medium",
                    f"Slow response time: {response_time:.2f}s"
                )
    
    def _detect_pattern_anomalies(self):
        """Detect anomalies in message patterns"""
        
        # Check for rapid message bursts
        recent_messages = []
        cutoff_time = time.time() - 1.0  # Last second
        
        with self.buffer_lock:
            for msg in reversed(self.message_buffer):
                if msg.timestamp < cutoff_time:
                    break
                recent_messages.append(msg)
        
        if len(recent_messages) > self.anomaly_thresholds['rapid_message_threshold']:
            # Group by ID to find which ECU is flooding
            id_counts = defaultdict(int)
            for msg in recent_messages:
                id_counts[msg.arbitration_id] += 1
            
            for msg_id, count in id_counts.items():
                if count > 50:  # More than 50 messages per second from one ID
                    self._create_anomaly(
                        recent_messages[0],  # Use first message as representative
                        "message_flood",
                        "critical",
                        f"ECU 0x{msg_id:03X} sent {count} messages in 1 second"
                    )
    
    def _detect_silence_anomalies(self):
        """Detect when ECUs go silent unexpectedly"""
        current_time = time.time()
        silence_threshold = self.anomaly_thresholds['silence_threshold']
        
        for msg_id, stats in self.response_stats.items():
            if stats.total_messages > 10:  # Only check ECUs with some activity
                time_since_last = current_time - stats.last_seen
                
                if time_since_last > silence_threshold:
                    self._create_anomaly(
                        CANMessage(msg_id, b'', current_time),  # Dummy message
                        "ecu_silence",
                        "high",
                        f"ECU 0x{msg_id:03X} silent for {time_since_last:.1f}s"
                    )
    
    def _update_patterns(self, message: CANMessage):
        """Update message pattern tracking"""
        
        # Create pattern signature
        pattern = f"{message.arbitration_id:03X}:{len(message.data)}"
        if message.data:
            pattern += f":{message.data[0]:02X}"  # Include first byte
        
        self.message_patterns[pattern] += 1
    
    def _update_performance_metrics(self):
        """Update system performance metrics"""
        
        # Calculate messages per second
        recent_count = 0
        cutoff_time = time.time() - 1.0
        
        with self.buffer_lock:
            for msg in reversed(self.message_buffer):
                if msg.timestamp < cutoff_time:
                    break
                recent_count += 1
        
        self.performance_metrics['messages_per_second'] = recent_count
        
        # Log performance every 30 seconds
        if int(time.time()) % 30 == 0:
            self.logger.debug(f"Performance: {recent_count} msg/s, "
                            f"{len(self.message_buffer)} buffered, "
                            f"{len(self.anomalies)} anomalies")
    
    def _create_anomaly(self, message: CANMessage, anomaly_type: str, 
                       severity: str, description: str):
        """Create and log anomaly event"""
        
        anomaly = AnomalyEvent(
            timestamp=time.time(),
            message=message,
            anomaly_type=anomaly_type,
            severity=severity,
            description=description
        )
        
        self.anomalies.append(anomaly)
        
        # Log based on severity
        if severity == "critical":
            self.logger.critical(f"CRITICAL ANOMALY: {description}")
        elif severity == "high":
            self.logger.error(f"HIGH ANOMALY: {description}")
        elif severity == "medium":
            self.logger.warning(f"MEDIUM ANOMALY: {description}")
        else:
            self.logger.info(f"LOW ANOMALY: {description}")
        
        # Trigger alert callbacks
        for callback in self.alert_callbacks:
            try:
                callback(anomaly)
            except Exception as e:
                self.logger.error(f"Alert callback error: {e}")
        
        # Limit anomaly buffer size
        if len(self.anomalies) > 1000:
            self.anomalies = self.anomalies[-500:]  # Keep last 500
    
    def add_alert_callback(self, callback: callable):
        """Add callback for anomaly alerts"""
        self.alert_callbacks.append(callback)
        self.logger.debug(f"Added alert callback: {callback}")
    
    def get_anomalies(self, severity: Optional[str] = None, 
                     anomaly_type: Optional[str] = None,
                     since: Optional[float] = None) -> List[AnomalyEvent]:
        """Get filtered anomalies"""
        
        filtered = self.anomalies
        
        if severity:
            filtered = [a for a in filtered if a.severity == severity]
        
        if anomaly_type:
            filtered = [a for a in filtered if a.anomaly_type == anomaly_type]
        
        if since:
            filtered = [a for a in filtered if a.timestamp >= since]
        
        return filtered
    
    def get_statistics(self) -> Dict:
        """Get comprehensive monitoring statistics"""
        
        current_time = time.time()
        
        # Calculate overall statistics
        total_messages = sum(stats.total_messages for stats in self.response_stats.values())
        active_ecus = len([s for s in self.response_stats.values() if s.total_messages > 0])
        
        # Recent activity
        recent_messages = 0
        cutoff_time = current_time - 60.0  # Last minute
        
        with self.buffer_lock:
            for msg in reversed(self.message_buffer):
                if msg.timestamp < cutoff_time:
                    break
                recent_messages += 1
        
        # Anomaly summary
        anomaly_counts = defaultdict(int)
        severity_counts = defaultdict(int)
        
        for anomaly in self.anomalies:
            anomaly_counts[anomaly.anomaly_type] += 1
            severity_counts[anomaly.severity] += 1
        
        return {
            'monitoring_duration': current_time - (self.global_stats.last_seen or current_time),
            'total_messages': total_messages,
            'active_ecus': active_ecus,
            'messages_last_minute': recent_messages,
            'total_anomalies': len(self.anomalies),
            'anomaly_types': dict(anomaly_counts),
            'anomaly_severity': dict(severity_counts),
            'performance': self.performance_metrics.copy(),
            'top_message_patterns': dict(sorted(self.message_patterns.items(), 
                                               key=lambda x: x[1], reverse=True)[:10])
        }
    
    def get_ecu_statistics(self, ecu_id: int) -> Optional[Dict]:
        """Get statistics for specific ECU"""
        
        if ecu_id not in self.response_stats:
            return None
        
        stats = self.response_stats[ecu_id]
        current_time = time.time()
        
        # ECU-specific anomalies
        ecu_anomalies = [a for a in self.anomalies 
                        if a.message.arbitration_id == ecu_id]
        
        return {
            'ecu_id': f"0x{ecu_id:03X}",
            'total_messages': stats.total_messages,
            'avg_response_time': stats.avg_response_time,
            'min_response_time': stats.min_response_time,
            'max_response_time': stats.max_response_time,
            'last_seen': current_time - stats.last_seen,
            'anomalies': len(ecu_anomalies),
            'error_count': stats.error_count
        }
    
    def _generate_summary(self):
        """Generate monitoring session summary"""
        
        stats = self.get_statistics()
        
        self.logger.info("=== Monitoring Session Summary ===")
        self.logger.info(f"Duration: {stats['monitoring_duration']:.1f}s")
        self.logger.info(f"Total Messages: {stats['total_messages']}")
        self.logger.info(f"Active ECUs: {stats['active_ecus']}")
        self.logger.info(f"Total Anomalies: {stats['total_anomalies']}")
        
        if stats['anomaly_severity']:
            self.logger.info("Anomaly Breakdown:")
            for severity, count in stats['anomaly_severity'].items():
                self.logger.info(f"  {severity.upper()}: {count}")
        
        # Top active ECUs
        top_ecus = sorted(self.response_stats.items(), 
                         key=lambda x: x[1].total_messages, reverse=True)[:5]
        
        if top_ecus:
            self.logger.info("Most Active ECUs:")
            for ecu_id, stats in top_ecus:
                self.logger.info(f"  0x{ecu_id:03X}: {stats.total_messages} messages")
    
    def export_anomalies(self, filename: str):
        """Export anomalies to file"""
        
        try:
            with open(filename, 'w') as f:
                f.write("timestamp,ecu_id,anomaly_type,severity,description\n")
                
                for anomaly in self.anomalies:
                    f.write(f"{anomaly.timestamp},"
                           f"0x{anomaly.message.arbitration_id:03X},"
                           f"{anomaly.anomaly_type},"
                           f"{anomaly.severity},"
                           f'"{anomaly.description}"\n')
            
            self.logger.info(f"Exported {len(self.anomalies)} anomalies to {filename}")
            
        except Exception as e:
            self.logger.error(f"Failed to export anomalies: {e}")
    
    def clear_anomalies(self):
        """Clear anomaly history"""
        cleared_count = len(self.anomalies)
        self.anomalies.clear()
        self.logger.info(f"Cleared {cleared_count} anomalies")
    
    def set_threshold(self, threshold_name: str, value):
        """Update anomaly detection threshold"""
        
        if threshold_name in self.anomaly_thresholds:
            old_value = self.anomaly_thresholds[threshold_name]
            self.anomaly_thresholds[threshold_name] = value
            self.logger.info(f"Updated threshold {threshold_name}: {old_value} -> {value}")
        else:
            self.logger.warning(f"Unknown threshold: {threshold_name}")
    
    def get_message_history(self, ecu_id: Optional[int] = None, 
                           limit: int = 100) -> List[CANMessage]:
        """Get recent message history"""
        
        with self.buffer_lock:
            messages = list(self.message_buffer)
        
        if ecu_id is not None:
            messages = [msg for msg in messages if msg.arbitration_id == ecu_id]
        
        # Return most recent messages
        return messages[-limit:] if messages else []