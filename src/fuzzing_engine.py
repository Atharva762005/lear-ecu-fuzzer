"""
Fuzzing Engine Module
Core fuzzing logic with multiple strategies and techniques
"""

import logging
import random
import time
import threading
from typing import List, Dict, Optional, Callable, Set
from dataclasses import dataclass
from enum import Enum

from .can_interface import CANInterface, CANMessage

class FuzzingStrategy(Enum):
    """Available fuzzing strategies"""
    RANDOM = "random"
    MUTATION = "mutation" 
    PROTOCOL_AWARE = "protocol_aware"
    BOUNDARY = "boundary"
    EVOLUTIONARY = "evolutionary"

@dataclass
class FuzzTestCase:
    """Individual fuzz test case"""
    test_id: int
    arbitration_id: int
    data: bytes
    strategy: FuzzingStrategy
    timestamp: float
    expected_response: bool = True
    parent_case: Optional[int] = None
    
    def __str__(self) -> str:
        data_hex = ' '.join(f'{b:02X}' for b in self.data)
        return f"Test {self.test_id}: ID=0x{self.arbitration_id:03X} Data=[{data_hex}] Strategy={self.strategy.value}"

@dataclass  
class FuzzResult:
    """Result of a fuzz test"""
    test_case: FuzzTestCase
    response_received: bool
    response_message: Optional[CANMessage]
    response_time: float
    anomaly_detected: bool
    crash_detected: bool
    error_codes: List[str]
    
class FuzzingEngine:
    """
    Main fuzzing engine with multiple strategies and safety mechanisms
    """
    
    # UDS Service IDs for protocol-aware fuzzing
    UDS_SERVICES = [0x10, 0x11, 0x22, 0x23, 0x27, 0x28, 0x2E, 0x31, 0x34, 0x35, 0x36, 0x37, 0x3E]
    
    # Common data identifiers
    DATA_IDENTIFIERS = [
        0xF186, 0xF187, 0xF188, 0xF189, 0xF18A, 0xF190, 0xF18C, 
        0xF195, 0xF1A0, 0xF1A1, 0xF1A2, 0xF1A3
    ]
    
    # Boundary values for testing
    BOUNDARY_VALUES = [
        0x00, 0x01, 0x7F, 0x80, 0xFF,           # Single byte boundaries
        0x0000, 0x0001, 0x7FFF, 0x8000, 0xFFFF, # Two byte boundaries
        0x00000000, 0x00000001, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF  # Four byte boundaries
    ]
    
    def __init__(self, can_interface: CANInterface, target_ecu_id: int):
        self.can_interface = can_interface
        self.target_ecu_id = target_ecu_id
        self.expected_response_id = target_ecu_id + 0x08  # Standard UDS offset
        self.logger = logging.getLogger(__name__)
        
        # Fuzzing state
        self.is_fuzzing = False
        self.fuzzing_thread: Optional[threading.Thread] = None
        self.stop_event = threading.Event()
        
        # Test management
        self.test_cases: List[FuzzTestCase] = []
        self.results: List[FuzzResult] = []
        self.current_test_id = 0
        
        # Statistics
        self.stats = {
            'tests_executed': 0,
            'responses_received': 0,
            'anomalies_detected': 0,
            'crashes_detected': 0,
            'start_time': None,
            'strategy_counts': {strategy: 0 for strategy in FuzzingStrategy}
        }
        
        # Configuration
        self.config = {
            'max_data_length': 8,
            'response_timeout': 2.0,
            'test_delay': 0.1,
            'safety_check_interval': 10,
            'max_consecutive_no_response': 20,
            'strategies': [FuzzingStrategy.RANDOM, FuzzingStrategy.PROTOCOL_AWARE, FuzzingStrategy.MUTATION]
        }
        
        # Safety monitoring
        self.consecutive_no_response = 0
        self.last_safety_check = time.time()
        
        # Seed corpus for mutation
        self.seed_corpus = self._generate_seed_corpus()
        
    def _generate_seed_corpus(self) -> List[bytes]:
        """Generate initial corpus of valid messages"""
        corpus = []
        
        # Basic UDS messages
        corpus.extend([
            bytes([0x10, 0x01]),        # Default session
            bytes([0x10, 0x03]),        # Extended session  
            bytes([0x3E, 0x00]),        # Tester present
            bytes([0x22, 0xF1, 0x86]),  # Read active session
            bytes([0x11, 0x01]),        # Hard reset
        ])
        
        # Data identifier reads
        for did in self.DATA_IDENTIFIERS[:5]:  # First 5 DIDs
            corpus.append(bytes([0x22, (did >> 8) & 0xFF, did & 0xFF]))
        
        return corpus
    
    def start_fuzzing(self, duration: Optional[float] = None, 
                     max_tests: Optional[int] = None):
        """Start fuzzing process"""
        if self.is_fuzzing:
            self.logger.warning("Fuzzing already in progress")
            return
        
        self.logger.info(f"Starting fuzzing of ECU 0x{self.target_ecu_id:03X}")
        self.logger.info(f"Duration: {duration}s" if duration else "Unlimited duration")
        self.logger.info(f"Max tests: {max_tests}" if max_tests else "Unlimited tests")
        
        # Initialize
        self.is_fuzzing = True
        self.stop_event.clear()
        self.stats['start_time'] = time.time()
        
        # Add response listener
        self.can_interface.add_listener(self._handle_response)
        
        # Start fuzzing thread
        self.fuzzing_thread = threading.Thread(
            target=self._fuzzing_loop,
            args=(duration, max_tests)
        )
        self.fuzzing_thread.start()
    
    def stop_fuzzing(self):
        """Stop fuzzing process"""
        if not self.is_fuzzing:
            return
        
        self.logger.info("Stopping fuzzing...")
        self.stop_event.set()
        
        if self.fuzzing_thread:
            self.fuzzing_thread.join()
        
        self.is_fuzzing = False
        
        # Remove listener
        self.can_interface.remove_listener(self._handle_response)
        
        self.logger.info("Fuzzing stopped")
        
    def _fuzzing_loop(self, duration: Optional[float], max_tests: Optional[int]):
        """Main fuzzing loop"""
        start_time = time.time()
        
        try:
            while not self.stop_event.is_set():
                # Check termination conditions
                if duration and (time.time() - start_time) >= duration:
                    self.logger.info("Fuzzing duration reached")
                    break
                
                if max_tests and self.stats['tests_executed'] >= max_tests:
                    self.logger.info("Maximum tests reached")
                    break
                
                # Safety check
                if time.time() - self.last_safety_check > self.config['safety_check_interval']:
                    if not self._safety_check():
                        self.logger.error("Safety check failed - stopping fuzzing")
                        break
                    self.last_safety_check = time.time()
                
                # Generate and execute test case
                test_case = self._generate_test_case()
                self._execute_test_case(test_case)
                
                # Brief delay between tests
                time.sleep(self.config['test_delay'])
                
        except Exception as e:
            self.logger.error(f"Fuzzing loop error: {e}")
        
        finally:
            self.is_fuzzing = False
    
    def _generate_test_case(self) -> FuzzTestCase:
        """Generate a new test case using configured strategies"""
        
        # Select strategy
        strategy = random.choice(self.config['strategies'])
        self.stats['strategy_counts'][strategy] += 1
        
        # Generate based on strategy
        if strategy == FuzzingStrategy.RANDOM:
            data = self._generate_random_data()
        elif strategy == FuzzingStrategy.MUTATION:
            data = self._generate_mutation_data()
        elif strategy == FuzzingStrategy.PROTOCOL_AWARE:
            data = self._generate_protocol_aware_data()
        elif strategy == FuzzingStrategy.BOUNDARY:
            data = self._generate_boundary_data()
        else:
            data = self._generate_random_data()
        
        test_case = FuzzTestCase(
            test_id=self.current_test_id,
            arbitration_id=self.target_ecu_id,
            data=data,
            strategy=strategy,
            timestamp=time.time()
        )
        
        self.current_test_id += 1
        self.test_cases.append(test_case)
        
        return test_case
    
    def _generate_random_data(self) -> bytes:
        """Generate completely random data"""
        length = random.randint(1, self.config['max_data_length'])
        return bytes([random.randint(0, 255) for _ in range(length)])
    
    def _generate_mutation_data(self) -> bytes:
        """Generate data by mutating seed corpus"""
        if not self.seed_corpus:
            return self._generate_random_data()
        
        # Select random seed
        seed = random.choice(self.seed_corpus)
        mutated = bytearray(seed)
        
        # Apply mutations
        mutation_count = random.randint(1, 3)
        
        for _ in range(mutation_count):
            mutation_type = random.choice(['bit_flip', 'byte_change', 'insert', 'delete'])
            
            if mutation_type == 'bit_flip' and mutated:
                # Flip random bit
                byte_idx = random.randint(0, len(mutated) - 1)
                bit_idx = random.randint(0, 7)
                mutated[byte_idx] ^= (1 << bit_idx)
            
            elif mutation_type == 'byte_change' and mutated:
                # Change random byte
                byte_idx = random.randint(0, len(mutated) - 1)
                mutated[byte_idx] = random.randint(0, 255)
            
            elif mutation_type == 'insert' and len(mutated) < self.config['max_data_length']:
                # Insert random byte
                pos = random.randint(0, len(mutated))
                mutated.insert(pos, random.randint(0, 255))
            
            elif mutation_type == 'delete' and len(mutated) > 1:
                # Delete random byte
                pos = random.randint(0, len(mutated) - 1)
                del mutated[pos]
        
        return bytes(mutated)
    
    def _generate_protocol_aware_data(self) -> bytes:
        """Generate UDS protocol-aware test data"""
        
        # Select random UDS service
        service = random.choice(self.UDS_SERVICES)
        
        if service == 0x10:  # Session Control
            session_type = random.choice([0x01, 0x02, 0x03, 0x40, 0xFF])
            return bytes([service, session_type])
        
        elif service == 0x11:  # ECU Reset
            reset_type = random.choice([0x01, 0x02, 0x03, 0xFF])
            return bytes([service, reset_type])
        
        elif service == 0x22:  # Read Data
            # Use random or known DID
            if random.choice([True, False]) and self.DATA_IDENTIFIERS:
                did = random.choice(self.DATA_IDENTIFIERS)
            else:
                did = random.randint(0x0000, 0xFFFF)
            
            return bytes([service, (did >> 8) & 0xFF, did & 0xFF])
        
        elif service == 0x27:  # Security Access
            level = random.choice([0x01, 0x02, 0x03, 0x11, 0x12])
            return bytes([service, level])
        
        elif service == 0x3E:  # Tester Present
            suppress = random.choice([0x00, 0x80])
            return bytes([service, suppress])
        
        else:
            # Generic service with random data
            data_len = random.randint(0, 4)
            data = [service] + [random.randint(0, 255) for _ in range(data_len)]
            return bytes(data)
    
    def _generate_boundary_data(self) -> bytes:
        """Generate boundary value test data"""
        
        # Test data length boundaries
        if random.choice([True, False]):
            length = random.choice([0, 1, 7, 8])  # CAN frame boundaries
        else:
            length = random.randint(1, 8)
        
        if length == 0:
            return bytes()
        
        # Fill with boundary values
        data = []
        for _ in range(length):
            if random.choice([True, False]):
                # Use specific boundary value
                value = random.choice([0x00, 0x01, 0x7F, 0x80, 0xFF])
            else:
                # Random value
                value = random.randint(0, 255)
            data.append(value)
        
        return bytes(data)
    
    def _execute_test_case(self, test_case: FuzzTestCase):
        """Execute a single test case"""
        
        self.logger.debug(f"Executing: {test_case}")
        
        # Send test message
        send_time = time.time()
        success = self.can_interface.send_message(
            CANMessage(
                arbitration_id=test_case.arbitration_id,
                data=test_case.data,
                timestamp=send_time
            )
        )
        
        if not success:
            self.logger.warning(f"Failed to send test case {test_case.test_id}")
            return
        
        self.stats['tests_executed'] += 1
        
        # Wait for response (handled by listener)
        time.sleep(self.config['response_timeout'])
        
        # Progress logging
        if self.stats['tests_executed'] % 100 == 0:
            self.logger.info(f"Executed {self.stats['tests_executed']} tests")
    
    def _handle_response(self, message: CANMessage):
        """Handle response message from ECU"""
        
        # Check if response is for our target ECU
        if message.arbitration_id != self.expected_response_id:
            return
        
        self.stats['responses_received'] += 1
        self.consecutive_no_response = 0
        
        # Find corresponding test case
        test_case = None
        if self.test_cases:
            test_case = self.test_cases[-1]  # Most recent test
        
        if not test_case:
            return
        
        # Analyze response
        response_time = message.timestamp - test_case.timestamp
        anomaly_detected = self._detect_anomaly(message)
        crash_detected = self._detect_crash(message)
        
        if anomaly_detected:
            self.stats['anomalies_detected'] += 1
            self.logger.warning(f"Anomaly detected in response to test {test_case.test_id}")
        
        if crash_detected:
            self.stats['crashes_detected'] += 1
            self.logger.error(f"Potential crash detected in response to test {test_case.test_id}")
        
        # Store result
        result = FuzzResult(
            test_case=test_case,
            response_received=True,
            response_message=message,
            response_time=response_time,
            anomaly_detected=anomaly_detected,
            crash_detected=crash_detected,
            error_codes=self._extract_error_codes(message)
        )
        
        self.results.append(result)
        
        self.logger.debug(f"Response to test {test_case.test_id}: {message}")
    
    def _detect_anomaly(self, message: CANMessage) -> bool:
        """Detect anomalous responses"""
        
        # Check for unusual response patterns
        if len(message.data) == 0:
            return True
        
        # Check for unusual service response IDs
        if message.data[0] not in range(0x50, 0x7F) and message.data[0] != 0x7F:
            return True
        
        # Check for excessive data length
        if len(message.data) > 8:
            return True
        
        return False
    
    def _detect_crash(self, message: CANMessage) -> bool:
        """Detect potential ECU crash indicators"""
        
        if len(message.data) < 3:
            return False
        
        # Check for specific negative response codes indicating crashes
        if message.data[0] == 0x7F:  # Negative response
            nrc = message.data[2]  # Negative Response Code
            
            # Codes that might indicate serious issues
            crash_codes = [0x22, 0x72, 0x73, 0x78, 0x7E, 0x7F]
            return nrc in crash_codes
        
        return False
    
    def _extract_error_codes(self, message: CANMessage) -> List[str]:
        """Extract error codes from response"""
        error_codes = []
        
        if len(message.data) >= 3 and message.data[0] == 0x7F:
            nrc = message.data[2]
            error_codes.append(f"NRC_0x{nrc:02X}")
        
        return error_codes
    
    def _safety_check(self) -> bool:
        """Perform safety check on ECU"""
        
        # Check if ECU is still responsive
        tester_present = bytes([0x3E, 0x00])
        
        self.can_interface.send_raw(self.target_ecu_id, tester_present)
        
        response = self.can_interface.wait_for_message(
            arbitration_id=self.expected_response_id,
            timeout=2.0
        )
        
        if response:
            self.consecutive_no_response = 0
            return True
        else:
            self.consecutive_no_response += 1
            self.logger.warning(f"No response to safety check ({self.consecutive_no_response} consecutive)")
            
            # If too many consecutive failures, consider ECU unresponsive
            return self.consecutive_no_response < self.config['max_consecutive_no_response']
    
    def generate_report(self) -> str:
        """Generate comprehensive fuzzing report"""
        
        duration = time.time() - (self.stats['start_time'] or time.time())
        
        report = f"=== Fuzzing Report ===\n"
        report += f"Target ECU: 0x{self.target_ecu_id:03X}\n"
        report += f"Duration: {duration:.1f}s\n"
        report += f"Tests Executed: {self.stats['tests_executed']}\n"
        report += f"Responses Received: {self.stats['responses_received']}\n"
        report += f"Response Rate: {(self.stats['responses_received']/max(1, self.stats['tests_executed'])*100):.1f}%\n"
        report += f"Anomalies Detected: {self.stats['anomalies_detected']}\n"
        report += f"Potential Crashes: {self.stats['crashes_detected']}\n"
        report += f"Tests/Second: {(self.stats['tests_executed']/max(1, duration)):.1f}\n\n"
        
        report += "Strategy Usage:\n"
        for strategy, count in self.stats['strategy_counts'].items():
            if count > 0:
                percentage = (count / max(1, self.stats['tests_executed'])) * 100
                report += f"  {strategy.value}: {count} ({percentage:.1f}%)\n"
        
        # Top anomalies
        anomalous_results = [r for r in self.results if r.anomaly_detected or r.crash_detected]
        if anomalous_results:
            report += f"\nTop {min(5, len(anomalous_results))} Anomalies:\n"
            for i, result in enumerate(anomalous_results[:5]):
                report += f"  {i+1}. Test {result.test_case.test_id}: {result.test_case}\n"
                if result.error_codes:
                    report += f"     Error codes: {', '.join(result.error_codes)}\n"
        
        self.logger.info("Fuzzing report generated")
        print(report)
        
        return report