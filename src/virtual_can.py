"""
Virtual CAN Interface
Simulates CAN communication for testing and development
"""

import time
import threading
import random
import logging
from typing import Optional, List, Dict
from dataclasses import dataclass

from .can_interface import CANMessage

@dataclass
class VirtualECU:
    """Simulated ECU"""
    ecu_id: int
    response_id: int
    supported_services: List[int]
    response_delay: float = 0.1
    error_rate: float = 0.05
    crash_probability: float = 0.001
    
class VirtualCANInterface:
    """
    Virtual CAN interface that simulates real ECU responses
    Perfect for testing and development without hardware
    """
    
    def __init__(self, interface_type: str = 'virtual', 
                 channel: str = 'virtual0', bitrate: int = 500000):
        self.interface_type = interface_type
        self.channel = channel
        self.bitrate = bitrate
        self.logger = logging.getLogger(__name__)
        
        # Virtual network state
        self.is_connected = False
        self.virtual_ecus: Dict[int, VirtualECU] = {}
        self._setup_virtual_ecus()
        
        # Message handling
        self._listeners = []
        self._stop_event = threading.Event()
        self._response_thread: Optional[threading.Thread] = None
        
        # Statistics
        self.stats = {
            'messages_sent': 0,
            'messages_received': 0,
            'errors': 0,
            'start_time': None
        }
        
        # Message queue for responses
        self._pending_responses = []
        self._response_lock = threading.Lock()
        
    def _setup_virtual_ecus(self):
        """Set up simulated ECUs"""
        
        # Lear BCM (Body Control Module)
        self.virtual_ecus[0x7E0] = VirtualECU(
            ecu_id=0x7E0,
            response_id=0x7E8,
            supported_services=[0x10, 0x11, 0x22, 0x27, 0x3E],
            response_delay=0.05
        )
        
        # Lear PEPS (Passive Entry/Passive Start)
        self.virtual_ecus[0x7C0] = VirtualECU(
            ecu_id=0x7C0,
            response_id=0x7C8,
            supported_services=[0x10, 0x22, 0x27, 0x3E],
            response_delay=0.1
        )
        
        # Lear Gateway
        self.virtual_ecus[0x760] = VirtualECU(
            ecu_id=0x760,
            response_id=0x768,
            supported_services=[0x10, 0x11, 0x22, 0x3E],
            response_delay=0.08
        )
    
    def connect(self) -> bool:
        """Connect to virtual CAN network"""
        try:
            self.logger.info(f"Connecting to virtual CAN interface")
            
            # Start response simulation thread
            self._stop_event.clear()
            self._response_thread = threading.Thread(target=self._response_simulation_loop)
            self._response_thread.daemon = True
            self._response_thread.start()
            
            self.is_connected = True
            self.stats['start_time'] = time.time()
            
            self.logger.info("Virtual CAN interface connected successfully")
            self.logger.info(f"Simulating {len(self.virtual_ecus)} ECUs:")
            for ecu_id, ecu in self.virtual_ecus.items():
                self.logger.info(f"  ECU 0x{ecu_id:03X} -> Response 0x{ecu.response_id:03X}")
            
            return True
            
        except Exception as e:
            self.logger.error(f"Failed to connect to virtual CAN interface: {e}")
            return False
    
    def disconnect(self):
        """Disconnect from virtual CAN interface"""
        if not self.is_connected:
            return
            
        self.logger.info("Disconnecting virtual CAN interface")
        self._stop_event.set()
        
        if self._response_thread:
            self._response_thread.join(timeout=2.0)
        
        self.is_connected = False
        
        # Print final statistics
        duration = time.time() - (self.stats['start_time'] or time.time())
        self.logger.info(f"Virtual session statistics:")
        self.logger.info(f"  Duration: {duration:.1f}s")
        self.logger.info(f"  Messages sent: {self.stats['messages_sent']}")
        self.logger.info(f"  Messages received: {self.stats['messages_received']}")
        self.logger.info(f"  Errors: {self.stats['errors']}")
    
    def send_message(self, message: CANMessage, timeout: float = 1.0) -> bool:
        """Send message to virtual CAN network"""
        if not self.is_connected:
            self.logger.error("Virtual CAN interface not connected")
            return False
        
        try:
            self.stats['messages_sent'] += 1
            self.logger.debug(f"Virtual TX: {message}")
            
            # Schedule response if this targets a virtual ECU
            self._schedule_response(message)
            
            return True
            
        except Exception as e:
            self.logger.error(f"Failed to send virtual message: {e}")
            self.stats['errors'] += 1
            return False
    
    def send_raw(self, arbitration_id: int, data: bytes, timeout: float = 1.0) -> bool:
        """Send raw virtual CAN message"""
        message = CANMessage(
            arbitration_id=arbitration_id, 
            data=data, 
            timestamp=time.time()
        )
        return self.send_message(message, timeout)
    
    def add_listener(self, callback):
        """Add message listener"""
        self._listeners.append(callback)
        self.logger.debug(f"Added virtual listener: {callback}")
    
    def remove_listener(self, callback):
        """Remove message listener"""
        if callback in self._listeners:
            self._listeners.remove(callback)
            self.logger.debug(f"Removed virtual listener: {callback}")
    
    def wait_for_message(self, arbitration_id: Optional[int] = None, 
                        timeout: float = 5.0) -> Optional[CANMessage]:
        """Wait for virtual message"""
        start_time = time.time()
        
        while (time.time() - start_time) < timeout:
            with self._response_lock:
                for i, response in enumerate(self._pending_responses):
                    if arbitration_id is None or response.arbitration_id == arbitration_id:
                        return self._pending_responses.pop(i)
            
            time.sleep(0.01)
        
        return None
    
    def _schedule_response(self, request: CANMessage):
        """Schedule response to request message"""
        ecu_id = request.arbitration_id
        
        if ecu_id not in self.virtual_ecus:
            return
        
        ecu = self.virtual_ecus[ecu_id]
        
        # Simulate response after delay
        def send_response():
            time.sleep(ecu.response_delay)
            
            # Check if ECU should crash (very rare)
            if random.random() < ecu.crash_probability:
                self.logger.warning(f"Virtual ECU 0x{ecu_id:03X} simulating crash - no response")
                return
            
            # Check for random errors
            if random.random() < ecu.error_rate:
                response_data = self._generate_error_response(request.data)
            else:
                response_data = self._generate_normal_response(request.data, ecu)
            
            if response_data:
                response = CANMessage(
                    arbitration_id=ecu.response_id,
                    data=response_data,
                    timestamp=time.time()
                )
                
                self._deliver_response(response)
        
        # Start response thread
        response_thread = threading.Thread(target=send_response)
        response_thread.daemon = True
        response_thread.start()
    
    def _generate_normal_response(self, request_data: bytes, ecu: VirtualECU) -> Optional[bytes]:
        """Generate normal ECU response"""
        if not request_data:
            return None
        
        service_id = request_data[0]
        
        # Check if service is supported
        if service_id not in ecu.supported_services:
            # Negative response - Service Not Supported
            return bytes([0x7F, service_id, 0x11])
        
        # Generate positive responses
        if service_id == 0x10:  # Session Control
            return bytes([0x50, 0x01])
        
        elif service_id == 0x11:  # ECU Reset
            return bytes([0x51, 0x01])
        
        elif service_id == 0x22:  # Read Data By Identifier
            if len(request_data) >= 3:
                did = (request_data[1] << 8) | request_data[2]
                return self._generate_did_response(did)
            else:
                return bytes([0x7F, service_id, 0x13])  # Invalid length
        
        elif service_id == 0x27:  # Security Access
            if len(request_data) >= 2:
                level = request_data[1]
                if level == 0x01:  # Request seed
                    return bytes([0x67, 0x01, 0x12, 0x34, 0x56, 0x78])
                elif level == 0x02:  # Send key
                    return bytes([0x67, 0x02])
            return bytes([0x7F, service_id, 0x13])
        
        elif service_id == 0x3E:  # Tester Present
            return bytes([0x7E, 0x00])
        
        else:
            # Generic positive response
            return bytes([service_id + 0x40])
    
    def _generate_error_response(self, request_data: bytes) -> bytes:
        """Generate error response"""
        if not request_data:
            return bytes([0x7F, 0x00, 0x10])  # General error
        
        service_id = request_data[0]
        
        # Random error codes
        error_codes = [0x10, 0x11, 0x12, 0x13, 0x22, 0x31, 0x72, 0x78]
        error_code = random.choice(error_codes)
        
        return bytes([0x7F, service_id, error_code])
    
    def _generate_did_response(self, did: int) -> bytes:
        """Generate response for Data Identifier read"""
        
        base_response = bytes([0x62, (did >> 8) & 0xFF, did & 0xFF])
        
        # Simulate different DID responses
        if did == 0xF186:  # Active Diagnostic Session
            return base_response + bytes([0x01])
        elif did == 0xF190:  # VIN
            return base_response + b"1LEAR123456789ABC"
        elif did == 0xF195:  # System Name
            return base_response + b"LEAR_BCM_V2.1"
        elif did == 0xF1A0:  # Boot Software ID
            return base_response + b"BOOT_V1.0.3"
        else:
            # Generic response with random data
            data_len = random.randint(1, 4)
            random_data = bytes([random.randint(0, 255) for _ in range(data_len)])
            return base_response + random_data
    
    def _deliver_response(self, response: CANMessage):
        """Deliver response to listeners"""
        self.stats['messages_received'] += 1
        self.logger.debug(f"Virtual RX: {response}")
        
        # Add to pending responses for wait_for_message
        with self._response_lock:
            self._pending_responses.append(response)
        
        # Notify all listeners
        for listener in self._listeners:
            try:
                listener(response)
            except Exception as e:
                self.logger.error(f"Virtual listener error: {e}")
    
    def _response_simulation_loop(self):
        """Background loop for response simulation"""
        self.logger.debug("Starting virtual response simulation loop")
        
        while not self._stop_event.is_set():
            # Occasionally send spontaneous messages (like keep-alives)
            if random.random() < 0.01:  # 1% chance per iteration
                ecu_id = random.choice(list(self.virtual_ecus.keys()))
                ecu = self.virtual_ecus[ecu_id]
                
                # Send spontaneous tester present response
                spontaneous = CANMessage(
                    arbitration_id=ecu.response_id,
                    data=bytes([0x7E, 0x00]),
                    timestamp=time.time()
                )
                
                self._deliver_response(spontaneous)
            
            time.sleep(0.1)
        
        self.logger.debug("Virtual response simulation loop stopped")
    
    def get_statistics(self) -> Dict:
        """Get virtual interface statistics"""
        stats = self.stats.copy()
        if stats['start_time']:
            stats['duration'] = time.time() - stats['start_time']
        return stats