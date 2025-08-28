"""
CAN Interface Module
Handles low-level CAN bus communication with hardware abstraction
"""

import can
import logging
import threading
import time
from typing import Optional, Callable, List, Dict
from dataclasses import dataclass

@dataclass
class CANMessage:
    """Wrapper for CAN message data"""
    arbitration_id: int
    data: bytes
    timestamp: float
    is_extended: bool = False
    is_remote: bool = False
    
    def to_can_message(self) -> can.Message:
        """Convert to python-can Message object"""
        return can.Message(
            arbitration_id=self.arbitration_id,
            data=self.data,
            is_extended_id=self.is_extended,
            is_remote_frame=self.is_remote
        )
    
    @classmethod
    def from_can_message(cls, msg: can.Message) -> 'CANMessage':
        """Create from python-can Message object"""
        return cls(
            arbitration_id=msg.arbitration_id,
            data=msg.data,
            timestamp=msg.timestamp,
            is_extended=msg.is_extended_id,
            is_remote=msg.is_remote_frame
        )
    
    def __str__(self) -> str:
        data_hex = ' '.join(f'{b:02X}' for b in self.data)
        return f"ID: 0x{self.arbitration_id:03X} Data: [{data_hex}] Len: {len(self.data)}"

class CANInterface:
    """
    CAN Interface abstraction layer
    Supports multiple hardware interfaces through python-can
    """
    
    def __init__(self, interface_type: str = 'socketcan', 
                 channel: str = 'can0', bitrate: int = 500000):
        self.interface_type = interface_type
        self.channel = channel
        self.bitrate = bitrate
        self.bus: Optional[can.BusABC] = None
        self.logger = logging.getLogger(__name__)
        
        # Message handling
        self._listeners: List[Callable[[CANMessage], None]] = []
        self._receive_thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._message_buffer: List[CANMessage] = []
        self._buffer_lock = threading.Lock()
        
        # Statistics
        self.stats = {
            'messages_sent': 0,
            'messages_received': 0,
            'errors': 0,
            'start_time': None
        }
    
    def connect(self) -> bool:
        """Initialize and connect to CAN interface"""
        try:
            self.logger.info(f"Connecting to {self.interface_type} on {self.channel}")
            
            # Configure based on interface type
            if self.interface_type.lower() == 'socketcan':
                self.bus = can.interface.Bus(
                    channel=self.channel,
                    bustype='socketcan',
                    bitrate=self.bitrate
                )
            elif self.interface_type.lower() == 'pcan':
                self.bus = can.interface.Bus(
                    channel=self.channel,
                    bustype='pcan',
                    bitrate=self.bitrate
                )
            elif self.interface_type.lower() == 'cantact':
                self.bus = can.interface.Bus(
                    channel=self.channel,
                    bustype='gs_usb',
                    bitrate=self.bitrate
                )
            elif self.interface_type.lower() == 'virtual':
                # Use virtual interface for testing
                from .virtual_can import VirtualCANInterface
                virtual_interface = VirtualCANInterface(self.interface_type, self.channel, self.bitrate)
                if virtual_interface.connect():
                    self.bus = virtual_interface
                    self.logger.info("Using virtual CAN interface for testing")
                else:
                    raise Exception("Failed to initialize virtual interface")
            else:
                # Generic interface
                self.bus = can.interface.Bus(
                    channel=self.channel,
                    bustype=self.interface_type,
                    bitrate=self.bitrate
                )
            
            # Start receive thread
            self._stop_event.clear()
            self._receive_thread = threading.Thread(target=self._receive_loop)
            self._receive_thread.daemon = True
            self._receive_thread.start()
            
            self.stats['start_time'] = time.time()
            self.logger.info("CAN interface connected successfully")
            return True
            
        except Exception as e:
            self.logger.error(f"Failed to connect to CAN interface: {e}")
            return False
    
    def disconnect(self):
        """Disconnect from CAN interface"""
        if self.bus:
            self.logger.info("Disconnecting CAN interface")
            self._stop_event.set()
            
            if self._receive_thread:
                self._receive_thread.join(timeout=2.0)
            
            self.bus.shutdown()
            self.bus = None
            
            # Print final statistics
            duration = time.time() - (self.stats['start_time'] or time.time())
            self.logger.info(f"Session statistics:")
            self.logger.info(f"  Duration: {duration:.1f}s")
            self.logger.info(f"  Messages sent: {self.stats['messages_sent']}")
            self.logger.info(f"  Messages received: {self.stats['messages_received']}")
            self.logger.info(f"  Errors: {self.stats['errors']}")
    
    def send_message(self, message: CANMessage, timeout: float = 1.0) -> bool:
        """Send a CAN message"""
        if not self.bus:
            self.logger.error("CAN interface not connected")
            return False
        
        try:
            # Handle virtual interface differently
            if hasattr(self.bus, 'send_message'):
                # Virtual interface
                result = self.bus.send_message(message, timeout)
            else:
                # Real CAN interface
                can_msg = message.to_can_message()
                self.bus.send(can_msg, timeout=timeout)
                result = True
            
            if result:
                self.stats['messages_sent'] += 1
                self.logger.debug(f"Sent: {message}")
            
            return result
            
        except Exception as e:
            self.logger.error(f"Failed to send message: {e}")
            self.stats['errors'] += 1
            return False
    
    def send_raw(self, arbitration_id: int, data: bytes, timeout: float = 1.0) -> bool:
        """Send raw CAN message"""
        message = CANMessage(arbitration_id=arbitration_id, data=data, timestamp=time.time())
        return self.send_message(message, timeout)
    
    def add_listener(self, callback: Callable[[CANMessage], None]):
        """Add a message listener callback"""
        self._listeners.append(callback)
        
        # Also add to virtual interface if applicable
        if hasattr(self.bus, 'add_listener'):
            self.bus.add_listener(callback)
        
        self.logger.debug(f"Added listener: {callback}")
    
    def remove_listener(self, callback: Callable[[CANMessage], None]):
        """Remove a message listener callback"""
        if callback in self._listeners:
            self._listeners.remove(callback)
            
        # Also remove from virtual interface if applicable
        if hasattr(self.bus, 'remove_listener'):
            self.bus.remove_listener(callback)
            
        self.logger.debug(f"Removed listener: {callback}")
    
    def get_message_buffer(self, clear: bool = False) -> List[CANMessage]:
        """Get messages from buffer"""
        with self._buffer_lock:
            messages = self._message_buffer.copy()
            if clear:
                self._message_buffer.clear()
            return messages
    
    def wait_for_message(self, arbitration_id: Optional[int] = None, 
                        timeout: float = 5.0) -> Optional[CANMessage]:
        """Wait for specific message or any message"""
        
        # Use virtual interface method if available
        if hasattr(self.bus, 'wait_for_message'):
            return self.bus.wait_for_message(arbitration_id, timeout)
        
        # Original implementation for real CAN interfaces
        start_time = time.time()
        
        while (time.time() - start_time) < timeout:
            messages = self.get_message_buffer(clear=True)
            
            for msg in messages:
                if arbitration_id is None or msg.arbitration_id == arbitration_id:
                    return msg
            
            time.sleep(0.01)  # Small delay to prevent busy waiting
        
        return None
    
    def _receive_loop(self):
        """Background thread for receiving messages"""
        self.logger.debug("Starting CAN receive loop")
        
        # Skip receive loop for virtual interfaces (they handle their own responses)
        if hasattr(self.bus, 'send_message'):
            self.logger.debug("Virtual interface detected - skipping receive loop")
            return
        
        while not self._stop_event.is_set():
            try:
                # Receive message with timeout
                can_msg = self.bus.recv(timeout=0.1)
                
                if can_msg:
                    message = CANMessage.from_can_message(can_msg)
                    self.stats['messages_received'] += 1
                    
                    # Add to buffer
                    with self._buffer_lock:
                        self._message_buffer.append(message)
                        
                        # Limit buffer size
                        if len(self._message_buffer) > 1000:
                            self._message_buffer.pop(0)
                    
                    # Notify listeners
                    for listener in self._listeners:
                        try:
                            listener(message)
                        except Exception as e:
                            self.logger.error(f"Listener error: {e}")
                    
                    self.logger.debug(f"Received: {message}")
            
            except Exception as e:
                if not self._stop_event.is_set():
                    self.logger.error(f"Receive error: {e}")
                    self.stats['errors'] += 1
                    time.sleep(0.1)  # Brief delay on error
        
        self.logger.debug("CAN receive loop stopped")
    
    def is_connected(self) -> bool:
        """Check if interface is connected"""
        return self.bus is not None
    
    def flush_buffer(self):
        """Clear the message buffer"""
        with self._buffer_lock:
            self._message_buffer.clear()
    
    def get_statistics(self) -> Dict:
        """Get interface statistics"""
        stats = self.stats.copy()
        if stats['start_time']:
            stats['duration'] = time.time() - stats['start_time']
        return stats