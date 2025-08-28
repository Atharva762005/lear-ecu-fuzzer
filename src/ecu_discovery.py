"""
ECU Discovery Module
Scans CAN network for active ECUs using various techniques
"""

import logging
import time
from typing import Dict, List, Optional, Set
from dataclasses import dataclass

from .can_interface import CANInterface, CANMessage

@dataclass
class ECUInfo:
    """Information about discovered ECU"""
    ecu_id: int
    response_id: int
    supported_services: Set[int]
    manufacturer: Optional[str] = None
    part_number: Optional[str] = None
    software_version: Optional[str] = None
    session_types: Set[int] = None
    
    def __post_init__(self):
        if self.session_types is None:
            self.session_types = set()

class ECUDiscovery:
    """
    ECU Discovery and Identification
    Uses UDS (ISO 14229) and other diagnostic protocols
    """
    
    # Standard UDS service IDs
    UDS_SERVICES = {
        0x10: "Diagnostic Session Control",
        0x11: "ECU Reset",
        0x22: "Read Data By Identifier",
        0x23: "Read Memory By Address", 
        0x24: "Read Scaling Data By Identifier",
        0x27: "Security Access",
        0x28: "Communication Control",
        0x2E: "Write Data By Identifier",
        0x31: "Routine Control",
        0x34: "Request Download",
        0x35: "Request Upload",
        0x36: "Transfer Data",
        0x37: "Request Transfer Exit",
        0x3E: "Tester Present"
    }
    
    # Standard session types
    SESSION_TYPES = {
        0x01: "Default Session",
        0x02: "Programming Session", 
        0x03: "Extended Diagnostic Session",
        0x40: "EOL Session"
    }
    
    # Common ECU ID ranges
    COMMON_ECU_RANGES = [
        (0x700, 0x7FF),  # Standard diagnostic range
        (0x600, 0x6FF),  # Extended range
        (0x7E0, 0x7EF),  # OBD-II range
    ]
    
    # Data identifiers for ECU information
    DATA_IDENTIFIERS = {
        0xF186: "Active Diagnostic Session",
        0xF187: "ECU Manufacturing Date", 
        0xF188: "ECU Serial Number",
        0xF189: "Supported Functional Units",
        0xF18A: "Vehicle Identification Number (VIN)",
        0xF190: "VIN Data Identifier",
        0xF18C: "ECU Serial Number Data Identifier",
        0xF195: "System Name Or Engine Type",
        0xF1A0: "Boot Software Identification",
        0xF1A1: "Calibration Reprogramming",
        0xF1A2: "Calibration Reprogramming",
        0xF1A3: "Active Calibration"
    }
    
    def __init__(self, can_interface: CANInterface):
        self.can_interface = can_interface
        self.logger = logging.getLogger(__name__)
        self.discovered_ecus: Dict[int, ECUInfo] = {}
        
    def scan_network(self, timeout: float = 30.0) -> Dict[int, ECUInfo]:
        """
        Comprehensive ECU discovery scan
        """
        self.logger.info("Starting ECU network discovery...")
        start_time = time.time()
        
        # Clear previous discoveries
        self.discovered_ecus.clear()
        
        # Method 1: Passive listening
        self.logger.info("Phase 1: Passive CAN traffic analysis")
        self._passive_discovery(timeout=5.0)
        
        # Method 2: Active UDS probing
        self.logger.info("Phase 2: Active UDS diagnostic probing")
        self._active_uds_discovery(timeout=10.0)
        
        # Method 3: Service enumeration for found ECUs
        if self.discovered_ecus:
            self.logger.info("Phase 3: Service enumeration for discovered ECUs")
            for ecu_id in list(self.discovered_ecus.keys()):
                self._enumerate_services(ecu_id)
                
        # Method 4: Information extraction
        self.logger.info("Phase 4: ECU information extraction")
        for ecu_id in list(self.discovered_ecus.keys()):
            self._extract_ecu_info(ecu_id)
        
        duration = time.time() - start_time
        self.logger.info(f"Discovery completed in {duration:.1f}s")
        self.logger.info(f"Found {len(self.discovered_ecus)} ECU(s)")
        
        return self.discovered_ecus.copy()
    
    def _passive_discovery(self, timeout: float):
        """Listen for existing CAN traffic to identify active nodes"""
        self.logger.debug("Starting passive discovery...")
        active_ids: Set[int] = set()
        
        # Flush existing buffer
        self.can_interface.flush_buffer()
        
        start_time = time.time()
        while (time.time() - start_time) < timeout:
            messages = self.can_interface.get_message_buffer(clear=True)
            
            for msg in messages:
                active_ids.add(msg.arbitration_id)
                
                # Look for UDS response patterns
                if self._is_uds_response(msg):
                    req_id = msg.arbitration_id - 0x08  # Typical offset
                    if req_id > 0:
                        self._add_discovered_ecu(req_id, msg.arbitration_id)
            
            time.sleep(0.1)
        
        self.logger.debug(f"Passive discovery found {len(active_ids)} active IDs")
    
    def _active_uds_discovery(self, timeout: float):
        """Actively probe for ECUs using UDS diagnostic messages"""
        self.logger.debug("Starting active UDS discovery...")
        
        for start, end in self.COMMON_ECU_RANGES:
            self.logger.debug(f"Scanning range 0x{start:03X}-0x{end:03X}")
            
            for ecu_id in range(start, end + 1):
                if time.time() % 10 == 0:  # Progress indicator
                    progress = ((ecu_id - start) / (end - start)) * 100
                    self.logger.debug(f"Progress: {progress:.0f}%")
                
                # Skip if already discovered
                if ecu_id in self.discovered_ecus:
                    continue
                
                # Send UDS Diagnostic Session Control
                if self._probe_ecu(ecu_id):
                    self.logger.info(f"Discovered ECU at 0x{ecu_id:03X}")
                
                time.sleep(0.01)  # Small delay between probes
    
    def _probe_ecu(self, ecu_id: int) -> bool:
        """Probe specific ECU ID for UDS response"""
        
        # UDS Diagnostic Session Control (Default Session)
        uds_data = bytes([0x10, 0x01])
        
        # Send probe message
        if not self.can_interface.send_raw(ecu_id, uds_data):
            return False
        
        # Wait for response (typical response ID is request + 0x08)
        expected_response_id = ecu_id + 0x08
        
        # Wait for response
        response = self.can_interface.wait_for_message(
            arbitration_id=expected_response_id, 
            timeout=0.5
        )
        
        if response and self._is_positive_response(response, 0x10):
            self._add_discovered_ecu(ecu_id, expected_response_id)
            return True
        
        # Try alternative response ID patterns
        for offset in [0x10, 0x20, -0x08]:
            alt_response_id = ecu_id + offset
            if alt_response_id <= 0 or alt_response_id > 0x7FF:
                continue
                
            response = self.can_interface.wait_for_message(
                arbitration_id=alt_response_id,
                timeout=0.1
            )
            
            if response and self._is_positive_response(response, 0x10):
                self._add_discovered_ecu(ecu_id, alt_response_id)
                return True
        
        return False
    
    def _enumerate_services(self, ecu_id: int):
        """Enumerate supported UDS services for ECU"""
        self.logger.debug(f"Enumerating services for ECU 0x{ecu_id:03X}")
        
        ecu_info = self.discovered_ecus[ecu_id]
        
        # Test common UDS services
        for service_id in [0x10, 0x11, 0x22, 0x27, 0x3E]:
            if self._test_service(ecu_id, service_id):
                ecu_info.supported_services.add(service_id)
                self.logger.debug(f"ECU 0x{ecu_id:03X} supports service 0x{service_id:02X}")
    
    def _test_service(self, ecu_id: int, service_id: int) -> bool:
        """Test if ECU supports specific service"""
        
        # Construct test message based on service
        if service_id == 0x10:  # Session Control
            test_data = bytes([service_id, 0x01])
        elif service_id == 0x22:  # Read Data
            test_data = bytes([service_id, 0xF1, 0x86])  # Active session
        elif service_id == 0x3E:  # Tester Present
            test_data = bytes([service_id, 0x00])
        else:
            test_data = bytes([service_id])
        
        # Send test message
        self.can_interface.send_raw(ecu_id, test_data)
        
        # Check for positive or negative response
        response = self.can_interface.wait_for_message(timeout=0.5)
        
        if response:
            return (self._is_positive_response(response, service_id) or 
                   self._is_negative_response(response, service_id))
        
        return False
    
    def _extract_ecu_info(self, ecu_id: int):
        """Extract detailed information from ECU"""
        self.logger.debug(f"Extracting info from ECU 0x{ecu_id:03X}")
        
        ecu_info = self.discovered_ecus[ecu_id]
        
        # Try to read various data identifiers
        for did, description in self.DATA_IDENTIFIERS.items():
            data = self._read_data_identifier(ecu_id, did)
            if data:
                self._process_data_identifier(ecu_info, did, data, description)
    
    def _read_data_identifier(self, ecu_id: int, did: int) -> Optional[bytes]:
        """Read data by identifier from ECU"""
        
        # UDS Read Data By Identifier
        request = bytes([0x22, (did >> 8) & 0xFF, did & 0xFF])
        
        self.can_interface.send_raw(ecu_id, request)
        
        response = self.can_interface.wait_for_message(timeout=1.0)
        
        if response and self._is_positive_response(response, 0x22):
            # Return data portion (skip service ID and DID echo)
            return response.data[3:] if len(response.data) > 3 else None
        
        return None
    
    def _process_data_identifier(self, ecu_info: ECUInfo, did: int, 
                                data: bytes, description: str):
        """Process data identifier response"""
        
        if did == 0xF195:  # System Name
            try:
                ecu_info.manufacturer = data.decode('ascii', errors='ignore').strip()
            except:
                pass
        elif did == 0xF188:  # Serial Number  
            ecu_info.part_number = data.hex().upper()
        # Add more DID processing as needed
    
    def _add_discovered_ecu(self, ecu_id: int, response_id: int):
        """Add ECU to discovered list"""
        if ecu_id not in self.discovered_ecus:
            self.discovered_ecus[ecu_id] = ECUInfo(
                ecu_id=ecu_id,
                response_id=response_id,
                supported_services=set()
            )
    
    def _is_uds_response(self, message: CANMessage) -> bool:
        """Check if message looks like UDS response"""
        if len(message.data) == 0:
            return False
        
        # Positive response: service_id + 0x40
        # Negative response: 0x7F
        first_byte = message.data[0]
        return (first_byte >= 0x50 and first_byte <= 0x7E) or first_byte == 0x7F
    
    def _is_positive_response(self, message: CANMessage, service_id: int) -> bool:
        """Check if message is positive UDS response"""
        if len(message.data) == 0:
            return False
        
        expected_response = service_id + 0x40
        return message.data[0] == expected_response
    
    def _is_negative_response(self, message: CANMessage, service_id: int) -> bool:
        """Check if message is negative UDS response"""
        if len(message.data) < 3:
            return False
        
        return (message.data[0] == 0x7F and 
                message.data[1] == service_id)
    
    def get_ecu_summary(self, ecu_id: int) -> str:
        """Get human-readable ECU summary"""
        if ecu_id not in self.discovered_ecus:
            return f"ECU 0x{ecu_id:03X} not found"
        
        ecu = self.discovered_ecus[ecu_id]
        
        summary = f"ECU 0x{ecu_id:03X}:\n"
        summary += f"  Response ID: 0x{ecu.response_id:03X}\n"
        summary += f"  Supported Services: {len(ecu.supported_services)}\n"
        
        if ecu.manufacturer:
            summary += f"  Manufacturer: {ecu.manufacturer}\n"
        if ecu.part_number:
            summary += f"  Part Number: {ecu.part_number}\n"
        if ecu.software_version:
            summary += f"  Software: {ecu.software_version}\n"
            
        if ecu.supported_services:
            summary += "  Services: "
            service_names = []
            for service in sorted(ecu.supported_services):
                name = self.UDS_SERVICES.get(service, f"0x{service:02X}")
                service_names.append(name)
            summary += ", ".join(service_names)
        
        return summary