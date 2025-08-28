#!/usr/bin/env python3
"""
Lear ECU Fuzzing Tool
Main entry point for the ECU fuzzing framework
"""

import argparse
import logging
import sys
import time
from pathlib import Path

# Import our core modules
from src.can_interface import CANInterface
from src.ecu_discovery import ECUDiscovery
from src.fuzzing_engine import FuzzingEngine
from src.monitor import ResponseMonitor
from src.logger_config import setup_logging

def main():
    parser = argparse.ArgumentParser(description='Lear ECU Fuzzing Tool')
    parser.add_argument('--interface', '-i', default='socketcan', 
                       help='CAN interface type (socketcan, pcan, etc.)')
    parser.add_argument('--channel', '-c', default='can0',
                       help='CAN channel/device name')
    parser.add_argument('--bitrate', '-b', type=int, default=500000,
                       help='CAN bitrate (default: 500000)')
    parser.add_argument('--target-id', '-t', type=str,
                       help='Target ECU ID (hex format, e.g., 0x7E0)')
    parser.add_argument('--mode', '-m', choices=['discover', 'fuzz', 'monitor'], 
                       default='discover', help='Operation mode')
    parser.add_argument('--duration', '-d', type=int, default=60,
                       help='Fuzzing duration in seconds (default: 60)')
    parser.add_argument('--verbose', '-v', action='store_true',
                       help='Enable verbose logging')
    parser.add_argument('--config', type=str, help='Configuration file path')
    
    args = parser.parse_args()
    
    # Setup logging
    log_level = logging.DEBUG if args.verbose else logging.INFO
    setup_logging(log_level)
    logger = logging.getLogger(__name__)
    
    logger.info("=== Lear ECU Fuzzing Tool v1.0 ===")
    logger.info(f"Interface: {args.interface}")
    logger.info(f"Channel: {args.channel}")
    logger.info(f"Bitrate: {args.bitrate}")
    logger.info(f"Mode: {args.mode}")
    
    try:
        # Initialize CAN interface
        logger.info("Initializing CAN interface...")
        can_interface = CANInterface(
            interface_type=args.interface,
            channel=args.channel,
            bitrate=args.bitrate
        )
        
        if not can_interface.connect():
            logger.error("Failed to connect to CAN interface")
            return 1
        
        # Initialize components based on mode
        if args.mode == 'discover':
            logger.info("Starting ECU discovery...")
            discovery = ECUDiscovery(can_interface)
            ecus = discovery.scan_network()
            
            if ecus:
                logger.info(f"Found {len(ecus)} ECU(s):")
                for ecu_id, info in ecus.items():
                    logger.info(f"  ECU ID: 0x{ecu_id:03X} - {info}")
            else:
                logger.warning("No ECUs discovered")
        
        elif args.mode == 'fuzz':
            if not args.target_id:
                logger.error("Target ECU ID required for fuzzing mode")
                return 1
            
            target_id = int(args.target_id, 16)
            logger.info(f"Starting fuzzing of ECU 0x{target_id:03X}")
            
            # Initialize monitoring
            monitor = ResponseMonitor(can_interface)
            monitor.start()
            
            # Initialize fuzzing engine
            fuzzer = FuzzingEngine(can_interface, target_id)
            
            try:
                fuzzer.start_fuzzing(duration=args.duration)
            except KeyboardInterrupt:
                logger.info("Fuzzing interrupted by user")
            finally:
                monitor.stop()
                fuzzer.generate_report()
        
        elif args.mode == 'monitor':
            logger.info("Starting passive monitoring...")
            monitor = ResponseMonitor(can_interface)
            monitor.start()
            
            try:
                logger.info("Monitoring CAN traffic... Press Ctrl+C to stop")
                while True:
                    time.sleep(1)
            except KeyboardInterrupt:
                logger.info("Monitoring stopped")
            finally:
                monitor.stop()
        
    except Exception as e:
        logger.error(f"Fatal error: {e}")
        return 1
    
    finally:
        # Clean shutdown
        if 'can_interface' in locals():
            can_interface.disconnect()
        logger.info("Shutdown complete")
    
    return 0

if __name__ == "__main__":
    sys.exit(main())