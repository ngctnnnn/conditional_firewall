"""Firewall logging setup"""

import logging
import os
from datetime import datetime
from pathlib import Path


def setup_firewall_logging():
    """Set up firewall logger with dedicated timestamped log file"""
    logger = logging.getLogger("firewall")
    logger.setLevel(logging.INFO)
    logger.propagate = False  # Don't propagate to root - use dedicated file only
    
    # Create dedicated firewall log file with timestamp
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    
    # Determine log directory (use logs/ if it exists, otherwise current dir)
    log_dir = Path("logs")
    if not log_dir.exists():
        # Try to find logs directory from environment or root logger
        root_logger = logging.getLogger()
        for handler in root_logger.handlers:
            if isinstance(handler, logging.FileHandler):
                log_dir = Path(handler.baseFilename).parent
                break
        else:
            log_dir = Path(".")
    
    log_file = log_dir / f"firewall_layer/firewall_log_{timestamp}.log"
    
    # Remove existing handlers to avoid duplicates
    for handler in logger.handlers[:]:
        logger.removeHandler(handler)
    
    try:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        handler = logging.FileHandler(log_file, mode='a', encoding='utf-8')
        handler.setLevel(logging.DEBUG)  # Capture all levels
        handler.setFormatter(logging.Formatter(
            '%(asctime)s %(levelname)-8s [%(name)s] %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S'
        ))
        logger.addHandler(handler)
        logger.info(f"[FIREWALL] Logging initialized to: {log_file}")
    except Exception as e:
        # Fallback to console if file logging fails
        console_handler = logging.StreamHandler()
        console_handler.setLevel(logging.INFO)
        console_handler.setFormatter(logging.Formatter('%(asctime)s %(levelname)-8s [%(name)s] %(message)s'))
        logger.addHandler(console_handler)
        logger.warning(f"[FIREWALL] Failed to create log file {log_file}: {e}")
    
    return logger
