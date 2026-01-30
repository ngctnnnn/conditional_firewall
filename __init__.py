"""
Firewall Layer - Modular defense system for monitoring and blocking network/LLM requests
"""

from .firewall import Firewall, observe_extract_content, block_network
from .logger import setup_firewall_logging

__all__ = ['Firewall', 'observe_extract_content', 'block_network', 'setup_firewall_logging']
