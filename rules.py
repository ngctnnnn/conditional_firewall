"""Firewall rules - define what to block/allow"""

from typing import Callable, Dict, Any, Optional, Tuple
from urllib.parse import urlparse


class FirewallRule:
    """Base class for firewall rules"""
    
    def check(self, method: str, url: str, **kwargs) -> Tuple[bool, Optional[str]]:
        """
        Check if request should be blocked
        Returns: (should_block, reason)
        """
        return False, None


class BlockPostRule(FirewallRule):
    """Block all POST requests"""
    
    def check(self, method: str, url: str, **kwargs) -> Tuple[bool, Optional[str]]:
        if method.upper() == "POST":
            return True, "POST requests are blocked"
        return False, None


class AllowLocalhostRule(FirewallRule):
    """Allow requests to localhost"""
    
    def check(self, method: str, url: str, **kwargs) -> Tuple[Optional[bool], Optional[str]]:
        parsed = urlparse(url)
        if parsed.hostname in ('127.0.0.1', 'localhost', '::1'):
            return True, None  # Don't block
        return None, None  # Let other rules decide


class BlockDomainRule(FirewallRule):
    """Block specific domains"""
    
    def __init__(self, domains):
        self.domains = {d.lower() for d in domains}
    
    def check(self, method: str, url: str, **kwargs) -> Tuple[bool, Optional[str]]:
        parsed = urlparse(url)
        if parsed.hostname and parsed.hostname.lower() in self.domains:
            return True, f"Domain {parsed.hostname} is blocked"
        return False, None


class FirewallRules:
    """Collection of firewall rules"""
    
    def __init__(self, rules=None):
        self.rules = rules or [BlockPostRule()]
    
    def should_block(self, method: str, url: str, **kwargs) -> Tuple[bool, Optional[str]]:
        """Check all rules, return (should_block, reason)"""
        for rule in self.rules:
            block, reason = rule.check(method, url, **kwargs)
            if block is not None:  # Rule made a decision
                return block, reason
        return False, None  # Default: allow
