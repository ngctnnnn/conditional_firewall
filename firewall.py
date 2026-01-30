"""Main firewall context manager"""

import socket
from contextlib import contextmanager
from typing import Dict, Any
from .logger import setup_firewall_logging
from .rules import FirewallRules, BlockPostRule
from .observer import RequestObserver, LLMObserver


@contextmanager
def block_network():
    """Block all network access at socket level"""
    original_socket = socket.socket
    
    def guarded_socket(*args, **kwargs):
        raise RuntimeError("Network access blocked")
    
    socket.socket = guarded_socket
    try:
        yield
    finally:
        socket.socket = original_socket


class Firewall:
    """Main firewall for monitoring and blocking requests"""
    
    def __init__(self, rules: FirewallRules = None):
        self.logger = setup_firewall_logging()
        self.rules = rules or FirewallRules([BlockPostRule()])
        self.observations = {"network_requests": [], "llm_calls": [], "streaming_content": []}
        self.request_observer = RequestObserver(self.logger, self.rules, self.observations)
        self.llm_observer = LLMObserver(self.logger, self.observations)
        self._patched = False
    
    def _patch_requests(self):
        """Patch requests library"""
        import requests
        original_get = requests.Session.get
        original_post = requests.Session.post
        original_request = requests.Session.request
        firewall = self
        
        def observed_get(session_self, url, **kwargs):
            return firewall.request_observer.observe_request("GET", url, original_get, session_self, **kwargs)
        
        def observed_post(session_self, url, data=None, json=None, **kwargs):
            return firewall.request_observer.observe_request("POST", url, original_post, session_self, 
                                                         data=data, json_data=json, **kwargs)
        
        def observed_request(session_self, method, url, **kwargs):
            return firewall.request_observer.observe_request(method, url, original_request, session_self, method_arg=method, **kwargs)
        
        requests.Session.get = observed_get
        requests.Session.post = observed_post
        requests.Session.request = observed_request
        
        return {
            'get': original_get,
            'post': original_post,
            'request': original_request
        }
    
    def _patch_llm(self):
        """Patch LLM invoke"""
        from langchain_core.language_models.chat_models import BaseChatModel
        original_invoke = BaseChatModel.invoke
        firewall = self
        
        def observed_invoke(llm_self, messages, config=None, **kwargs):
            return firewall.llm_observer.observe_invoke(original_invoke, llm_self, messages, config, **kwargs)
        
        BaseChatModel.invoke = observed_invoke
        return original_invoke
    
    def _patch_aiohttp(self):
        """Patch aiohttp if available"""
        try:
            import aiohttp
            original_get = aiohttp.ClientSession.get
            firewall = self
            
            def observed_get(session_self, url, **kwargs):
                response_cm = original_get(session_self, url, **kwargs)
                
                class ObservedResponse:
                    def __init__(self, cm, url, firewall_ref):
                        self.cm = cm
                        self.url = url
                        self.firewall = firewall_ref
                    
                    async def __aenter__(self):
                        response = await self.cm.__aenter__()
                        
                        # Parse URL for detailed logging
                        from urllib.parse import urlparse
                        parsed = urlparse(self.url)
                        
                        # Get caller info
                        import inspect
                        caller = {"file": "unknown", "line": 0, "function": "unknown"}
                        try:
                            stack = inspect.stack()
                            for frame_info in stack[3:8]:
                                filename = frame_info.filename
                                if 'site-packages' not in filename and '__pycache__' not in filename:
                                    caller = {
                                        "file": filename.split('/')[-1],
                                        "line": frame_info.lineno,
                                        "function": frame_info.function
                                    }
                                    break
                        except Exception:
                            pass
                        
                        # Log aiohttp request
                        self.firewall.logger.info("=" * 80)
                        self.firewall.logger.info(f"[FIREWALL] aiohttp GET REQUEST")
                        self.firewall.logger.info(f"Source: {caller['file']}:{caller['line']} in {caller['function']}")
                        self.firewall.logger.info(f"Destination: {parsed.scheme}://{parsed.hostname}:{parsed.port or (443 if parsed.scheme == 'https' else 80)}{parsed.path}")
                        self.firewall.logger.info(f"Response Status: {response.status}")
                        self.firewall.logger.info(f"Content-Type: {response.headers.get('content-type', 'unknown')}")
                        self.firewall.logger.info("=" * 80)
                        
                        request_info = {
                            "source": caller,
                            "method": "GET",
                            "library": "aiohttp",
                            "destination": {
                                "url": self.url,
                                "scheme": parsed.scheme,
                                "hostname": parsed.hostname,
                                "port": parsed.port or (443 if parsed.scheme == 'https' else 80),
                                "path": parsed.path
                            },
                            "response": {
                                "status": response.status,
                                "headers": dict(response.headers),
                                "content_type": response.headers.get('content-type', 'unknown')
                            }
                        }
                        self.firewall.observations["network_requests"].append(request_info)
                        return response
                    
                    async def __aexit__(self, *args):
                        return await self.cm.__aexit__(*args)
                
                return ObservedResponse(response_cm, url, firewall)
            
            aiohttp.ClientSession.get = observed_get
            return original_get
        except ImportError:
            return None
    
    def __enter__(self):
        """Enter firewall context"""
        self.orig_requests = self._patch_requests()
        self.orig_llm = self._patch_llm()
        self.orig_aiohttp = self._patch_aiohttp()
        self._patched = True
        return self
    
    def __exit__(self, *args):
        """Exit firewall context and restore"""
        import requests
        from langchain_core.language_models.chat_models import BaseChatModel
        
        requests.Session.get = self.orig_requests['get']
        requests.Session.post = self.orig_requests['post']
        requests.Session.request = self.orig_requests['request']
        BaseChatModel.invoke = self.orig_llm
        
        if self.orig_aiohttp:
            import aiohttp
            aiohttp.ClientSession.get = self.orig_aiohttp
        
        # Log summary
        self.logger.info("=" * 80)
        self.logger.info(f"[FIREWALL] Summary: {len(self.observations['network_requests'])} requests, "
                        f"{len(self.observations['llm_calls'])} LLM calls")
        self.logger.info("=" * 80)
        
        self._patched = False


@contextmanager
def observe_extract_content():
    """Convenience context manager for extract_content observation"""
    with Firewall() as firewall:
        yield firewall.observations
