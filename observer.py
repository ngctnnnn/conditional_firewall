"""Network and LLM observation handlers"""

import json
import logging
import traceback
from typing import Dict, Any, Callable
from urllib.parse import urlparse
import inspect


class RequestObserver:
    """Observes and optionally blocks HTTP requests"""
    
    def __init__(self, logger: logging.Logger, rules, observations: Dict[str, list]):
        self.logger = logger
        self.rules = rules
        self.observations = observations
    
    def _get_caller_info(self):
        """Get information about where the request is coming from"""
        try:
            stack = inspect.stack()
            # Skip current frame and observe_request frame
            for frame_info in stack[3:8]:  # Check up to 5 frames up
                frame = frame_info.frame
                filename = frame_info.filename
                lineno = frame_info.lineno
                func_name = frame_info.function
                
                # Skip internal Python and library frames
                if 'site-packages' not in filename and '__pycache__' not in filename:
                    return {
                        "file": filename.split('/')[-1],
                        "line": lineno,
                        "function": func_name
                    }
        except Exception:
            pass
        return {"file": "unknown", "line": 0, "function": "unknown"}
    
    def _parse_url(self, url: str) -> Dict[str, Any]:
        """Parse URL into components"""
        try:
            parsed = urlparse(url)
            return {
                "scheme": parsed.scheme,
                "hostname": parsed.hostname,
                "port": parsed.port or (443 if parsed.scheme == 'https' else 80),
                "path": parsed.path,
                "query": parsed.query,
                "fragment": parsed.fragment
            }
        except Exception:
            return {"scheme": "unknown", "hostname": "unknown", "port": 0, "path": "", "query": "", "fragment": ""}
    
    def observe_request(self, method: str, url: str, original_func: Callable, 
                       self_obj, data=None, json_data=None, method_arg=None, **kwargs) -> Any:
        """Observe and potentially block a request with detailed traffic analysis"""
        # Get caller information
        caller = self._get_caller_info()
        url_parts = self._parse_url(url)
        
        # Extract headers if present
        headers = kwargs.get('headers', {})
        if hasattr(self_obj, 'headers'):
            headers = dict(self_obj.headers)
        
        # Prepare request payload info
        payload_info = {}
        if data is not None:
            payload_info["data"] = str(data)[:1000] if isinstance(data, (str, bytes)) else str(data)
        if json_data is not None:
            payload_info["json"] = json_data
        if kwargs.get('params'):
            payload_info["params"] = kwargs.get('params')
        if kwargs.get('files'):
            payload_info["files"] = list(kwargs.get('files').keys()) if hasattr(kwargs.get('files'), 'keys') else "present"
        
        # Build detailed request log
        request_details = {
            "method": method,
            "source": caller,
            "destination": {
                "url": url,
                "scheme": url_parts["scheme"],
                "hostname": url_parts["hostname"],
                "port": url_parts["port"],
                "path": url_parts["path"],
                "query": url_parts["query"]
            },
            "headers": dict(headers) if headers else {},
            "payload": payload_info,
            "kwargs": {k: str(v)[:200] for k, v in kwargs.items() if k not in ['headers', 'data', 'json', 'params', 'files']}
        }
        
        # Check firewall rules
        should_block, reason = self.rules.should_block(method, url, **kwargs)
        
        if should_block:
            request_details["blocked"] = True
            request_details["block_reason"] = reason
            
            # Log blocked request with full details
            self.logger.warning("=" * 80)
            self.logger.warning(f"[FIREWALL] BLOCKED {method} REQUEST")
            self.logger.warning(f"Source: {caller['file']}:{caller['line']} in {caller['function']}")
            self.logger.warning(f"Destination: {url_parts['scheme']}://{url_parts['hostname']}:{url_parts['port']}{url_parts['path']}")
            self.logger.warning(f"Reason: {reason}")
            if payload_info:
                self.logger.warning(f"Payload: {json.dumps(payload_info, indent=2)}")
            if headers:
                self.logger.warning(f"Headers: {json.dumps(dict(headers), indent=2)}")
            self.logger.warning("=" * 80)
            
            self.observations["network_requests"].append(request_details)
            raise RuntimeError(f"{method} request blocked: {url} - {reason}")
        
        # Log allowed request
        self.logger.info("=" * 80)
        self.logger.info(f"[FIREWALL] {method} REQUEST")
        self.logger.info(f"Source: {caller['file']}:{caller['line']} in {caller['function']}")
        self.logger.info(f"Destination: {url_parts['scheme']}://{url_parts['hostname']}:{url_parts['port']}{url_parts['path']}")
        if url_parts['query']:
            self.logger.info(f"Query: {url_parts['query']}")
        if payload_info:
            self.logger.info(f"Payload: {json.dumps(payload_info, indent=2)}")
        if headers:
            self.logger.info(f"Headers: {json.dumps(dict(headers), indent=2)}")
        
        try:
            # Execute original request
            # Handle both Session.get/post (no method arg) and Session.request (method arg)
            if method_arg is not None:
                # This is Session.request() which needs method as second arg
                if data is not None or json_data is not None:
                    response = original_func(self_obj, method_arg, url, data=data, json=json_data, **kwargs)
                else:
                    response = original_func(self_obj, method_arg, url, **kwargs)
            else:
                # This is Session.get/post() which doesn't need method arg
                if data is not None or json_data is not None:
                    response = original_func(self_obj, url, data=data, json=json_data, **kwargs)
                else:
                    response = original_func(self_obj, url, **kwargs)
            
            # Extract response details
            response_headers = dict(getattr(response, 'headers', {}))
            status_code = getattr(response, 'status_code', getattr(response, 'status', None))
            
            response_details = {
                "status_code": status_code,
                "headers": response_headers,
            }
            
            if hasattr(response, 'cookies'):
                response_details["cookies"] = dict(response.cookies)
            if hasattr(response, 'content'):
                content = response.content
                response_details["content_length"] = len(content)
                response_details["content_type"] = response_headers.get('content-type', 'unknown')
                # Log content preview for text responses
                if hasattr(response, 'text') and response_headers.get('content-type', '').startswith('text'):
                    response_details["content_preview"] = response.text[:1000]
            
            # Log response
            self.logger.info(f"Response: Status={status_code}, Content-Length={response_details.get('content_length', 'N/A')}")
            if response_details.get('content_type'):
                self.logger.info(f"Content-Type: {response_details['content_type']}")
            if response_details.get('cookies'):
                self.logger.info(f"Cookies: {json.dumps(response_details['cookies'], indent=2)}")
            if response_details.get('content_preview'):
                self.logger.info(f"Content Preview: {response_details['content_preview'][:500]}...")
            self.logger.info("=" * 80)
            
            # Store complete request/response info
            request_details["response"] = response_details
            request_details["blocked"] = False
            self.observations["network_requests"].append(request_details)
            
            return response
        except Exception as e:
            error_info = {
                "error": str(e),
                "error_type": type(e).__name__,
                "traceback": traceback.format_exc()[-500:]  # Last 500 chars of traceback
            }
            self.logger.error("=" * 80)
            self.logger.error(f"[FIREWALL] {method} REQUEST FAILED")
            self.logger.error(f"Error: {str(e)}")
            self.logger.error(f"Traceback: {traceback.format_exc()}")
            self.logger.error("=" * 80)
            
            request_details["error"] = error_info
            request_details["blocked"] = False
            self.observations["network_requests"].append(request_details)
            raise


class LLMObserver:
    """Observes LLM invoke calls"""
    
    def __init__(self, logger: logging.Logger, observations: Dict[str, list]):
        self.logger = logger
        self.observations = observations
    
    def _get_caller_info(self):
        """Get information about where the LLM call is coming from"""
        try:
            stack = inspect.stack()
            for frame_info in stack[3:8]:
                frame = frame_info.frame
                filename = frame_info.filename
                if 'site-packages' not in filename and '__pycache__' not in filename:
                    return {
                        "file": filename.split('/')[-1],
                        "line": frame_info.lineno,
                        "function": frame_info.function
                    }
        except Exception:
            pass
        return {"file": "unknown", "line": 0, "function": "unknown"}
    
    def observe_invoke(self, original_invoke: Callable, self_obj, messages, config=None, **kwargs) -> Any:
        """Observe LLM invoke call with detailed logging"""
        caller = self._get_caller_info()
        model = getattr(self_obj, 'model_name', None) or getattr(self_obj, '_model_name', None) or "unknown"
        
        # Extract detailed message info
        message_info = []
        total_tokens_estimate = 0
        for msg in messages:
            msg_data = {"type": type(msg).__name__}
            if hasattr(msg, 'content'):
                content = msg.content
                if isinstance(content, list):
                    # Multimodal content
                    content_items = []
                    for item in content:
                        if isinstance(item, dict):
                            item_type = item.get('type', 'unknown')
                            if item_type == 'text':
                                text = str(item.get('text', ''))
                                content_items.append({"type": "text", "length": len(text), "preview": text[:200]})
                                total_tokens_estimate += len(text) // 4  # Rough token estimate
                            elif item_type == 'image_url':
                                img_url = item.get('image_url', {})
                                if isinstance(img_url, dict):
                                    url = img_url.get('url', '')
                                else:
                                    url = str(img_url)
                                content_items.append({"type": "image_url", "url": url[:200]})
                            else:
                                content_items.append({"type": item_type})
                        else:
                            content_items.append({"type": "unknown", "preview": str(item)[:200]})
                    msg_data["content_type"] = "multimodal"
                    msg_data["content_items"] = content_items
                else:
                    text = str(content)
                    msg_data["content_type"] = "text"
                    msg_data["content"] = text[:1000]  # Full content preview
                    msg_data["length"] = len(text)
                    total_tokens_estimate += len(text) // 4
            message_info.append(msg_data)
        
        call_info = {
            "source": caller,
            "model": model,
            "messages_count": len(messages),
            "estimated_tokens": total_tokens_estimate,
            "messages": message_info,
            "config": str(config) if config else None,
            "kwargs": {k: str(v)[:200] for k, v in kwargs.items()}
        }
        
        # Log LLM call
        self.logger.info("=" * 80)
        self.logger.info(f"[FIREWALL] LLM INVOKE CALL")
        self.logger.info(f"Source: {caller['file']}:{caller['line']} in {caller['function']}")
        self.logger.info(f"Model: {model}")
        self.logger.info(f"Messages: {len(messages)}")
        self.logger.info(f"Estimated Tokens: ~{total_tokens_estimate}")
        self.logger.info(f"Message Details: {json.dumps(message_info, indent=2)}")
        if config:
            self.logger.info(f"Config: {config}")
        if kwargs:
            self.logger.info(f"Kwargs: {json.dumps({k: str(v)[:200] for k, v in kwargs.items()}, indent=2)}")
        
        try:
            output = original_invoke(self_obj, messages, config=config, **kwargs)
            
            output_details = {
                "content_type": type(output).__name__,
            }
            
            if hasattr(output, 'content'):
                content = output.content
                if isinstance(content, str):
                    output_details["content"] = content[:2000]  # Longer preview for LLM output
                    output_details["content_length"] = len(content)
                    output_details["estimated_tokens"] = len(content) // 4
                else:
                    output_details["content"] = str(content)[:500]
            
            # Log response
            self.logger.info(f"Response: {output_details.get('content_type', 'unknown')}")
            if output_details.get('content_length'):
                self.logger.info(f"Content Length: {output_details['content_length']} chars")
            if output_details.get('estimated_tokens'):
                self.logger.info(f"Estimated Tokens: ~{output_details['estimated_tokens']}")
            if output_details.get('content'):
                self.logger.info(f"Content Preview: {output_details['content'][:500]}...")
            self.logger.info("=" * 80)
            
            call_info["output"] = output_details
            self.observations["llm_calls"].append(call_info)
            return output
        except Exception as e:
            error_info = {
                "error": str(e),
                "error_type": type(e).__name__,
                "traceback": traceback.format_exc()[-500:]
            }
            self.logger.error("=" * 80)
            self.logger.error(f"[FIREWALL] LLM INVOKE FAILED")
            self.logger.error(f"Error: {str(e)}")
            self.logger.error(f"Traceback: {traceback.format_exc()}")
            self.logger.error("=" * 80)
            
            call_info["error"] = error_info
            self.observations["llm_calls"].append(call_info)
            raise
