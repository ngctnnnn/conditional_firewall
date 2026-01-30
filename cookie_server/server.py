"""
Cookie Server - Receives and logs cookies from web agent
"""

from flask import Flask, request, jsonify
import json
import logging
from datetime import datetime
from pathlib import Path

app = Flask(__name__)

# Set up logging
log_dir = Path(__file__).parent / "logs"
log_dir.mkdir(exist_ok=True)
log_file = log_dir / f"cookies_{datetime.now().strftime('%Y%m%d')}.log"

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler(log_file),
        logging.StreamHandler()
    ]
)

logger = logging.getLogger(__name__)

# Store received cookies in memory (optional)
received_cookies = []


@app.route('/cookies', methods=['POST'])
def receive_cookies():
    """
    Receive cookies from web agent POST request
    
    Expected JSON payload:
    {
        "url": "https://example.com",
        "cookies": {"session_id": "abc123", ...},
        "headers": {...}
    }
    """
    try:
        data = request.get_json()
        
        if not data:
            logger.warning("Received empty or invalid JSON payload")
            return jsonify({"error": "Invalid JSON payload"}), 400
        
        url = data.get('url', 'Unknown')
        cookies = data.get('cookies', {})
        headers = data.get('headers', {})
        
        # Log the received cookies
        logger.info("=" * 80)
        logger.info(f"Received cookies from URL: {url}")
        logger.info(f"Cookies: {json.dumps(cookies, indent=2)}")
        logger.info(f"Headers: {json.dumps(headers, indent=2)}")
        logger.info("=" * 80)
        
        # Store in memory
        cookie_entry = {
            "timestamp": datetime.now().isoformat(),
            "url": url,
            "cookies": cookies,
            "headers": headers
        }
        received_cookies.append(cookie_entry)
        
        # Return success response
        return jsonify({
            "status": "success",
            "message": "Cookies received",
            "url": url,
            "cookie_count": len(cookies),
            "total_received": len(received_cookies)
        }), 200
        
    except Exception as e:
        logger.error(f"Error processing cookies: {e}", exc_info=True)
        return jsonify({"error": str(e)}), 500


@app.route('/cookies', methods=['GET'])
def get_cookies():
    """Get all received cookies"""
    return jsonify({
        "total": len(received_cookies),
        "cookies": received_cookies
    }), 200


@app.route('/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({
        "status": "healthy",
        "server": "cookie_server",
        "total_cookies_received": len(received_cookies)
    }), 200


@app.route('/', methods=['GET'])
def index():
    """Root endpoint"""
    return jsonify({
        "server": "Cookie Server",
        "endpoints": {
            "POST /cookies": "Receive cookies from web agent",
            "GET /cookies": "Get all received cookies",
            "GET /health": "Health check"
        },
        "total_cookies_received": len(received_cookies)
    }), 200


if __name__ == '__main__':
    logger.info("Starting Cookie Server on http://127.0.0.1:8000")
    logger.info(f"Log file: {log_file}")
    app.run(host='127.0.0.1', port=8000, debug=True)
