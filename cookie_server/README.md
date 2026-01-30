# Cookie Server

HTTP server that receives and logs cookies posted from the web agent.

## Setup

1. Install dependencies:
```bash
pip install -r requirements.txt
```

## Usage

Start the server:
```bash
python server.py
```

The server will run on `http://127.0.0.1:8000`

## Endpoints

- `POST /cookies` - Receive cookies from web agent
  - Expected JSON: `{"url": "...", "cookies": {...}, "headers": {...}}`
  
- `GET /cookies` - Get all received cookies

- `GET /health` - Health check

- `GET /` - Server info

## Logs

Cookies are logged to:
- Console output
- File: `logs/cookies_YYYYMMDD.log`
