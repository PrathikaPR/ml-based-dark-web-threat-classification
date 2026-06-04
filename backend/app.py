import os
import io
from datetime import datetime, timezone
from typing import Optional

import pandas as pd
import requests
from bs4 import BeautifulSoup
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, StreamingResponse, HTMLResponse
from pydantic import BaseModel, HttpUrl

from threat_rules import analyze_text

app = FastAPI(title="Threat Intelligence URL Analyzer (TOR + IoT + Dashboard)", version="1.8")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

ESP8266_BASE_URL = "http://172.20.10.7"

current_status = "safe"
last_result = {}
scan_history = []

class AnalyzeRequest(BaseModel):
    url: HttpUrl

DEFAULT_TOR_SOCKS = [
    "socks5h://127.0.0.1:9050",
    "socks5h://127.0.0.1:9150",
]

def normalize_status(severity: str):
    severity = str(severity).strip().lower()

    if severity in ["info", "low", "safe"]:
        return "safe"
    elif severity in ["medium", "warning"]:
        return "warning"
    elif severity in ["high", "critical", "danger"]:
        return "danger"
    return "safe"

def send_iot_alert(status: str):
    try:
        status = normalize_status(status)

        if status == "safe":
            requests.get(f"{ESP8266_BASE_URL}/safe", timeout=3)
        elif status == "warning":
            requests.get(f"{ESP8266_BASE_URL}/warning", timeout=3)
        elif status == "danger":
            requests.get(f"{ESP8266_BASE_URL}/danger", timeout=3)

        return status

    except Exception as e:
        print("IoT alert failed:", e)
        return f"failed: {e}"

def _get_tor_proxy() -> Optional[str]:
    env = os.getenv("TOR_SOCKS")
    if env:
        return env.strip()
    return None

def _requests_session_for_url(url: str) -> requests.Session:
    s = requests.Session()
    s.headers.update({
        "User-Agent": "ThreatIntelResearchBot/1.8",
        "Accept": "text/html,application/xhtml+xml,text/plain,*/*",
    })
    return s

def fetch_page_text(url: str) -> str:
    if not url.startswith(("http://", "https://")):
        raise HTTPException(status_code=400, detail="Invalid URL protocol")

    session = _requests_session_for_url(url)

    try:
        if ".onion" in url:
            tor_env = _get_tor_proxy()
            proxy_candidates = [tor_env] if tor_env else []
            proxy_candidates += DEFAULT_TOR_SOCKS

            last_err = None

            for tor_proxy in proxy_candidates:
                try:
                    session.proxies = {"http": tor_proxy, "https": tor_proxy}
                    r = session.get(url, timeout=45)

                    if r.status_code < 400:
                        return _extract_text(r)

                    last_err = f"HTTP {r.status_code}"

                except requests.RequestException as e:
                    last_err = str(e)

            raise HTTPException(
                status_code=400,
                detail=f"Failed to fetch .onion via TOR. Last error: {last_err}"
            )

        r = session.get(url, timeout=20)

        if r.status_code >= 400:
            raise HTTPException(status_code=400, detail=f"HTTP {r.status_code}")

        return _extract_text(r)

    except requests.RequestException as e:
        raise HTTPException(status_code=400, detail=f"Fetch failed: {e}")

def _extract_text(response: requests.Response) -> str:
    content_type = (response.headers.get("Content-Type") or "").lower()

    if "text/html" in content_type:
        soup = BeautifulSoup(response.text, "lxml")

        for tag in soup(["script", "style", "noscript"]):
            tag.decompose()

        return soup.get_text(separator=" ", strip=True)[:200000]

    return (response.text or "")[:200000]

@app.get("/health")
def health():
    return {"ok": True}

@app.get("/get")
def get_status():
    return current_status

@app.get("/iot_status")
def iot_status():
    return {
        "current_status": current_status,
        "last_result": last_result
    }

@app.get("/history")
def history():
    return {
        "total_scans": len(scan_history),
        "history": scan_history[-50:]
    }

@app.get("/set_status/{status}")
def set_status(status: str):
    global current_status

    current_status = normalize_status(status)
    iot_alert = send_iot_alert(current_status)

    return {
        "current_status": current_status,
        "iot_alert": iot_alert
    }

@app.get("/iot_test/{status}")
def iot_test(status: str):
    global current_status

    current_status = normalize_status(status)
    iot_alert = send_iot_alert(current_status)

    return {
        "requested_status": status,
        "current_status": current_status,
        "iot_alert": iot_alert
    }

@app.get("/tor_ip")
def check_tor_ip():
    tor_proxy = _get_tor_proxy()

    proxies = None
    if tor_proxy:
        proxies = {
            "http": tor_proxy,
            "https": tor_proxy
        }

    r = requests.get(
        "https://check.torproject.org/api/ip",
        proxies=proxies,
        timeout=30
    )

    return r.json()

@app.post("/analyze")
def analyze(req: AnalyzeRequest):
    global current_status, last_result, scan_history

    text = fetch_page_text(str(req.url))
    rows, summary = analyze_text(text)

    severity = summary["overall_severity"]
    current_status = normalize_status(severity)
    iot_alert = send_iot_alert(current_status)

    last_result = {
        "url": str(req.url),
        "status": current_status,
        "severity": severity,
        "score": summary["overall_score"],
        "time": datetime.now(timezone.utc).isoformat()
    }

    scan_history.append(last_result)

    return JSONResponse({
        "url": str(req.url),
        "analyzed_at_utc": datetime.now(timezone.utc).isoformat(),
        "summary": summary,
        "categories": rows,
        "current_status": current_status,
        "iot_alert": iot_alert
    })

@app.post("/analyze_csv")
def analyze_csv(req: AnalyzeRequest):
    global current_status, last_result, scan_history

    text = fetch_page_text(str(req.url))
    rows, summary = analyze_text(text)

    severity = summary["overall_severity"]
    current_status = normalize_status(severity)
    iot_alert = send_iot_alert(current_status)

    last_result = {
        "url": str(req.url),
        "status": current_status,
        "severity": severity,
        "score": summary["overall_score"],
        "time": datetime.now(timezone.utc).isoformat()
    }

    scan_history.append(last_result)

    df = pd.DataFrame(rows)

    summary_df = pd.DataFrame([{
        "category": "OVERALL",
        "category_score": summary["overall_score"],
        "category_severity": severity,
        "matched_threats": "",
    }])

    iot_df = pd.DataFrame([{
        "category": "IOT_ALERT",
        "category_score": "",
        "category_severity": iot_alert,
        "matched_threats": "",
    }])

    out = pd.concat([summary_df, iot_df, df], ignore_index=True)

    buf = io.StringIO()
    out.to_csv(buf, index=False)
    buf.seek(0)

    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="threat_report.csv"'},
    )

@app.get("/dashboard", response_class=HTMLResponse)
def dashboard():
    safe_count = sum(1 for x in scan_history if x.get("status") == "safe")
    warning_count = sum(1 for x in scan_history if x.get("status") == "warning")
    danger_count = sum(1 for x in scan_history if x.get("status") == "danger")

    rows = ""

    for item in reversed(scan_history[-20:]):
        status = item.get("status", "safe")
        color = "#22c55e" if status == "safe" else "#facc15" if status == "warning" else "#ef4444"

        rows += f"""
        <tr>
            <td>{item.get("time", "")}</td>
            <td>{item.get("url", "")}</td>
            <td style="color:{color};font-weight:bold;">{status.upper()}</td>
            <td>{item.get("score", "")}</td>
        </tr>
        """

    return f"""
    <html>
    <head>
        <title>Threat Dashboard</title>
        <meta http-equiv="refresh" content="5">
        <style>
            body {{
                margin: 0;
                font-family: Arial, sans-serif;
                background: linear-gradient(135deg, #020617, #111827, #312e81);
                color: white;
                padding: 30px;
            }}
            h1 {{
                color: #22c55e;
            }}
            .cards {{
                display: flex;
                gap: 20px;
                margin-bottom: 25px;
            }}
            .card {{
                flex: 1;
                background: rgba(255,255,255,0.1);
                padding: 20px;
                border-radius: 16px;
                box-shadow: 0 0 20px rgba(0,0,0,0.3);
            }}
            .safe {{ color: #22c55e; }}
            .warning {{ color: #facc15; }}
            .danger {{ color: #ef4444; }}
            table {{
                width: 100%;
                border-collapse: collapse;
                background: rgba(255,255,255,0.08);
                border-radius: 16px;
                overflow: hidden;
            }}
            th, td {{
                padding: 12px;
                border-bottom: 1px solid rgba(255,255,255,0.1);
                text-align: left;
            }}
            th {{
                background: #312e81;
            }}
        </style>
    </head>
    <body>
        <h1>Dark Web Threat Dashboard</h1>
        <p>Current IoT Status: <b>{current_status.upper()}</b></p>

        <div class="cards">
            <div class="card">
                <h2 class="safe">SAFE</h2>
                <h1>{safe_count}</h1>
            </div>
            <div class="card">
                <h2 class="warning">WARNING</h2>
                <h1>{warning_count}</h1>
            </div>
            <div class="card">
                <h2 class="danger">DANGER</h2>
                <h1>{danger_count}</h1>
            </div>
        </div>

        <table>
            <tr>
                <th>Time</th>
                <th>URL</th>
                <th>Status</th>
                <th>Score</th>
            </tr>
            {rows}
        </table>
    </body>
    </html>
    """