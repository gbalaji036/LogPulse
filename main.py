import re
import time
import ipaddress
from datetime import datetime
import random
import threading
import requests
from collections import defaultdict, deque
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, FileResponse
from fastapi.templating import Jinja2Templates
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas

app = FastAPI(title="LogPulse SIEM Engine")
templates = Jinja2Templates(directory="templates")

LOG_FILE = "server.log"
BLOCKLIST_FILE = "blocklist.txt"
LOG_PATTERN = r"\[(.*?)\] IP:(.*?) \| USER:(.*?) \| STATUS:(.*)"

# In-memory storage for detection tracking and UI analytics
failed_attempts = defaultdict(lambda: deque(maxlen=10))
all_alerts = []
metrics = {"total_processed": 0, "critical_alerts": 0}
log_offset = 0  # byte position already read in LOG_FILE, so each line is processed once
log_lock = threading.Lock()

def background_log_simulator():
    """
    Automated Log Ingestion Simulator Loop.
    Generates realistic network infrastructure traffic records in the cloud environment
    so the dashboard functions independently for public recruitment showcases.
    """
    # Initialize empty log and blocklist placeholders if they don't exist
    for filename in [LOG_FILE, BLOCKLIST_FILE]:
        try:
            with open(filename, "a"): pass
        except Exception:
            pass

    ips = ["192.168.1.50", "10.0.0.12", "185.220.101.5", "45.133.1.20"]
    usernames = ["admin", "root", "balaji", "guest", "db_user"]
    
    print("🚀 Internal Cloud Log Simulator running in background thread...")
    while True:
        # 15% chance of simulating a focused, sequential authentication threat pattern
        is_attack = random.random() < 0.15
        timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
        
        if is_attack:
            ip = "185.220.101.5"
            user = "root"
            status = "FAILED"
        else:
            ip = random.choice(ips)
            user = random.choice(usernames)
            status = random.choice(["SUCCESS", "FAILED"])
            
        log_entry = f"[{timestamp}] IP:{ip} | USER:{user} | STATUS:{status}\n"
        
        try:
            with open(LOG_FILE, "a") as f:
                f.write(log_entry)
        except Exception as e:
            print(f"⚠️ Simulator write error: {e}")
            
        time.sleep(random.uniform(1.0, 2.0))

@app.on_event("startup")
async def startup_event():
    """Triggers the pipeline traffic loop instantly upon container application boot"""
    threading.Thread(target=background_log_simulator, daemon=True).start()

def get_geoip_data(ip):
    """Enriches alert data with geographic context via the ip-api.com API.

    Private and reserved addresses are never sent out. Note: ip-api's free tier
    only supports plain HTTP, so the lookup is unencrypted; only the public
    attacker IP is sent, never log contents or usernames.
    """
    try:
        if not ipaddress.ip_address(ip).is_global:
            return "Private / internal IP"
    except ValueError:
        return "Invalid IP"
    try:
        response = requests.get(f"http://ip-api.com/json/{ip}", timeout=2)
        if response.status_code == 200:
            data = response.json()
            if data.get("status") == "success":
                return f"{data.get('country')}, {data.get('city')} ({data.get('org')})"
    except Exception:
        pass
    return "Unknown Location / Private IP"

def enforce_active_defense(ip):
    """SOAR Interaction: Appends malicious IP directly to the system blocklist"""
    try:
        with open(BLOCKLIST_FILE, "a+") as f:
            f.seek(0)
            blocked = f.read().splitlines()
            if ip not in blocked:
                f.write(f"{ip}\n")
                print(f"🛡️ [SOAR ACTION]: IP {ip} successfully appended to firewall blocklist.")
    except Exception as e:
        print(f"⚠️ Active defense configuration update failed: {e}")

def process_log_line(line):
    if not line.strip():
        return None
        
    metrics["total_processed"] += 1
    match = re.search(LOG_PATTERN, line)
    if not match:
        return None
        
    timestamp_str, ip, user, status = match.groups()
    ip = ip.strip()
    status = status.strip()
    # Use the event time from the log line, not the time we happened to read it
    try:
        current_time = datetime.strptime(timestamp_str, "%Y-%m-%d %H:%M:%S").timestamp()
    except ValueError:
        current_time = time.time()
    
    if status == "FAILED":
        failed_attempts[ip].append(current_time)
        
        # Prune timeline timestamps older than 30 seconds
        while failed_attempts[ip] and current_time - failed_attempts[ip][0] > 30:
            failed_attempts[ip].popleft()
            
        # Security Threshold Rule: 5 failures within 30 seconds
        if len(failed_attempts[ip]) >= 5:
            # Prevent duplicating identical active alerts
            if any(a['attacker_ip'] == ip and a['timestamp'] == timestamp_str for a in all_alerts):
                return None
                
            location = get_geoip_data(ip)
            metrics["critical_alerts"] += 1
            
            alert = {
                "id": len(all_alerts) + 1,
                "type": "CRITICAL",
                "message": f"Brute Force Detected! {len(failed_attempts[ip])} failed login attempts within 30s.",
                "attacker_ip": ip,
                "target_user": user.strip(),
                "timestamp": timestamp_str,
                "location": location
            }
            all_alerts.append(alert)
            enforce_active_defense(ip)
            return alert
    return None

def process_new_log_lines():
    """Reads only the lines appended since the last call, so no event is counted twice."""
    global log_offset
    with log_lock:
        try:
            with open(LOG_FILE, "r") as f:
                f.seek(log_offset)
                while True:
                    line = f.readline()
                    if not line or not line.endswith("\n"):
                        break  # stop at a partly written last line; read it next time
                    log_offset = f.tell()
                    process_log_line(line)
        except FileNotFoundError:
            pass

@app.get("/", response_class=HTMLResponse)
async def get_dashboard(request: Request):
    # Process trailing data segments to verify runtime state metrics
    process_new_log_lines()
            
    # Configured template instantiation parameters for FastAPI
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={"alerts": all_alerts[::-1], "metrics": metrics}
    )

@app.get("/api/refresh")
async def refresh_api():
    """Endpoint tailored for seamless frontend asynchronous polling updates"""
    process_new_log_lines()
    return {"metrics": metrics, "alerts": all_alerts[::-1]}

@app.get("/api/report")
async def generate_pdf_report():
    """Generates a structured executive-level PDF compliance security report"""
    pdf_path = "Incident_Report.pdf"
    c = canvas.Canvas(pdf_path, pagesize=letter)
    
    # PDF Header Layout
    c.setFont("Helvetica-Bold", 20)
    c.drawString(50, 750, "LogPulse SIEM Incident Report Summary")
    c.setFont("Helvetica", 10)
    c.drawString(50, 730, f"Generated On: {time.strftime('%Y-%m-%d %H:%M:%S')} | Target Environment: Production")
    c.line(50, 720, 550, 720)
    
    # Executive Metrics Summary Area
    c.setFont("Helvetica-Bold", 14)
    c.drawString(50, 690, "1. Executive Summary Table")
    c.setFont("Helvetica", 11)
    c.drawString(70, 665, f"Total Events Evaluated: {metrics['total_processed']}")
    c.drawString(70, 645, f"Critical Security Incidents Identified: {metrics['critical_alerts']}")
    
    # Active Incident Tracking Section
    c.setFont("Helvetica-Bold", 14)
    c.drawString(50, 600, "2. Logged Threat Incidents")
    
    y = 570
    c.setFont("Helvetica", 9)
    for alert in all_alerts[:10]: # Constrain print viewport preview to top 10 incidents
        if y < 80: # Multi-page protection gap handler
            c.showPage()
            y = 750
            c.setFont("Helvetica", 9)
        
        # Mask sensitive characters to maintain proper compliance data handling protocols
        masked_ip = '***.' + '.'.join(alert['attacker_ip'].split('.')[1:])
        text = f"[{alert['timestamp']}] {alert['type']} - {alert['message']} | Source IP: {masked_ip} | Location: {alert['location']}"
        c.drawString(60, y, text)
        y -= 25
        
    c.save()
    return FileResponse(pdf_path, filename="LogPulse_Incident_Report.pdf", media_type="application/pdf")