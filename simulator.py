import time
import random

LOG_FILE = "server.log"
USERNAMES = ["admin", "root", "balaji", "guest", "db_user"]
IPS = ["192.168.1.50", "10.0.0.12", "185.220.101.5", "45.133.1.20"]

def generate_log():
    # 15% chance of triggering an explicit brute-force attack pattern
    is_attack = random.random() < 0.15
    timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
    
    if is_attack:
        ip = "185.220.101.5" # Fixed Attacker IP
        user = "root"
        status = "FAILED"
    else:
        ip = random.choice(IPS)
        user = random.choice(USERNAMES)
        status = random.choice(["SUCCESS", "FAILED"])
        
    log_entry = f"[{timestamp}] IP:{ip} | USER:{user} | STATUS:{status}\n"
    
    with open(LOG_FILE, "a") as f:
        f.write(log_entry)
    print(f"📡 [LOG GENERATED]: {log_entry.strip()}")

if __name__ == "__main__":
    print("🚀 Log Simulator active. Generating server logs... (Press Ctrl+C to stop)")
    while True:
        generate_log()
        time.sleep(random.uniform(1, 2.5))