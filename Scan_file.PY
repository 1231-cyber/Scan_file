import os
import time
import requests

API_KEY = "YOUR_VIRUSTOTAL_API_KEY"
API_URL = "https://www.virustotal.com/api/v3/files"
ANALYSIS_URL = "https://www.virustotal.com/api/v3/analyses/{}"

def scan_file(file_path):
    try:
        with open(file_path, "rb") as f:
            files = {"file": (os.path.basename(file_path), f)}
            headers = {"x-apikey": API_KEY}
            r = requests.post(API_URL, files=files, headers=headers)
        if r.status_code != 200:
            print(f"[-] Upload failed ({r.status_code}): {r.text[:200]}")
            return None

        analysis_id = r.json()["data"]["id"]
        print(f"[+] {file_path} uploaded. Waiting for analysis...")

        while True:
            res = requests.get(ANALYSIS_URL.format(analysis_id), headers=headers)
            if res.status_code != 200:
                print(f"[-] Poll failed ({res.status_code}): {res.text[:200]}")
                return None
            data = res.json()
            status = data["data"]["attributes"]["status"]
            if status == "completed":
                stats = data["data"]["attributes"].get("stats", {})
                print(f"[✓] {file_path} -> {stats}")
                return stats
            time.sleep(5)
    except Exception as e:
        print(f"[-] Error: {e}")
        return None

def scan_folder(folder_path):
    print(f"Starting scan in folder: {folder_path}")
    for root, dirs, files in os.walk(folder_path):
        for file in files:
            full_path = os.path.join(root, file)
            scan_file(full_path)
            time.sleep(15)
    print("Scan completed.")

if __name__ == "__main__":
    choice = input("Scan a file (1) or a folder (2)? ")
    if choice == "1":
        path = input("Enter full file path (e.g. C:\\Users\\you\\Downloads\\file.exe): ")
        scan_file(path.strip().strip('"'))
    else:
        path = input("Enter folder path (e.g. C:\\Users\\you\\Documents): ")
        scan_folder(path.strip().strip('"'))