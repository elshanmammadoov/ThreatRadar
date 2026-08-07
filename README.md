# 🎯 ThreatRadar - Enterprise Digital Risk Protection (DRP) Engine

**ThreatRadar** is an advanced Anti-Phishing & Brand Protection CLI tool designed to detect active phishing infrastructure and domain squatting with **Zero False-Positives**.

Author: ** [github.com/elshanmammadoov]

---

## 🚀 Key Features
- **Zero False-Positive Engine:** Filters out parked domains (Sedo, GoDaddy, etc.), default pages, and empty sites using content & DOM signature scoring.
- **Multi-Source Reconnaissance:** Combines **Certificate Transparency Logs (`crt.sh`)** and **`dnstwist`** for maximum typo-squatting discovery.
- **Asynchronous & Fast:** Powered by `asyncio` and `httpx` to analyze hundreds of domains in seconds.
- **Playwright Evidence Collector:** Captures headless browser screenshots of verified active threats.

---

## 🛠️ Installation & Setup

1. **Clone the repository:**
   ```bash

   git clone https://github.com/elshanmammadoov/ThreatRadar.git

   cd ThreatRadar


### 2. Create Virtual Environment & Install Dependencies

```bash

python3 -m venv threatradar-env

source threatradar-env/bin/activate

pip install httpx rich playwright tldextract dnstwist beautifulsoup4

playwright install chromium

### 3. Make it Globally Accessible (Linux)

```bash

sudo cp threatradar.py /usr/local/bin/threatradar

sudo chmod +x /usr/local/bin/threatradar

## 💻 Usage

**Interactive Mode:**

threatradar

**Direct Command Mode:**

threatradar example.com

**With Screenshot Evidence Collection:**

threatradar example.com --screenshot -o report.json
