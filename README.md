# SME Cyber Exposure Dashboard

This is my final year project. It is a simple cyber exposure dashboard for small and medium businesses.

The idea is that a user enters a domain name or IP address, then the system checks the target and gives a risk score from 0 to 100. The result is shown in a Streamlit dashboard and also saved in a SQLite database for scan history.

## Tools Used

**Python**

Python is used for the main application code because it is simple and has libraries for scanning, APIs and databases.

**Streamlit**

Streamlit is used to build the dashboard. It lets me create the interface using only Python.

**Nmap**

Nmap is used for port scanning. It checks which ports and services are open on the target. If Nmap is not available, the project uses simulated scan data so the app can still be tested.

**Shodan API**

Shodan is used to check internet exposure. It helps show what public scanners may see about a business. If there is no API key, the project uses simulated Shodan-style data.

**SQLite**

SQLite is used to save scan history. It stores the target, risk score, vulnerabilities, assets, threats and compliance gaps.

**Plotly**

Plotly is used for simple visual charts like vulnerability counts and risk score trends.

## Methodology

This project uses the Waterfall Methodology.

I used Waterfall because the project has a fixed academic scope and clear stages. The stages are:

1. Analysis - I identified the problem SMEs face with cyber exposure and listed the system requirements.
2. Design - I planned the dashboard screens, scan process, database and simple MVC structure.
3. Implementation - I built the Streamlit app, Nmap scanner, Shodan exposure checker, risk engine and SQLite storage.
4. Testing - I tested input validation, risk scoring, simulated scans and database saving.
5. Deployment - The app can be run locally with Streamlit and can later be deployed to Streamlit Cloud.
6. Maintenance - The scanner rules, fixes and risk scoring can be updated later.

## How The System Works

1. The user enters a domain name or IP address.
2. The system validates the input.
3. Nmap checks open ports and risky services.
4. Shodan checks exposed internet assets.
5. The risk engine calculates a score from 0 to 100.
6. The result is saved in the SQLite database.
7. Streamlit displays the risk score, open ports, vulnerabilities, assets and scan history.

## Risk Score

The score starts from 100.

Points are removed for things like:

- Critical vulnerabilities
- High vulnerabilities
- Open risky ports like RDP, Telnet, FTP and databases
- No HTTPS
- Default login pages
- Missing MFA
- Compliance gaps

The final score is shown as:

- 80 to 100: Low Risk
- 60 to 79: Moderate Risk
- 40 to 59: High Risk
- 0 to 39: Critical Risk

## How To Run

Install Python first.

Install the Python packages:

```bash
pip install -r requirements.txt
```

Run the Streamlit app:

```bash
streamlit run app.py
```

Open the link Streamlit gives in the terminal.

## Optional Setup

To use real Nmap scans, install Nmap on your computer and set this in `.env`:

```env
USE_REAL_NMAP=true
```

To use real Shodan results, create a Shodan account, get an API key and set this in `.env`:

```env
USE_REAL_SHODAN=true
SHODAN_API_KEY=your_key_here
```

If these are not set, the app uses simulated data. This is useful for classroom demo and testing.

## Example Usage

Example targets:

- `example.com`
- `mybusiness.com.ng`
- `192.168.1.1`

After scanning, the dashboard will show:

- Risk score
- Open ports
- Vulnerabilities
- Prioritized fixes with cost and time
- Exposed assets
- Threat activity
- Compliance gaps
- Compliance report download
- Previous scan history

## User Types

The app has simple user types:

- SME Owner: can view dashboard and run scans.
- IT Administrator: can view scan history and technical details.
- Compliance Officer: can download compliance reports.

## Important Note

Only scan domains and IP addresses you own or have permission to test.
