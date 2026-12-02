# 🛡️ Intel-Based Threat Detection System

An intelligent web-based cybersecurity application built using **Python and Django** to analyze suspicious indicators, identify potential threats, and manage security reports through a centralized dashboard.

## 🌐 Live Demo & Repository

- **Render Deployment:** [Open Live Application](https://intel-threat-detection-2.onrender.com)
- **Vercel Deployment:** [Open Vercel Application](https://ntel-threat-detection-new.vercel.app)
- **GitHub Repository:** [View Source Code](https://github.com/im9552831-bo/intel-threat-detection)

## 📌 Project Overview

The Intel-Based Threat Detection System is a web application designed to help users analyze potentially suspicious IP addresses, URLs, and files.

It provides a centralized security dashboard where users can submit indicators, review analysis results, monitor threat severity, and download reports.

The application uses rule-based analysis and indicator metadata to provide preliminary security insights.

## ✨ Key Features

- **User Authentication:** User registration and login.
- **Security Dashboard:** Overview of analyzed indicators and threat severity.
- **IP Address Analysis:** Validate and inspect IPv4 addresses.
- **URL Analysis:** Identify suspicious URL patterns and potential risks.
- **File Scanning:** Calculate SHA-256 file hashes and store scan records.
- **Threat Management:** Store and review analyzed indicators.
- **Severity Classification:** Categorize findings as Critical, High, Medium, or Low.
- **Report Generation:** Review reports and export records as CSV or PDF.
- **Database Integration:** SQLite for local development and PostgreSQL for production.

## 🧰 Technologies Used

| Technology | Purpose |
|---|---|
| Python | Backend programming |
| Django | Web framework |
| HTML5 | Page structure |
| CSS3 | User interface styling |
| JavaScript | Frontend interactions |
| SQLite | Local database |
| PostgreSQL | Production database |
| Git & GitHub | Version control |
| Render | Application hosting |
| Vercel | Application deployment |

## 🏗️ Project Structure

```text
intel-threat-detection/
│
├── accounts/          # User authentication
├── config/            # Django project configuration
├── dashboard/         # Security dashboard
├── networking/        # IP and URL analysis modules
├── threats/           # Threat analysis and reports
├── templates/         # HTML templates
├── static/            # CSS, JavaScript and static assets
│
├── manage.py
├── requirements.txt
├── README.md
└── .gitignore
```

## ⚙️ Installation and Setup

### 1. Clone the Repository

```bash
git clone https://github.com/im9552831-bo/intel-threat-detection.git
```

### 2. Navigate to the Project Folder

```bash
cd intel-threat-detection
```

### 3. Create a Virtual Environment

```bash
python -m venv venv
```

### 4. Activate the Virtual Environment

**Windows PowerShell:**

```powershell
venv\Scripts\Activate.ps1
```

### 5. Install Dependencies

```bash
python -m pip install -r requirements.txt
```

### 6. Apply Database Migrations

```bash
python manage.py migrate
```

### 7. Create an Administrator Account (Optional)

```bash
python manage.py createsuperuser
```

### 8. Run the Development Server

```bash
python manage.py runserver
```

Open your browser:

```text
http://127.0.0.1:8000/
```

## 🔍 Application Modules

### 1. IP Address Analyzer

- Validates IPv4 addresses.
- Provides preliminary IP information.
- Displays a severity assessment.
- Supports basic IP analysis.

### 2. URL Analyzer

- Examines URL structure.
- Checks suspicious keywords and patterns.
- Identifies potentially unsafe HTTP connections.
- Generates heuristic risk assessments.

### 3. File Scanner

- Calculates SHA-256 file hashes.
- Stores file scan information.
- Maintains scan records for review.

### 4. Security Dashboard

- Displays total analyzed indicators.
- Shows threat severity statistics.
- Provides recent threat activity.
- Displays file scanning information.

### 5. Reports Module

- Displays recorded threat information.
- Supports reviewing report records.
- Provides CSV and PDF report downloads.

## 🔐 Security and Analysis Notes

This application provides preliminary threat analysis for educational and demonstration purposes.

- IP reputation is not verified against a live external threat-intelligence database.
- URL risk assessment uses heuristic rules rather than a complete malware or phishing detection engine.
- File scanning currently calculates SHA-256 hashes and stores metadata; it does not independently detect malware.
- Severity classifications are generated using application-defined rules.

The results should not be treated as a substitute for professional cybersecurity analysis.

## 🌍 Deployment

The application is configured for deployment using:

- **Render:** Django application hosting with PostgreSQL database support.
- **Vercel:** Application deployment.

Production deployments should use environment variables for sensitive settings, configure allowed hosts and trusted origins, and protect database credentials.

## 🔮 Future Enhancements

- Integration with external threat-intelligence APIs.
- Advanced malware detection.
- YARA-based file analysis.
- Real-time threat monitoring.
- Advanced security analytics.
- Improved dashboard visualizations.
- Automated threat alerts.

## 🎓 Project Information

**Project Title:** Intel-Based Threat Detection System

**Domain:** Cybersecurity

**Backend:** Python and Django

**Database:** PostgreSQL / SQLite

**Project Type:** Academic Cybersecurity Project

## 👨‍💻 Author

**SANDEEP KUMAR SANKARAGUTHAM**

B.Tech – Computer Science Engineering (AI & ML)

---

⭐ If you find this project useful, consider giving the repository a star!
