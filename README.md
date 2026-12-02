# 🛡️ Intel-Based Threat Detection System

An intelligent, web-based cybersecurity application built with Python and Django to analyze suspicious IP addresses, URLs, and uploaded files. The system provides a centralized security dashboard, threat classification, indicator management, and downloadable security reports.

**Live Demo:**
- **Render:** https://intel-threat-detection-2.onrender.com
- **Vercel:** [https://ntel-threat-detection-new.vercel.app/](https://ntel-threat-detection-new.vercel.app/)
**GitHub Repository:** https://github.com/im9552831-bo/intel-threat-detection

---

## 📌 1. Project Overview

The Intel-Based Threat Detection System is a web-based cybersecurity application designed to help users examine potentially suspicious digital indicators.

The application provides tools for analyzing IP addresses, identifying suspicious URL patterns, calculating file hashes, managing indicators of compromise, and generating security reports.

It offers a centralized dashboard where users can review analysis results and monitor recorded security indicators.

## 🎯 2. Project Objectives

- Develop a web-based cybersecurity monitoring platform.
- Analyze IP addresses and identify suspicious characteristics.
- Detect potentially suspicious URL patterns.
- Calculate SHA-256 hashes of uploaded files.
- Classify indicators using heuristic risk assessment.
- Maintain records of analyzed indicators.
- Generate downloadable security reports.
- Provide a professional and user-friendly dashboard.

## ✨ 3. Key Features

### 🔐 User Authentication
- User registration.
- Secure login and logout.
- User authentication and protected dashboard access.

### 📊 Security Dashboard
- Total recorded threats.
- Critical, High, Medium and Low severity indicators.
- IP and URL indicator statistics.
- File scanning statistics.
- Recent threat activity.

### 🌐 IP Address Analysis
- IPv4 address validation.
- IP address classification.
- Basic network-related information.
- Risk and severity classification.
- Analysis result storage.

### 🔗 URL Analysis
- URL structure analysis.
- Detection of suspicious URL patterns.
- Identification of unencrypted HTTP connections.
- Suspicious keyword identification.
- Risk score and severity classification.

### 📁 File Scanning
- File upload and analysis.
- SHA-256 hash calculation.
- File metadata collection.
- File scan result storage.
- Hash-based record management.

### 🚨 Indicator of Compromise (IoC) Management
- Record suspicious indicators.
- Manage threat-related information.
- Maintain indicator records for review.

### 📄 Security Reports
- View recorded security indicators.
- Search and review reports.
- Download reports in CSV format.
- Generate PDF reports.

## 🛠️ 4. Technologies Used

| Category | Technology |
|---|---|
| Programming Language | Python |
| Backend Framework | Django 6.1.3 |
| Frontend | HTML5, CSS3, JavaScript |
| Database (Local) | SQLite |
| Database (Production) | PostgreSQL |
| Web Server | Gunicorn |
| Static File Handling | WhiteNoise |
| Database Configuration | dj-database-url |
| PDF Generation | ReportLab |
| Version Control | Git |
| Code Hosting | GitHub |
| Deployment | Render and Vercel |

## 🏗️ 5. System Architecture

The application follows a Django-based web architecture.

```text
             USER
               |
               v
        WEB APPLICATION
               |
               v
        DJANGO BACKEND
               |
       +-------+-------+
       |       |       |
       v       v       v
   Accounts Dashboard Threats
                       |
                       v
                Analysis Modules
                       |
              +--------+--------+
              |        |        |
              v        v        v
             IP       URL      File
          Analysis  Analysis  Scanning
              |        |        |
              +--------+--------+
                       |
                       v
                  DATABASE
                       |
                       v
                SECURITY REPORTS
                  CSV / PDF
```

## 📂 6. Project Structure

```text
intel-threat-detection/
│
├── accounts/
│   ├── migrations/
│   ├── views.py
│   ├── urls.py
│   └── models.py
│
├── config/
│   ├── settings.py
│   ├── urls.py
│   ├── wsgi.py
│   └── asgi.py
│
├── dashboard/
│   ├── views.py
│   ├── urls.py
│   └── models.py
│
├── threats/
│   ├── migrations/
│   ├── views.py
│   ├── models.py
│   └── urls.py
│
├── networking/
│   ├── ip_analyzer.py
│   ├── url_analyzer.py
│   └── virustotal.py
│
├── templates/
│   ├── accounts/
│   ├── dashboard/
│   ├── threats/
│   └── base.html
│
├── static/
│
├── requirements.txt
├── manage.py
├── README.md
└── .gitignore
```

*The structure above describes the main project components; individual files may vary as the project develops.*

## ⚙️ 7. Installation and Setup

### Prerequisites

Install the following:

- Python 3.12 or later
- Git
- Visual Studio Code (recommended)

### Step 1: Clone the repository

```bash
git clone https://github.com/im9552831-bo/intel-threat-detection.git
```

### Step 2: Open the project directory

```bash
cd intel-threat-detection
```

### Step 3: Create a virtual environment

```bash
python -m venv venv
```

### Step 4: Activate the virtual environment

**Windows PowerShell:**

```powershell
.\venv\Scripts\Activate.ps1
```

### Step 5: Install dependencies

```bash
python -m pip install -r requirements.txt
```

### Step 6: Configure environment variables

Create a `.env` file in the project root for local configuration.

Example:

```env
DJANGO_SECRET_KEY=your-secret-key
DJANGO_DEBUG=True
DJANGO_ALLOWED_HOSTS=localhost,127.0.0.1
DATABASE_URL=
```

Never upload your `.env` file or real credentials to GitHub.

### Step 7: Apply database migrations

```bash
python manage.py makemigrations
python manage.py migrate
```

### Step 8: Create an administrator account (optional)

```bash
python manage.py createsuperuser
```

### Step 9: Start the development server

```bash
python manage.py runserver
```

Open:

http://127.0.0.1:8000/

## 🗄️ 8. Database Configuration

The application supports two database configurations:

**Development:**
- SQLite database.
- Local database storage.

**Production:**
- PostgreSQL database.
- Configured through the `DATABASE_URL` environment variable.
- Uses `dj-database-url` for database configuration.

The production database must be configured separately in the hosting platform.

## 🚀 9. Deployment

### Render Deployment

The project is deployed on Render.

Live URL:

https://intel-threat-detection-2.onrender.com

Production configuration includes:
- Python runtime.
- Gunicorn application server.
- PostgreSQL database.
- WhiteNoise static file serving.
- Environment-based Django settings.
- Database migrations during startup.

### Vercel Deployment

A Vercel deployment URL has also been created:

https://intel-threat-detection-theta.vercel.app

Vercel deployment uses the GitHub repository.

**Note:** The Vercel URL has been created, but complete application functionality and database connectivity on Vercel should be tested separately. Render is the confirmed deployment with successful migration and server startup logs.

## 🔍 10. Threat Analysis Methodology

The application uses basic analysis techniques to examine indicators.

| Analysis Type | Method |
|---|---|
| IP Analysis | Address validation and classification |
| URL Analysis | URL structure and suspicious-pattern checks |
| File Analysis | File metadata and SHA-256 hash calculation |
| Severity Assessment | Heuristic risk classification |
| Reporting | Stored analysis records and report generation |

Severity levels:

- **Critical:** High heuristic risk.
- **High:** Significant suspicious characteristics.
- **Medium:** Moderate suspicious characteristics.
- **Low:** Low heuristic risk.

These labels represent the application's analysis results, not independently verified threat intelligence.

## 🔒 11. Security Considerations

- User authentication protects restricted application pages.
- Django password hashing is used for account passwords.
- Environment variables are used for production secrets.
- Production deployment should use HTTPS.
- Database credentials should never be committed to GitHub.
- Uploaded files should be handled carefully.
- Debug mode should remain disabled in production.

## ⚠️ 12. Project Limitations

The current application is an educational cybersecurity analysis project.

- IP reputation is not independently verified against a live threat intelligence database.
- URL analysis uses heuristic rules and does not guarantee phishing detection.
- File scanning calculates hashes and collects metadata; it does not establish whether a file contains malware.
- No full antivirus engine is currently integrated.
- No YARA-based malware detection is currently integrated.
- External VirusTotal integration is not required for the current application.

Analysis results should not be treated as definitive security verdicts.

## 🔮 13. Future Enhancements

Potential improvements include:

- Integration with trusted external threat intelligence feeds.
- Advanced malware detection.
- YARA rule-based file analysis.
- Real-time network monitoring.
- Machine learning-based threat classification.
- Advanced security analytics.
- Interactive charts and visualizations.
- Automated threat notifications.
- Improved audit logging.
- Role-based access control.

## 🎓 14. Project Information

| Field | Details |
|---|---|
| Project Title | Intel-Based Threat Detection System |
| Project Type | Web-Based Cybersecurity Application |
| Domain | Cybersecurity |
| Backend | Python and Django |
| Frontend | HTML, CSS and JavaScript |
| Database | SQLite and PostgreSQL |
| Deployment | Render and Vercel |
| Version Control | Git and GitHub |

## 👨‍💻 15. Developer

**Muhammad Ibrahim**

B.Tech – Computer Science Engineering (Artificial Intelligence and Machine Learning)

GitHub: https://github.com/im9552831-bo

## 📜 16. License

This project is developed for educational and academic purposes.

You may adapt the project for learning and research with appropriate attribution.

---

**Intel-Based Threat Detection System — Building a Safer Digital Environment.**
