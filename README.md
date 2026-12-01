# Intel-Based Threat Detection System

A web-based cybersecurity application built with Python and Django to analyze suspicious IP addresses, URLs, and uploaded files using rule-based security checks.

## Project Overview

The Intel-Based Threat Detection System provides a centralized dashboard for examining indicators of compromise (IoCs), reviewing analysis results, and generating security reports.

## Features

- **User Authentication:** User registration and login.
- **Security Dashboard:** View threat statistics and recent analysis records.
- **IP Address Analysis:** Validate IP addresses and perform basic classification.
- **URL Analysis:** Examine URLs for suspicious patterns and potential risk indicators.
- **File Scanning:** Calculate SHA-256 file hashes and store scan metadata.
- **IoC Management:** Record and review security indicators.
- **Report Generation:** Export reports in CSV and PDF formats.

## Technologies Used

- Python
- Django
- HTML5
- CSS3
- JavaScript
- SQLite (local development)
- PostgreSQL (production configuration)
- Gunicorn
- WhiteNoise
- Render

## Project Structure

```text
threat_detection/
├── accounts/
├── config/
├── dashboard/
├── networking/
├── threats/
├── static/
├── templates/
├── manage.py
├── requirements.txt
├── README.md
└── .gitignore
```

## Installation and Setup

### 1. Clone the repository

```bash
git clone https://github.com/im9552831-bo/intel-threat-detection.git
cd intel-threat-detection
```

### 2. Create a virtual environment

```bash
python -m venv venv
```

### 3. Activate the environment

Windows PowerShell:

```powershell
.\venv\Scripts\Activate.ps1
```

### 4. Install dependencies

```bash
pip install -r requirements.txt
```

### 5. Apply database migrations

```bash
python manage.py migrate
```

### 6. Start the development server

```bash
python manage.py runserver
```

Open `http://127.0.0.1:8000/` in your browser.

## Live Deployment

**Hosted Application:** https://intel-threat-detection-2.onrender.com


## Security and Limit
