# USB Malware Scanner Frontend

## Overview

This Flask-based web application serves as a frontend for the USB Malware Scanner Backend. It provides a simple interface for users to upload files from USB devices for scanning, with support for both individual files and creating password-protected ZIP archives for scanning multiple files.

## Features

- Clean, intuitive UI matching the design mockup
- File selection with drag-and-drop support
- File type exclusion options
- File size limit configuration
- Real-time scan status updates
- Automatic creation of password-protected ZIP archives when needed
- Detailed scan results with threat information
- Responsive design for various screen sizes

## Setup & Installation

### Prerequisites

- Python 3.7+
- Access to the USB Malware Scanner Backend API

### Installation

1. Clone or download this repository
2. Install required dependencies:
   ```bash
   pip install -r requirements.txt
   ```
3. Configure the environment variables:
   - Copy `.env.example` to `.env` (if using example file)
   - Or manually set the required environment variables

### Environment Variables

```
# Flask configuration
FLASK_SECRET_KEY=your_random_secure_key

# API configuration
API_URL=http://localhost:8000
API_KEY=<same as backend API_KEY>
ZIP_PASSWORD=<same as backend ZIP_PASSWORD>

# Upload configuration
UPLOAD_FOLDER=/tmp/uploads
MAX_CONTENT_LENGTH=209715200  # 200MB in bytes
```

## Usage

### Running the Application

```bash
python app.py
```

The application will be available at http://localhost:5000

### Deploying with Docker

You can use the included Dockerfile to build and run the application in a container:

```bash
docker build -t usb-scanner-frontend .
docker run -p 5000:5000 -e API_URL=http://backend-host:8000 -e API_KEY=<same as backend API_KEY> usb-scanner-frontend
```

## Development

### Project Structure

```
frontend/
├── app.py                 # Main Flask application
├── requirements.txt       # Python dependencies
├── Dockerfile             # Docker configuration
├── .env                   # Environment variables (create from sample)
├── static/
│   ├── css/
│   │   ├── style.css      # Main stylesheet
│   │   └── scan-icon.svg  # Icon for scan button
│   └── js/                # JavaScript files (if any)
└── templates/
    ├── base.html          # Base template
    ├── index.html         # Upload form
    └── results.html       # Scan results page
```

## Security Considerations

- The frontend application securely handles password-protected ZIP files
- API Key is stored in environment variables and not exposed to clients
- Temporary files are cleaned up after scanning

## Integration with Backend

This frontend is designed to work with the USB Malware Scanner Backend. It communicates with the backend API to:

1. Upload files or archives for scanning
2. Check scan status and retrieve results
3. Display scan results in a user-friendly format

Make sure the backend service is running and accessible before using this frontend.
