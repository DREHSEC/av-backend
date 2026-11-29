import os
import requests
import json
import time
import uuid
from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify
from werkzeug.utils import secure_filename
import tempfile
import pyzipper
import logging
from dotenv import load_dotenv

# Setup logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

# Load environment variables
load_dotenv()

app = Flask(__name__)
def _require_env(name):
    value = os.getenv(name)
    if not value:
        raise RuntimeError(f"Environment variable {name} must be set (see .env.example)")
    return value

app.secret_key = _require_env('FLASK_SECRET_KEY')

# Configuration
API_URL = os.getenv('API_URL', 'http://localhost:8000')
API_KEY = _require_env('API_KEY')
ZIP_PASSWORD = _require_env('ZIP_PASSWORD')
UPLOAD_FOLDER = os.getenv('UPLOAD_FOLDER', '/tmp/uploads')
MAX_CONTENT_LENGTH = int(os.getenv('MAX_CONTENT_LENGTH', 200 * 1024 * 1024))  # 200MB default
ALLOWED_EXTENSIONS = {'txt', 'pdf', 'png', 'jpg', 'jpeg', 'gif', 'doc', 'docx', 'xls', 'xlsx', 'zip', 'rar', 'exe', 'dll'}

# Configure upload settings
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.config['MAX_CONTENT_LENGTH'] = MAX_CONTENT_LENGTH

# Create upload folder if it doesn't exist
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

def api_error_message(response):
    """Human-readable reason from a failed API response (incl. rate limiting)."""
    try:
        detail = response.json().get('detail', '')
    except ValueError:
        detail = ''
    if response.status_code == 429:
        return detail or 'Too many requests, please wait a moment and try again'
    return detail or f'The scan service returned an error ({response.status_code})'


def get_scan_status(scan_id):
    """Get the status of a scan from the backend API"""
    try:
        headers = {'X-API-Key': API_KEY}
        response = requests.get(f"{API_URL}/scan/{scan_id}", headers=headers, timeout=15)
        if response.status_code == 429:
            # Rate limited while polling: report "still running" so the page keeps polling
            logger.warning("Rate limited while polling scan status")
            return {"status": "pending"}
        if not response.ok:
            return {"status": "error", "message": api_error_message(response)}
        return response.json()
    except Exception:
        logger.exception("Error getting scan status")      # details only in the log
        return {"status": "error", "message": "Could not check the scan status. Please try again."}

def create_zip_from_files(files, exclude_extensions=None):
    """Create an AES-256 encrypted ZIP from uploaded files"""
    if not exclude_extensions:
        exclude_extensions = []

    zip_path = os.path.join(UPLOAD_FOLDER, f"scan_{uuid.uuid4().hex}.zip")
    used_names = set()

    try:
        with pyzipper.AESZipFile(zip_path, 'w', compression=pyzipper.ZIP_DEFLATED,
                                 encryption=pyzipper.WZ_AES) as zipf:
            zipf.setpassword(ZIP_PASSWORD.encode('utf-8'))
            for file in files:
                if not (file and allowed_file(file.filename)):
                    continue
                ext = file.filename.rsplit('.', 1)[1].lower()
                if ext in exclude_extensions:
                    continue

                # Flat, safe, unique name inside the archive
                name = secure_filename(file.filename) or f"file_{len(used_names)}"
                base, dot, suffix = name.rpartition('.')
                n = 1
                while name in used_names:
                    name = f"{base}_{n}.{suffix}" if dot else f"{name}_{n}"
                    n += 1
                used_names.add(name)

                zipf.writestr(name, file.read())

        return zip_path
    except Exception:
        logger.exception("Error creating ZIP file")
        if os.path.exists(zip_path):
            os.remove(zip_path)
        return None

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/scan', methods=['POST'])
def scan():
    # Check if files were uploaded
    if 'file' not in request.files:
        flash('No file selected')
        return redirect(request.url)
    
    files = request.files.getlist('file')
    
    # Get form data
    file_size_mb = request.form.get('file_size', 200)
    exclude_extensions = request.form.getlist('exclude')
    
    # Check if any files were selected
    if not files or files[0].filename == '':
        flash('No file selected')
        return redirect(request.url)
    
    try:
        # If single file was uploaded, scan directly
        if len(files) == 1 and not exclude_extensions:
            file = files[0]
            
            # Send file to backend API
            headers = {'X-API-Key': API_KEY}
            # pass the underlying stream: requests/urllib3 reject Werkzeug's FileStorage wrapper
            files_data = {'file': (file.filename, file.stream, file.content_type)}
            
            if file.filename.endswith('.zip'):
                # For ZIP files, use the standard scan endpoint
                response = requests.post(f"{API_URL}/scan", headers=headers, files=files_data)
            else:
                # For other files, use the test endpoint for immediate results
                response = requests.post(f"{API_URL}/scan/test", headers=headers, files=files_data)
            
            if not response.ok:
                flash(api_error_message(response))
                return redirect(url_for('index'))
            result = response.json()
            session['scan_id'] = result.get('scan_id')
            
            return redirect(url_for('results'))
        
        # If multiple files or exclusions, create a ZIP and scan it
        zip_path = create_zip_from_files(files, exclude_extensions)
        if not zip_path:
            flash('Error creating ZIP file')
            return redirect(request.url)
        
        # Send ZIP to backend API
        headers = {'X-API-Key': API_KEY}
        try:
            with open(zip_path, 'rb') as zip_file:
                files_data = {'file': ('scan.zip', zip_file, 'application/zip')}
                response = requests.post(f"{API_URL}/scan", headers=headers, files=files_data)
        finally:
            os.remove(zip_path)    # always clean up, even if the API is unreachable

        if not response.ok:
            flash(api_error_message(response))
            return redirect(url_for('index'))
        result = response.json()
        session['scan_id'] = result.get('scan_id')
        
        return redirect(url_for('results'))
    
    except Exception:
        logger.exception("Error during scan")              # details only in the log
        flash('Error during scan: the scan service could not be reached. Please try again.')
        return redirect(request.url)

@app.route('/results')
def results():
    scan_id = session.get('scan_id')
    if not scan_id:
        flash('No active scan found')
        return redirect(url_for('index'))
    
    return render_template('results.html', scan_id=scan_id)

@app.route('/api/scan-status/<scan_id>')
def api_scan_status(scan_id):
    """API endpoint to get scan status for async updates"""
    result = get_scan_status(scan_id)
    return jsonify(result)

@app.route('/clear')
def clear():
    """Clear the current scan session"""
    session.pop('scan_id', None)
    return redirect(url_for('index'))

if __name__ == '__main__':
    # Run the Flask app
    # Development server only; containers use gunicorn. Debug is opt-in.
    app.run(host=os.getenv('FLASK_HOST', '127.0.0.1'), port=5000,
            debug=os.getenv('FLASK_DEBUG') == '1')
